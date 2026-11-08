use crate::{
    captcha::unix_seconds,
    db::{Database, DbError},
};
use mestor_authentication::opaque::{PendingLogin, QualificationSetup, verify_device};
use mestor_protocol::{
    account::{FlowId, OpaqueMessage, Username},
    authentication::{
        AuthenticationResponse, OwnershipBackup, SessionAction, SessionScope, SessionToken,
        session_proof_message,
    },
    error::ErrorCode,
    registration::{BACKUP_FORMAT, QUALIFICATION_SUITE},
};
use mestor_service_channel::BoundContext;
use rusqlite::{OptionalExtension, Transaction, params};
use std::{collections::HashMap, sync::Mutex};
use tokio::time::{Duration, Instant};

const ATTEMPT_WINDOW: Duration = Duration::from_secs(60);
const MAX_ATTEMPTS: u16 = 128;
const MAX_PER_NAME: u8 = 8;
const MAX_SESSIONS: i64 = 256;
const DEVICE_TTL_SECONDS: i64 = 3600;
const RECOVERY_TTL_SECONDS: i64 = 600;

pub(crate) struct LoginBudget(Mutex<Window>);

struct Window {
    start: Instant,
    total: u16,
    names: HashMap<String, u8>,
}

impl Default for LoginBudget {
    fn default() -> Self {
        Self(Mutex::new(Window {
            start: Instant::now(),
            total: 0,
            names: HashMap::new(),
        }))
    }
}

impl LoginBudget {
    fn admit(&self, username: &Username) -> Result<(), ErrorCode> {
        let mut window = self.0.lock().map_err(|_| ErrorCode::Internal)?;
        let now = Instant::now();
        if now.duration_since(window.start) >= ATTEMPT_WINDOW {
            window.start = now;
            window.total = 0;
            window.names.clear();
        }
        if window.total >= MAX_ATTEMPTS {
            return Err(ErrorCode::Busy);
        }
        let attempts = window
            .names
            .entry(username.as_str().to_owned())
            .or_default();
        if *attempts >= MAX_PER_NAME {
            return Err(ErrorCode::AuthenticationRejected);
        }
        *attempts += 1;
        window.total += 1;
        Ok(())
    }
}

pub(crate) struct LoginAttempt {
    opaque: PendingLogin,
    revision: Option<i64>,
}

impl LoginAttempt {
    pub(crate) async fn start(
        database: &Database,
        setup: &QualificationSetup,
        budget: &LoginBudget,
        binding: BoundContext,
        username: Username,
        opaque: OpaqueMessage,
    ) -> Result<(AuthenticationResponse, Self), ErrorCode> {
        budget.admit(&username)?;
        let lookup = username.clone();
        let credential = database
            .transaction(move |tx| {
                let row: Option<([u8; 16], i64, Vec<u8>)> = tx
                    .query_row(
                        "SELECT a.account_id, c.revision, c.record
                 FROM usernames u JOIN accounts a ON u.account_id = a.account_id
                 JOIN opaque_credentials c ON c.account_id = a.account_id
                 WHERE u.canonical = ?1 AND a.deleted_at IS NULL AND c.suite = ?2",
                        params![lookup.as_str(), QUALIFICATION_SUITE],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .optional()?;
                row.map(|(id, revision, record)| {
                    Ok((
                        FlowId::new(id).map_err(|_| DbError::Sqlite)?,
                        revision,
                        record,
                    ))
                })
                .transpose()
            })
            .await
            .map_err(wire_error)?;
        let (response, state) = setup
            .login(
                binding,
                &username,
                &opaque,
                credential
                    .as_ref()
                    .map(|(id, _, record)| (*id, record.as_slice())),
            )
            .map_err(|_| ErrorCode::AuthenticationRejected)?;
        Ok((
            response,
            Self {
                opaque: state,
                revision: credential.map(|(_, rev, _)| rev),
            },
        ))
    }

    pub(crate) async fn finish(
        self,
        database: &Database,
        opaque: OpaqueMessage,
        key: [u8; 32],
        proof: [u8; 64],
    ) -> Result<AuthenticationResponse, ErrorCode> {
        let account = self
            .opaque
            .finish(&opaque, &key, &proof)
            .map_err(|_| ErrorCode::AuthenticationRejected)?;
        let revision = self.revision.ok_or(ErrorCode::AuthenticationRejected)?;
        database.transaction(move |tx| {
            let current: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM accounts a JOIN opaque_credentials c USING (account_id)
                  WHERE a.account_id = ?1 AND a.deleted_at IS NULL AND c.revision = ?2 AND c.suite = ?3)",
                params![account.as_bytes(), revision, QUALIFICATION_SUITE], |row| row.get(0),
            )?;
            if !current {
                return Err(DbError::AuthorizationRejected);
            }
            let generation: Option<i64> = tx.query_row(
                "SELECT generation FROM device_authorizations
                 WHERE account_id = ?1 AND device_public_key = ?2 AND revoked_at IS NULL",
                params![account.as_bytes(), key], |row| row.get(0),
            ).optional()?;
            let now = unix_seconds()?;
            tx.execute(
                "DELETE FROM sessions WHERE token_hash IN (
                    SELECT token_hash FROM sessions WHERE expires_at <= ?1 OR revoked_at IS NOT NULL
                    ORDER BY expires_at LIMIT 32
                )", [now],
            )?;
            let count: i64 = tx.query_row("SELECT count(*) FROM sessions", [], |row| row.get(0))?;
            if count >= MAX_SESSIONS {
                return Err(DbError::Busy);
            }
            let (scope, label, recovery_key, ttl) = match generation {
                Some(_) => (SessionScope::Device, "device", None, DEVICE_TTL_SECONDS),
                None => (SessionScope::Recovery, "recovery", Some(key), RECOVERY_TTL_SECONDS),
            };
            let expires = now.checked_add(ttl).ok_or(DbError::Storage)?;
            let mut bytes = [0; 32];
            getrandom::fill(&mut bytes).map_err(|_| DbError::Storage)?;
            let token = SessionToken::new(bytes).map_err(|_| DbError::Storage)?;
            tx.execute(
                "INSERT INTO sessions (token_hash, account_id, credential_revision, scope,
                 device_generation, recovery_device_public_key, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![token.digest(), account.as_bytes(), revision, label, generation, recovery_key, now, expires],
            )?;
            Ok(AuthenticationResponse::Accepted { scope, token })
        }).await.map_err(wire_error)
    }
}

pub(crate) async fn session_action(
    database: &Database,
    binding: BoundContext,
    action: SessionAction,
    token: SessionToken,
    proof: [u8; 64],
) -> Result<AuthenticationResponse, ErrorCode> {
    let hash = token.digest();
    let message = session_proof_message(binding.as_bytes(), action, &token);
    database
        .transaction(move |tx| {
            let now = unix_seconds()?;
            let live = live_session(tx, &hash, now)?;
            verify_device(&live.key, &message, &proof).map_err(|_| DbError::AuthorizationRejected)?;
            match action {
                SessionAction::Resume => Ok(AuthenticationResponse::Resumed(live.scope)),
                SessionAction::Logout => {
                    tx.execute(
                        "UPDATE sessions SET revoked_at = ?1 WHERE token_hash = ?2",
                        params![now, hash],
                    )?;
                    Ok(AuthenticationResponse::LoggedOut)
                }
                SessionAction::FetchBackup | SessionAction::ReplacementBackup | SessionAction::PasswordBackup
                    if (action != SessionAction::PasswordBackup && live.scope == SessionScope::Recovery)
                        || (action == SessionAction::PasswordBackup && live.scope == SessionScope::Device) => {
                    let (ownership_key, backup_revision, device_generation, envelope) = tx.query_row(
                        "SELECT i.ownership_public_key, b.revision,
                                (SELECT max(generation) FROM device_authorizations WHERE account_id = b.account_id),
                                b.encrypted_envelope
                         FROM identity_backups b JOIN public_identities i USING (account_id)
                         WHERE b.account_id = ?1 AND b.credential_revision = ?2 AND b.format = ?3 AND i.format = 1",
                        params![live.account.as_bytes(), live.credential_revision, BACKUP_FORMAT],
                        |row| Ok((row.get(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?, row.get(3)?)),
                    ).optional()?.ok_or(DbError::AuthorizationRejected)?;
                    let mut backup = OwnershipBackup {
                        account: live.account, ownership_key,
                        backup_revision: backup_revision.try_into().map_err(|_| DbError::Sqlite)?,
                        credential_revision: live.credential_revision.try_into().map_err(|_| DbError::Sqlite)?,
                        device_generation: device_generation.try_into().map_err(|_| DbError::Sqlite)?,
                        envelope: Box::new(envelope),
                    };
                    if action == SessionAction::FetchBackup {
                        backup.device_generation = 0;
                        Ok(AuthenticationResponse::Backup(backup))
                    } else {
                        Ok(AuthenticationResponse::BackupForMutation(backup))
                    }
                }
                SessionAction::FetchBackup | SessionAction::ReplacementBackup | SessionAction::PasswordBackup =>
                    Err(DbError::AuthorizationRejected),
            }
        })
        .await
        .map_err(wire_error)
}

pub(crate) struct LiveSession {
    pub scope: SessionScope,
    pub key: [u8; 32],
    pub account: FlowId,
    pub credential_revision: i64,
    pub generation: Option<i64>,
}

pub(crate) fn live_session(
    tx: &Transaction<'_>,
    hash: &[u8; 32],
    now: i64,
) -> Result<LiveSession, DbError> {
    let (label, key, id, credential_revision, generation): (
        String,
        [u8; 32],
        [u8; 16],
        i64,
        Option<i64>,
    ) = tx
        .query_row(
            "SELECT s.scope, coalesce(s.recovery_device_public_key, d.device_public_key),
                s.account_id, s.credential_revision, d.generation
         FROM sessions s JOIN accounts a USING (account_id)
         JOIN opaque_credentials c ON c.account_id = s.account_id
         LEFT JOIN device_authorizations d ON d.account_id = s.account_id
              AND d.generation = s.device_generation AND d.revoked_at IS NULL
         WHERE s.token_hash = ?1 AND s.revoked_at IS NULL
           AND s.created_at <= ?2 AND s.expires_at > ?2 AND a.deleted_at IS NULL
           AND s.credential_revision = c.revision AND c.suite = ?3
           AND (s.scope = 'recovery' OR d.generation IS NOT NULL)",
            params![hash, now, QUALIFICATION_SUITE],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()?
        .ok_or(DbError::AuthorizationRejected)?;
    let scope = match label.as_str() {
        "recovery" => SessionScope::Recovery,
        "device" => SessionScope::Device,
        _ => return Err(DbError::Sqlite),
    };
    let account = FlowId::new(id).map_err(|_| DbError::Sqlite)?;
    Ok(LiveSession {
        scope,
        key,
        account,
        credential_revision,
        generation,
    })
}

pub(crate) fn revoke_account_sessions(
    tx: &Transaction<'_>,
    account: FlowId,
    now: i64,
) -> Result<(), DbError> {
    tx.execute(
        "UPDATE sessions SET revoked_at = max(?1, created_at) WHERE account_id = ?2 AND revoked_at IS NULL",
        params![now, account.as_bytes()],
    )?;
    Ok(())
}

pub(crate) fn wire_error(error: DbError) -> ErrorCode {
    match error {
        DbError::AuthorizationRejected => ErrorCode::AuthenticationRejected,
        DbError::Busy => ErrorCode::Busy,
        _ => ErrorCode::Internal,
    }
}
