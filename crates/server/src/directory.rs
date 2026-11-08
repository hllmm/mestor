//! Exact directory discovery for active device sessions.
use crate::{
    captcha::unix_seconds,
    db::{Database, DbError},
    login::{live_session, revoke_account_sessions, wire_error},
};
use mestor_authentication::opaque::verify_device;
use mestor_protocol::{
    account::{FlowId, Username},
    authentication::{AuthenticationResponse, SessionScope},
    contact::{MessagingCertificate, messaging_key_proof},
    directory::{
        DirectoryAction, DirectoryEntry, DirectoryRequest, DirectoryResponse, DisplayName,
        MailboxProvider, OnionMailbox,
    },
    error::ErrorCode,
};
use mestor_service_channel::BoundContext;
use rusqlite::{OptionalExtension, Row, Transaction, params};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);
const PER_ACCOUNT: u8 = 16;
const GLOBAL: u16 = 256;

pub(crate) struct DirectoryBudget(Mutex<BudgetWindow>);

struct BudgetWindow {
    start: Instant,
    count: u16,
    accounts: HashMap<[u8; 16], u8>,
}

impl Default for DirectoryBudget {
    fn default() -> Self {
        Self(Mutex::new(BudgetWindow {
            start: Instant::now(),
            count: 0,
            accounts: HashMap::new(),
        }))
    }
}

impl DirectoryBudget {
    fn admit(&self, account: FlowId) -> Result<(), DbError> {
        let mut window = self.0.lock().map_err(|_| DbError::Storage)?;
        if window.start.elapsed() >= WINDOW {
            *window = BudgetWindow {
                start: Instant::now(),
                count: 0,
                accounts: HashMap::new(),
            };
        }
        if window.count >= GLOBAL {
            return Err(DbError::Busy);
        }
        let requests = window.accounts.entry(*account.as_bytes()).or_default();
        if *requests >= PER_ACCOUNT {
            return Err(DbError::Busy);
        }
        *requests += 1;
        window.count += 1;
        Ok(())
    }
}

pub(crate) async fn directory_action(
    database: &Database,
    budget: Arc<DirectoryBudget>,
    binding: BoundContext,
    request: DirectoryRequest,
) -> Result<AuthenticationResponse, ErrorCode> {
    let hash = request.token.digest();
    let message = request
        .action
        .proof_message(binding.as_bytes(), &request.token);
    database.transaction(move |tx| {
        let now = unix_seconds()?;
        let live = live_session(tx, &hash, now)?;
        let abandoning = live.scope == SessionScope::Recovery
            && matches!(request.action, DirectoryAction::CancelHandoff { .. });
        if live.scope != SessionScope::Device && !abandoning {
            return Err(DbError::AuthorizationRejected);
        }
        verify_device(&live.key, &message, &request.proof).map_err(|_| DbError::AuthorizationRejected)?;
        budget.admit(live.account)?;
        if abandoning && let DirectoryAction::CancelHandoff { operation } = request.action {
            let changed = tx.execute(
                "UPDATE device_handoffs SET archive_digest = zeroblob(32)
                 WHERE account_id = ?1 AND operation = ?2 AND destination_key = ?3
                   AND EXISTS(SELECT 1 FROM device_authorizations d
                       WHERE d.account_id = ?1 AND d.generation = source_generation AND d.revoked_at IS NULL)",
                params![live.account.as_bytes(), operation.as_bytes(), live.key],
            )?;
            return if changed == 1 { Ok(Ok(DirectoryResponse::HandoffCancelled)) }
                else { Err(DbError::AuthorizationRejected) };
        }
        match request.action {
            DirectoryAction::Lookup(username) => {
                let entry = tx.query_row(
                    "SELECT a.account_id, u.canonical, a.display_name, i.ownership_public_key
                     FROM usernames u JOIN accounts a USING (account_id)
                     JOIN public_identities i USING (account_id)
                     WHERE u.canonical = ?1 AND u.retired_at IS NULL AND a.deleted_at IS NULL
                       AND a.discoverable = 1 AND i.format = 1",
                    [username.as_str()], directory_entry,
                ).optional()?;
                return Ok(entry.map(DirectoryResponse::Found).ok_or(ErrorCode::DirectoryUnavailable));
            }
            DirectoryAction::PublishMessaging(certificate) => {
                let generation = live.generation.ok_or(DbError::AuthorizationRejected)?;
                let service = binding.service_identity().try_into().map_err(|_| DbError::Storage)?;
                return publish_messaging(tx, service, live.account, generation, certificate);
            }
            DirectoryAction::LookupMessaging { account, ownership_key } => {
                return read_messaging(tx, account, &ownership_key);
            }
            DirectoryAction::PrepareHandoff { operation, expected_generation, destination_key, archive_digest } => {
                let generation = live.generation.ok_or(DbError::AuthorizationRejected)?;
                if expected_generation != generation as u64 || destination_key == live.key || destination_key == [0; 32] || archive_digest == [0; 32] {
                    return Err(DbError::AuthorizationRejected);
                }
                return prepare_handoff(tx, live.account, generation, operation, &destination_key, &archive_digest, now);
            }
            DirectoryAction::CancelHandoff { operation } => {
                let generation = live.generation.ok_or(DbError::AuthorizationRejected)?;
                let cancelled = tx.execute(
                    "INSERT INTO device_handoffs VALUES (?1, ?2, ?3, zeroblob(32), zeroblob(32), ?4)
                     ON CONFLICT(account_id) DO UPDATE SET source_generation = excluded.source_generation,
                         operation = excluded.operation,
                         destination_key = CASE WHEN device_handoffs.operation = excluded.operation
                             THEN device_handoffs.destination_key ELSE zeroblob(32) END,
                         archive_digest = zeroblob(32), expires_at = excluded.expires_at
                     WHERE operation = excluded.operation OR expires_at <= ?5",
                    params![live.account.as_bytes(), generation, operation.as_bytes(), now + 24 * 60 * 60, now],
                )?;
                return if cancelled == 1 { Ok(Ok(DirectoryResponse::HandoffCancelled)) }
                    else { Ok(Err(ErrorCode::RevisionConflict)) };
            }
            DirectoryAction::VerifyHandoff { operation, archive_digest } => {
                let generation = live.generation.ok_or(DbError::AuthorizationRejected)?;
                let matches: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM device_authorizations WHERE account_id = ?1 AND generation = ?2
                       AND handoff_operation = ?3 AND handoff_digest = ?4)",
                    params![live.account.as_bytes(), generation, operation.as_bytes(), archive_digest], |row| row.get(0),
                )?;
                return if matches { Ok(Ok(DirectoryResponse::HandoffActive)) } else { Err(DbError::AuthorizationRejected) };
            }
            DirectoryAction::Own => {}
            DirectoryAction::Update { expected_revision, display_name, discoverable } => {
                if !bump_revision(tx, live.account, expected_revision)? {
                    return Ok(Err(ErrorCode::RevisionConflict));
                }
                tx.execute(
                    "UPDATE accounts SET display_name = ?1, discoverable = ?2 WHERE account_id = ?3",
                    params![display_name.as_str(), discoverable, live.account.as_bytes()],
                )?;
            }
            DirectoryAction::Rename { expected_revision, username } => {
                if let Err(code) = rename(tx, live.account, expected_revision, &username, now)? {
                    return Ok(Err(code));
                }
            }
            DirectoryAction::Mailbox => return Ok(Ok(read_mailbox(tx, live.account)?)),
            DirectoryAction::SetMailbox { expected_revision, provider } => {
                if !bump_revision(tx, live.account, expected_revision)? {
                    return Ok(Err(ErrorCode::RevisionConflict));
                }
                match provider {
                    MailboxProvider::BuiltIn => {
                        tx.execute("DELETE FROM mailbox_provider_preferences WHERE account_id = ?1", [live.account.as_bytes()])?;
                    }
                    MailboxProvider::Onion(mailbox) => {
                        tx.execute(
                            "INSERT INTO mailbox_provider_preferences (account_id, hostname, port)
                             VALUES (?1, ?2, ?3) ON CONFLICT(account_id) DO UPDATE
                             SET hostname = excluded.hostname, port = excluded.port",
                            params![live.account.as_bytes(), mailbox.hostname(), mailbox.port()],
                        )?;
                    }
                }
                return Ok(Ok(read_mailbox(tx, live.account)?));
            }
            DirectoryAction::Delete { expected_revision } => {
                if !bump_revision(tx, live.account, expected_revision)? {
                    return Ok(Err(ErrorCode::RevisionConflict));
                }
                delete_account(tx, live.account, now)?;
                return Ok(Ok(DirectoryResponse::Deleted));
            }
        }
        let (entry, revision, discoverable) = tx.query_row(
            "SELECT a.account_id, u.canonical, a.display_name, i.ownership_public_key, a.revision, a.discoverable
             FROM accounts a JOIN usernames u USING (account_id) JOIN public_identities i USING (account_id)
             WHERE a.account_id = ?1 AND a.deleted_at IS NULL AND u.retired_at IS NULL AND i.format = 1",
            [live.account.as_bytes()],
            |row| Ok((directory_entry(row)?, row.get::<_, i64>(4)?, row.get(5)?)),
        ).optional()?.ok_or(DbError::AuthorizationRejected)?;
        let revision = u64::try_from(revision).map_err(|_| DbError::Sqlite)?;
        Ok(Ok(DirectoryResponse::Own { entry, revision, discoverable }))
    }).await.map_err(wire_error)?.map(AuthenticationResponse::Directory)
}

fn publish_messaging(
    tx: &Transaction<'_>,
    service: &[u8; 64],
    account: FlowId,
    generation: i64,
    certificate: MessagingCertificate,
) -> Result<Result<DirectoryResponse, ErrorCode>, DbError> {
    if certificate.account_bytes() != account.as_bytes() {
        return Err(DbError::AuthorizationRejected);
    }
    let owner: Option<[u8; 32]> = tx.query_row(
        "SELECT ownership_public_key FROM public_identities WHERE account_id = ?1 AND format = 1",
        [account.as_bytes()], |row| row.get(0),
    ).optional()?;
    let owner = owner
        .filter(|owner| owner == certificate.owner_key())
        .ok_or(DbError::AuthorizationRejected)?;
    let proof = messaging_key_proof(
        service,
        account,
        certificate.generation(),
        certificate.messaging_key(),
    );
    verify_device(&owner, &proof, certificate.proof())
        .map_err(|_| DbError::AuthorizationRejected)?;

    let existing: Option<bool> = tx
        .query_row(
            "SELECT certificate = ?2 AND generation = ?3 FROM messaging_certificates WHERE account_id = ?1",
            params![account.as_bytes(), certificate.as_bytes().as_slice(), generation],
            |row| row.get(0),
        )
        .optional()?;
    match existing {
        Some(false) if certificate.generation() as i64 != generation => {
            return Err(DbError::AuthorizationRejected);
        }
        Some(false) => return Ok(Err(ErrorCode::RevisionConflict)),
        Some(true) => {}
        None if certificate.generation() as i64 != generation => {
            return Err(DbError::AuthorizationRejected);
        }
        None => {
            tx.execute(
                "INSERT INTO messaging_certificates VALUES (?1, ?2, ?3)",
                params![
                    account.as_bytes(),
                    generation,
                    certificate.as_bytes().as_slice()
                ],
            )?;
        }
    }
    Ok(Ok(DirectoryResponse::MessagingIdentity(certificate)))
}

fn prepare_handoff(
    tx: &Transaction<'_>,
    account: FlowId,
    generation: i64,
    operation: FlowId,
    destination: &[u8; 32],
    digest: &[u8; 32],
    now: i64,
) -> Result<Result<DirectoryResponse, ErrorCode>, DbError> {
    let available: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM messaging_certificates WHERE account_id = ?1 AND generation = ?2)
            AND NOT EXISTS(SELECT 1 FROM mailbox_provider_preferences WHERE account_id = ?1)",
        params![account.as_bytes(), generation],
        |row| row.get(0),
    )?;
    if !available {
        return Ok(Err(ErrorCode::DirectoryUnavailable));
    }
    let prior: Option<(bool, bool, bool, i64)> = tx
        .query_row(
            "SELECT operation = ?2,
                destination_key = ?3 AND archive_digest = ?4 AND source_generation = ?5,
                archive_digest = zeroblob(32), expires_at FROM device_handoffs WHERE account_id = ?1",
            params![
                account.as_bytes(),
                operation.as_bytes(),
                destination,
                digest,
                generation
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    if let Some((same_operation, same_payload, cancelled, expires)) = prior {
        if expires > now && same_operation && same_payload {
            return Ok(Ok(DirectoryResponse::HandoffPrepared {
                expires_at: expires as u64,
            }));
        }
        if same_operation || (!cancelled && expires > now) {
            return Ok(Err(ErrorCode::RevisionConflict));
        }
    }
    let expires = now.checked_add(24 * 60 * 60).ok_or(DbError::Storage)?;
    tx.execute(
        "INSERT INTO device_handoffs VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(account_id) DO UPDATE SET source_generation = excluded.source_generation,
             operation = excluded.operation, destination_key = excluded.destination_key,
             archive_digest = excluded.archive_digest, expires_at = excluded.expires_at",
        params![
            account.as_bytes(),
            generation,
            operation.as_bytes(),
            destination,
            digest,
            expires
        ],
    )?;
    Ok(Ok(DirectoryResponse::HandoffPrepared {
        expires_at: expires as u64,
    }))
}

fn read_messaging(
    tx: &Transaction<'_>,
    account: FlowId,
    owner: &[u8; 32],
) -> Result<Result<DirectoryResponse, ErrorCode>, DbError> {
    let raw = tx
        .query_row(
            "SELECT m.certificate FROM messaging_certificates m
         JOIN public_identities i USING(account_id) JOIN accounts a USING(account_id)
         JOIN device_authorizations d ON d.account_id = m.account_id AND d.generation = m.generation
         WHERE m.account_id = ?1 AND i.ownership_public_key = ?2 AND i.format = 1
           AND a.deleted_at IS NULL AND d.revoked_at IS NULL",
            params![account.as_bytes(), owner],
            |row| row.get(0),
        )
        .optional()?;
    match raw {
        Some(raw) => {
            let certificate = MessagingCertificate::new(raw).map_err(|_| DbError::Storage)?;
            Ok(Ok(DirectoryResponse::MessagingIdentity(certificate)))
        }
        None => Ok(Err(ErrorCode::DirectoryUnavailable)),
    }
}
fn bump_revision(tx: &Transaction<'_>, account: FlowId, expected: u64) -> Result<bool, DbError> {
    let revision = i64::try_from(expected).map_err(|_| DbError::AuthorizationRejected)?;
    let next = revision.checked_add(1).ok_or(DbError::Storage)?;
    let changed = tx.execute(
        "UPDATE accounts SET revision = ?1 WHERE account_id = ?2 AND revision = ?3 AND deleted_at IS NULL",
        params![next, account.as_bytes(), revision],
    )?;
    Ok(changed == 1)
}

fn rename(
    tx: &Transaction<'_>,
    account: FlowId,
    expected_revision: u64,
    username: &Username,
    now: i64,
) -> Result<Result<(), ErrorCode>, DbError> {
    let (current, revision): (String, i64) = tx
        .query_row(
            "SELECT u.canonical, a.revision FROM usernames u JOIN accounts a USING (account_id)
         WHERE a.account_id = ?1 AND u.retired_at IS NULL",
            [account.as_bytes()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(DbError::AuthorizationRejected)?;
    if u64::try_from(revision).ok() != Some(expected_revision) {
        return Ok(Err(ErrorCode::RevisionConflict));
    }
    if current == username.as_str() {
        return Ok(Ok(()));
    }
    let taken: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM usernames WHERE canonical = ?1)",
        [username.as_str()],
        |row| row.get(0),
    )?;
    if username.is_reserved() || taken {
        return Ok(Err(ErrorCode::UsernameUnavailable));
    }
    let next = revision.checked_add(1).ok_or(DbError::Storage)?;
    retire_username(tx, account, now)?;
    tx.execute(
        "INSERT INTO usernames (canonical, account_id) VALUES (?1, ?2)",
        params![username.as_str(), account.as_bytes()],
    )?;
    tx.execute(
        "UPDATE accounts SET revision = ?1 WHERE account_id = ?2",
        params![next, account.as_bytes()],
    )?;
    Ok(Ok(()))
}

fn retire_username(tx: &Transaction<'_>, account: FlowId, now: i64) -> Result<(), DbError> {
    let changed = tx.execute(
        "UPDATE usernames SET account_id = NULL, retired_at = ?1 WHERE account_id = ?2",
        params![now, account.as_bytes()],
    )?;
    if changed != 1 {
        return Err(DbError::Sqlite);
    }
    Ok(())
}

fn delete_account(tx: &Transaction<'_>, account: FlowId, now: i64) -> Result<(), DbError> {
    tx.execute(
        "UPDATE accounts SET deleted_at = max(?1, created_at), display_name = '', discoverable = 0
         WHERE account_id = ?2",
        params![now, account.as_bytes()],
    )?;
    retire_username(tx, account, now)?;
    revoke_account_sessions(tx, account, now)?;
    tx.execute(
        "UPDATE device_authorizations SET revoked_at = max(?1, authorized_at)
         WHERE account_id = ?2 AND revoked_at IS NULL",
        params![now, account.as_bytes()],
    )?;
    tx.execute(
        "DELETE FROM recovery_keys WHERE account_id = ?1",
        [account.as_bytes()],
    )?;
    Ok(())
}

fn read_mailbox(tx: &Transaction<'_>, account: FlowId) -> Result<DirectoryResponse, DbError> {
    let (revision, host, port): (i64, Option<String>, Option<u16>) = tx
        .query_row(
            "SELECT a.revision, p.hostname, p.port FROM accounts a
         LEFT JOIN mailbox_provider_preferences p USING (account_id)
         WHERE a.account_id = ?1 AND a.deleted_at IS NULL",
            [account.as_bytes()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or(DbError::AuthorizationRejected)?;
    let provider = match (host, port) {
        (None, None) => MailboxProvider::BuiltIn,
        (Some(host), Some(port)) => {
            MailboxProvider::Onion(OnionMailbox::new(&host, port).map_err(|_| DbError::Sqlite)?)
        }
        _ => return Err(DbError::Sqlite),
    };
    Ok(DirectoryResponse::Mailbox {
        revision: revision.try_into().map_err(|_| DbError::Sqlite)?,
        provider,
    })
}

fn directory_entry(row: &Row<'_>) -> rusqlite::Result<DirectoryEntry> {
    let malformed = |_| rusqlite::Error::InvalidQuery;
    Ok(DirectoryEntry {
        account: FlowId::new(row.get(0)?).map_err(malformed)?,
        username: Username::new(row.get::<_, String>(1)?.as_str()).map_err(malformed)?,
        display_name: DisplayName::new(row.get::<_, String>(2)?.as_str()).map_err(malformed)?,
        ownership_key: row.get(3)?,
    })
}
