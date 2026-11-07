//! Registration-only challenge and grant storage.
use crate::db::{Database, DbError};
use mestor_captcha::{Puzzle, accepts};
use mestor_protocol::{
    account::FlowId,
    captcha::{CaptchaRequest, CaptchaResponse, GrantToken, RegistrationScope, TTL_SECONDS, Turn},
    error::ErrorCode,
};
use rusqlite::{OptionalExtension, Transaction, params};
use sha2::{Digest, Sha256};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;

const MAX_CHALLENGES: i64 = 256;
const MAX_GRANTS: i64 = 256;
const MAX_RENDER_JOBS: usize = 4;
pub(crate) const CONNECTION_CAPTCHA_BUDGET: u8 = 8;

pub struct CaptchaService {
    database: Arc<Database>,
    renders: Arc<Semaphore>,
}

impl CaptchaService {
    pub fn new(database: Arc<Database>) -> Self {
        Self {
            database,
            renders: Arc::new(Semaphore::new(MAX_RENDER_JOBS)),
        }
    }

    pub async fn handle(&self, request: CaptchaRequest) -> Result<CaptchaResponse, ErrorCode> {
        match request {
            CaptchaRequest::Start(scope) => self.start(scope).await,
            CaptchaRequest::Solve {
                scope,
                challenge,
                turn,
            } => solve(&self.database, scope, challenge, turn)
                .await
                .map(CaptchaResponse::Granted)
                .map_err(wire_error),
        }
    }

    async fn start(&self, scope: RegistrationScope) -> Result<CaptchaResponse, ErrorCode> {
        let permit = self
            .renders
            .clone()
            .try_acquire_owned()
            .map_err(|_| ErrorCode::Busy)?;
        let puzzle = Puzzle::generate().map_err(|_| ErrorCode::Internal)?;
        let id = puzzle.id();
        let parameters = [1, puzzle.solution().steps()];
        let operation = scope.operation();
        let context = scope.commitment();
        self.database
            .transaction(move |tx| {
                let now = unix_seconds()?;
                prune(tx, now)?;
                let full_or_exists: bool = tx.query_row(
                    "SELECT (SELECT count(*) FROM captcha_challenges) >= ?1 OR EXISTS (
                    SELECT 1 FROM captcha_challenges
                    WHERE operation_id = ?2 AND context_hash = ?3 AND expires_at > ?4
                ) OR EXISTS (
                    SELECT 1 FROM registration_authorizations
                    WHERE operation_id = ?2 AND context_hash = ?3 AND expires_at > ?4
                )",
                    params![MAX_CHALLENGES, operation.as_bytes(), context, now],
                    |row| row.get(0),
                )?;
                if full_or_exists {
                    return Err(DbError::Busy);
                }
                tx.execute(
                    "INSERT INTO captcha_challenges
                    (challenge_id, operation_id, context_hash, parameters, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        id.as_bytes(),
                        operation.as_bytes(),
                        context,
                        parameters,
                        now,
                        expiry(now)?
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(wire_error)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            CaptchaResponse::Challenge(puzzle.render())
        })
        .await
        .map_err(|_| ErrorCode::Internal)
    }
}

async fn solve(
    database: &Database,
    scope: RegistrationScope,
    challenge: FlowId,
    submitted: Turn,
) -> Result<GrantToken, DbError> {
    let operation = scope.operation();
    let context = scope.commitment();
    database.transaction(move |tx| {
        let now = unix_seconds()?;
        let parameters: Option<Vec<u8>> = tx.query_row(
            "SELECT parameters FROM captcha_challenges
             WHERE challenge_id = ?1 AND operation_id = ?2 AND context_hash = ?3
               AND created_at <= ?4 AND expires_at > ?4 AND solved_at IS NULL AND attempts_remaining > 0",
            params![challenge.as_bytes(), operation.as_bytes(), context, now],
            |row| row.get(0),
        ).optional()?;
        let Some(parameters) = parameters else {
            return Ok(None);
        };
        let [1, expected] = parameters.as_slice() else {
            return Err(DbError::Sqlite);
        };
        let expected = Turn::new(*expected).map_err(|_| DbError::Sqlite)?;
        if !accepts(expected, submitted) {
            tx.execute(
                "UPDATE captcha_challenges SET attempts_remaining = attempts_remaining - 1 WHERE challenge_id = ?1",
                [challenge.as_bytes()],
            )?;
            return Ok(None);
        }
        prune(tx, now)?;
        let token = insert_grant(tx, operation, context, Some(challenge), now)?;
        tx.execute(
            "UPDATE captcha_challenges SET solved_at = ?1 WHERE challenge_id = ?2",
            params![now, challenge.as_bytes()],
        )?;
        Ok(Some(token))
    }).await?.ok_or(DbError::AuthorizationRejected)
}

/// Issue a grant after local operator approval of this operation and commitment.
pub async fn issue_operator_grant(
    database: &Database,
    operation: FlowId,
    commitment: [u8; 32],
) -> Result<GrantToken, DbError> {
    if commitment == [0; 32] {
        return Err(DbError::AuthorizationRejected);
    }
    database
        .transaction(move |tx| {
            let now = unix_seconds()?;
            prune(tx, now)?;
            insert_grant(tx, operation, commitment, None, now)
        })
        .await
}

/// Call inside the account creation transaction. An error must abort that
/// transaction. The caller supplies the actual client scope and token.
pub fn consume_grant(
    tx: &Transaction<'_>,
    scope: &RegistrationScope,
    token: &GrantToken,
) -> Result<(), DbError> {
    let now = unix_seconds()?;
    let changed = tx.execute(
        "UPDATE registration_authorizations SET consumed_at = ?1
         WHERE token_hash = ?2 AND operation_id = ?3 AND context_hash = ?4
           AND consumed_at IS NULL AND created_at <= ?1 AND expires_at > ?1",
        params![
            now,
            token_hash(token),
            scope.operation().as_bytes(),
            scope.commitment()
        ],
    )?;
    if changed != 1 {
        return Err(DbError::AuthorizationRejected);
    }
    Ok(())
}

#[cfg(feature = "registration-qualification")]
pub(crate) async fn check_grant(
    database: &Database,
    scope: RegistrationScope,
    token: GrantToken,
) -> Result<(), DbError> {
    database
        .transaction(move |connection| {
            let valid: bool = connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM registration_authorizations
             WHERE token_hash = ?1 AND operation_id = ?2 AND context_hash = ?3
               AND consumed_at IS NULL AND created_at <= ?4 AND expires_at > ?4)",
                params![
                    token_hash(&token),
                    scope.operation().as_bytes(),
                    scope.commitment(),
                    unix_seconds()?
                ],
                |row| row.get(0),
            )?;
            if valid {
                Ok(())
            } else {
                Err(DbError::AuthorizationRejected)
            }
        })
        .await
}

fn insert_grant(
    tx: &Transaction<'_>,
    operation: FlowId,
    context: [u8; 32],
    challenge: Option<FlowId>,
    now: i64,
) -> Result<GrantToken, DbError> {
    let full_or_exists: bool = tx.query_row(
        "SELECT (SELECT count(*) FROM registration_authorizations) >= ?1 OR EXISTS (
            SELECT 1 FROM registration_authorizations
            WHERE operation_id = ?2 AND context_hash = ?3 AND expires_at > ?4
        )",
        params![MAX_GRANTS, operation.as_bytes(), context, now],
        |row| row.get(0),
    )?;
    if full_or_exists {
        return Err(DbError::Busy);
    }
    let mut random = [0; 32];
    getrandom::fill(&mut random).map_err(|_| DbError::Storage)?;
    let token = GrantToken::new(random).map_err(|_| DbError::Storage)?;
    let source = if challenge.is_some() {
        "captcha"
    } else {
        "operator"
    };
    tx.execute(
        "INSERT INTO registration_authorizations
            (token_hash, challenge_id, operation_id, context_hash, source, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            token_hash(&token),
            challenge.as_ref().map(FlowId::as_bytes),
            operation.as_bytes(),
            context,
            source,
            now,
            expiry(now)?,
        ],
    )?;
    Ok(token)
}

fn prune(tx: &Transaction<'_>, now: i64) -> Result<(), DbError> {
    tx.execute(
        "DELETE FROM registration_authorizations WHERE token_hash IN (
            SELECT token_hash FROM registration_authorizations WHERE expires_at <= ?1
            ORDER BY expires_at LIMIT 32
        )",
        [now],
    )?;
    tx.execute(
        "DELETE FROM captcha_challenges WHERE challenge_id IN (
            SELECT c.challenge_id FROM captcha_challenges AS c
            WHERE c.expires_at <= ?1 AND NOT EXISTS (
                SELECT 1 FROM registration_authorizations AS a WHERE a.challenge_id = c.challenge_id
            )
            ORDER BY c.expires_at LIMIT 32
        )",
        [now],
    )?;
    Ok(())
}

fn token_hash(token: &GrantToken) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"Mestor/registration-token/v1\0");
    hash.update(token.as_bytes());
    hash.finalize().into()
}

pub(crate) fn unix_seconds() -> Result<i64, DbError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DbError::Storage)?
        .as_secs()
        .try_into()
        .map_err(|_| DbError::Storage)
}

fn expiry(now: i64) -> Result<i64, DbError> {
    now.checked_add(TTL_SECONDS).ok_or(DbError::Storage)
}

fn wire_error(error: DbError) -> ErrorCode {
    match error {
        DbError::AuthorizationRejected => ErrorCode::CaptchaRejected,
        DbError::Busy => ErrorCode::Busy,
        _ => ErrorCode::Internal,
    }
}
