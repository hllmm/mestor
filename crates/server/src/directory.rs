//! Exact directory discovery for active device sessions.
use crate::{
    captcha::unix_seconds,
    db::{Database, DbError},
    login::{live_session, wire_error},
};
use mestor_authentication::opaque::verify_device;
use mestor_protocol::{
    account::{FlowId, Username},
    authentication::{AuthenticationResponse, SessionScope},
    directory::{
        DirectoryAction, DirectoryEntry, DirectoryRequest, DirectoryResponse, DisplayName,
    },
    error::ErrorCode,
};
use mestor_service_channel::BoundContext;
use rusqlite::{OptionalExtension, Row, params};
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
        let live = live_session(tx, &hash, unix_seconds()?)?;
        if live.scope != SessionScope::Device {
            return Err(DbError::AuthorizationRejected);
        }
        verify_device(&live.key, &message, &request.proof).map_err(|_| DbError::AuthorizationRejected)?;
        budget.admit(live.account)?;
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
            DirectoryAction::Own => {}
            DirectoryAction::Update { expected_revision, display_name, discoverable } => {
                let revision = i64::try_from(expected_revision).map_err(|_| DbError::AuthorizationRejected)?;
                let next = revision.checked_add(1).ok_or(DbError::Storage)?;
                let changed = tx.execute(
                    "UPDATE accounts SET revision = ?1, display_name = ?2, discoverable = ?3
                     WHERE account_id = ?4 AND revision = ?5 AND deleted_at IS NULL",
                    params![next, display_name.as_str(), discoverable, live.account.as_bytes(), revision],
                )?;
                if changed == 0 {
                    return Ok(Err(ErrorCode::RevisionConflict));
                }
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

fn directory_entry(row: &Row<'_>) -> rusqlite::Result<DirectoryEntry> {
    let malformed = |_| rusqlite::Error::InvalidQuery;
    Ok(DirectoryEntry {
        account: FlowId::new(row.get(0)?).map_err(malformed)?,
        username: Username::new(row.get::<_, String>(1)?.as_str()).map_err(malformed)?,
        display_name: DisplayName::new(row.get::<_, String>(2)?.as_str()).map_err(malformed)?,
        ownership_key: row.get(3)?,
    })
}
