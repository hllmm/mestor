use super::{BUSY_TIMEOUT, DbError};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use std::path::Path;

const APPLICATION_ID: i32 = i32::from_be_bytes(*b"MSTR");
const SCHEMA_VERSION: i32 = 8;
const ACCOUNTS: &str = include_str!("../../../../migrations/server/0001_accounts.sql");
const RECOVERY_KEYS: &str = include_str!("../../../../migrations/server/0002_recovery_keys.sql");
const MAINTENANCE: &str =
    include_str!("../../../../migrations/server/0003_account_maintenance.sql");
const MAILBOXES: &str = include_str!("../../../../migrations/server/0004_mailboxes.sql");
const INVITATIONS: &str = include_str!("../../../../migrations/server/0005_invitation_queue.sql");

const PREKEYS: &str = include_str!("../../../../migrations/server/0006_prekeys.sql");

const MESSAGING_IDENTITIES: &str =
    include_str!("../../../../migrations/server/0007_messaging_identities.sql");
const HANDOFFS: &str = include_str!("../../../../migrations/server/0008_handoffs.sql");

pub(super) fn validate_path(path: &Path) -> Result<(), DbError> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(DbError::InvalidPath);
    }
    Ok(())
}

fn schema_tag(connection: &Connection) -> Result<(i32, i32), DbError> {
    Ok((
        connection.pragma_query_value(None, "application_id", |row| row.get(0))?,
        connection.pragma_query_value(None, "user_version", |row| row.get(0))?,
    ))
}

pub(super) fn require_supported(connection: &Connection) -> Result<(), DbError> {
    if !matches!(
        schema_tag(connection)?,
        (APPLICATION_ID, 1..=SCHEMA_VERSION)
    ) {
        return Err(DbError::WrongSchema);
    }
    Ok(())
}

pub(super) fn open_writer(path: &Path) -> Result<Connection, DbError> {
    // Leave SQLite URI interpretation off for operator-supplied paths.
    let mut connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    connection.execute_batch(
        "PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF; PRAGMA synchronous = FULL;",
    )?;

    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version = match schema_tag(&transaction)? {
        (APPLICATION_ID, version @ 1..=SCHEMA_VERSION) => version,
        (0, 0) => {
            let empty = transaction.query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema)",
                [],
                |row| row.get::<_, bool>(0),
            )?;
            if !empty {
                return Err(DbError::WrongSchema);
            }
            transaction.execute_batch(ACCOUNTS)?;
            transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
            1
        }
        _ => return Err(DbError::WrongSchema),
    };
    if version < 2 {
        transaction.execute_batch(RECOVERY_KEYS)?;
    }
    if version < 3 {
        transaction.execute_batch(MAINTENANCE)?;
    }
    if version < 4 {
        transaction.execute_batch(MAILBOXES)?;
    }
    if version < 5 {
        transaction.execute_batch(INVITATIONS)?;
    }
    if version < 6 {
        transaction.execute_batch(PREKEYS)?;
    }
    if version < 7 {
        transaction.execute_batch(MESSAGING_IDENTITIES)?;
    }
    if version < 8 {
        transaction.execute_batch(HANDOFFS)?;
        transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    }
    transaction.commit()?;

    let journal: String =
        connection.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
    if !journal.eq_ignore_ascii_case("wal") {
        return Err(DbError::Storage);
    }
    connection.pragma_update(None, "wal_autocheckpoint", 1000)?;
    Ok(connection)
}
