use super::{Database, DbError};
use rusqlite::{OptionalExtension, Transaction, params};

const ROWS_PER_TABLE: i64 = 32;

impl Database {
    /// Process one batch for the oldest deleted account. The tombstone is the
    /// persistent work item and survives a failed transaction or process restart.
    pub async fn purge_deleted_batch(&self) -> Result<bool, DbError> {
        self.transaction(purge_batch).await
    }
}

fn purge_batch(tx: &Transaction<'_>) -> Result<bool, DbError> {
    let account: Option<[u8; 16]> = tx.query_row(
        "SELECT account_id FROM accounts WHERE deleted_at IS NOT NULL ORDER BY deleted_at, account_id LIMIT 1",
        [], |row| row.get(0),
    ).optional()?;
    let Some(account) = account else {
        return Ok(false);
    };
    tx.execute(
        "DELETE FROM sessions WHERE token_hash IN (
            SELECT token_hash FROM sessions WHERE account_id = ?1
            ORDER BY device_generation, token_hash LIMIT ?2
        )",
        params![account, ROWS_PER_TABLE],
    )?;
    tx.execute(
        "DELETE FROM operation_receipts WHERE (scope_hash, operation_id) IN (
            SELECT scope_hash, operation_id FROM operation_receipts WHERE account_id = ?1
            ORDER BY scope_hash, operation_id LIMIT ?2
        )",
        params![account, ROWS_PER_TABLE],
    )?;
    // A device deletion can cascade to sessions. Drain the sessions first.
    let sessions_left: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sessions WHERE account_id = ?1)",
        [account],
        |row| row.get(0),
    )?;
    if !sessions_left {
        tx.execute(
            "DELETE FROM device_authorizations WHERE (account_id, generation) IN (
                SELECT account_id, generation FROM device_authorizations
                WHERE account_id = ?1 ORDER BY generation LIMIT ?2
            )",
            params![account, ROWS_PER_TABLE],
        )?;
    }
    // The credential's dependent backup and each of the other records are
    // individually bounded to one row per account.
    tx.execute(
        "DELETE FROM opaque_credentials WHERE account_id = ?1",
        [account],
    )?;
    tx.execute(
        "DELETE FROM public_identities WHERE account_id = ?1",
        [account],
    )?;
    tx.execute("DELETE FROM recovery_keys WHERE account_id = ?1", [account])?;
    tx.execute(
        "DELETE FROM mailbox_provider_preferences WHERE account_id = ?1",
        [account],
    )?;
    let other_rows_left: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM device_authorizations WHERE account_id = ?1)
             OR EXISTS(SELECT 1 FROM operation_receipts WHERE account_id = ?1)",
        [account],
        |row| row.get(0),
    )?;
    let mailbox_rows_left = crate::mailbox::purge_owner(tx, &account, ROWS_PER_TABLE)?;
    if !sessions_left && !other_rows_left && !mailbox_rows_left {
        tx.execute("DELETE FROM accounts WHERE account_id = ?1", [account])?;
    }
    Ok(true)
}
