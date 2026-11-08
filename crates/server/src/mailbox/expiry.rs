use crate::db::DbError;
use rusqlite::{Transaction, params};

/// Account deletion drains mailbox rows before removing the account FK.
pub(crate) fn purge_owner(
    tx: &Transaction<'_>,
    owner: &[u8; 16],
    limit: i64,
) -> Result<bool, DbError> {
    tx.execute(
        "DELETE FROM mailbox_entries WHERE sequence IN (
            SELECT sequence FROM mailbox_entries WHERE owner = ?1 ORDER BY sequence LIMIT ?2
        )",
        params![owner, limit],
    )?;
    tx.execute(
        "DELETE FROM mailbox_capabilities WHERE digest IN (
            SELECT digest FROM mailbox_capabilities WHERE owner = ?1 LIMIT ?2
        )",
        params![owner, limit],
    )?;
    tx.execute(
        "DELETE FROM mailbox_contacts WHERE owner = ?1 AND contact IN (
            SELECT contact FROM mailbox_contacts WHERE owner = ?1 ORDER BY contact LIMIT ?2
        )",
        params![owner, limit],
    )?;
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM mailbox_entries WHERE owner = ?1)
          OR EXISTS(SELECT 1 FROM mailbox_capabilities WHERE owner = ?1)
          OR EXISTS(SELECT 1 FROM mailbox_contacts WHERE owner = ?1)",
        [owner],
        |row| row.get(0),
    )?)
}

#[cfg(feature = "registration-qualification")]
pub(super) fn expire(tx: &Transaction<'_>, now: i64, limit: i64) -> Result<(), DbError> {
    let purged = tx.execute(
        "DELETE FROM mailbox_entries WHERE sequence IN (
            SELECT sequence FROM mailbox_entries WHERE purge_at <= ?1 ORDER BY purge_at, sequence LIMIT ?2
        )",
        params![now, limit],
    )?;
    if (purged as i64) < limit {
        tx.execute(
            "UPDATE mailbox_entries SET ciphertext = NULL WHERE sequence IN (
                SELECT sequence FROM mailbox_entries WHERE ciphertext IS NOT NULL AND expires_at <= ?1
                ORDER BY expires_at, sequence LIMIT ?2
            )",
            params![now, limit - purged as i64],
        )?;
    }
    Ok(())
}
