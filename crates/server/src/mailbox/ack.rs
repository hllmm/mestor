use crate::db::DbError;
use mestor_protocol::mailbox::MailboxResponse;
use rusqlite::{OptionalExtension, Transaction, params};

pub(super) fn acknowledge(
    tx: &Transaction<'_>,
    owner: &[u8; 16],
    sequence: u64,
    digest: [u8; 32],
) -> Result<MailboxResponse, DbError> {
    let sequence = i64::try_from(sequence).map_err(|_| DbError::AuthorizationRejected)?;
    let exists = tx
        .query_row(
            "SELECT ciphertext IS NOT NULL FROM mailbox_entries
         WHERE sequence = ?1 AND owner = ?2 AND digest = ?3",
            params![sequence, owner, digest],
            |row| row.get::<_, bool>(0),
        )
        .optional()?
        .ok_or(DbError::AuthorizationRejected)?;
    if exists {
        tx.execute(
            "UPDATE mailbox_entries SET ciphertext = NULL WHERE sequence = ?1",
            [sequence],
        )?;
    }
    Ok(MailboxResponse::Acked)
}
