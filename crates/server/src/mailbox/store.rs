use crate::db::DbError;
use mestor_protocol::{
    account::FlowId,
    error::ErrorCode,
    mailbox::{Delivery, Envelope, MailboxResponse, Page, RETRY_SECONDS, Receipt},
};
use rusqlite::{OptionalExtension, Row, Transaction, params};

use super::{Limits, capability::Grant, quota};

const RECEIPT_SECONDS: i64 = 14 * 24 * 60 * 60;
const MAX_CLOCK_SKEW: u64 = 300;

pub(super) fn submit(
    tx: &Transaction<'_>,
    grant: Grant,
    submission: FlowId,
    created_at: u64,
    envelope: Envelope,
    now: i64,
    limits: Limits,
) -> Result<Result<MailboxResponse, ErrorCode>, DbError> {
    let current = now as u64;
    if created_at == 0
        || created_at > current.saturating_add(MAX_CLOCK_SKEW)
        || current.saturating_sub(created_at) >= RETRY_SECONDS
    {
        return Ok(Err(ErrorCode::SubmissionExpired));
    }
    let digest = envelope.digest();
    let prior = tx
        .query_row(
            "SELECT sequence, digest, expires_at, accepted_at FROM mailbox_entries
         WHERE owner = ?1 AND scope = ?2 AND contact = ?3 AND submission = ?4",
            params![
                grant.owner,
                grant.scope,
                grant.contact,
                submission.as_bytes()
            ],
            |row| Ok((receipt(row)?, row.get::<_, i64>(3)?)),
        )
        .optional()?;
    if let Some((prior, accepted_at)) = prior {
        if now.saturating_sub(accepted_at) >= RETRY_SECONDS as i64 {
            return Ok(Err(ErrorCode::SubmissionExpired));
        }
        return Ok(if prior.digest == digest {
            Ok(MailboxResponse::Submitted(prior))
        } else {
            Err(ErrorCode::SubmissionConflict)
        });
    }
    if !quota::available(
        tx,
        &grant.owner,
        grant.scope,
        envelope.as_bytes().len() as i64,
        limits,
    )? {
        return Ok(Err(ErrorCode::MailboxQuota));
    }
    let expires_at = now
        .checked_add(limits.retention_seconds)
        .ok_or(DbError::Storage)?;
    let purge_at = now.checked_add(RECEIPT_SECONDS).ok_or(DbError::Storage)?;
    let sequence: i64 = tx.query_row(
        "INSERT INTO mailbox_entries(owner, scope, contact, submission, digest, accepted_at, expires_at, purge_at, ciphertext)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) RETURNING sequence",
        params![grant.owner, grant.scope, grant.contact, submission.as_bytes(), digest, now, expires_at, purge_at, envelope.as_bytes()],
        |row| row.get(0),
    )?;
    Ok(Ok(MailboxResponse::Submitted(Receipt {
        sequence: sequence as u64,
        digest,
        expires_at: expires_at as u64,
    })))
}

pub(super) fn fetch(
    tx: &Transaction<'_>,
    owner: &[u8; 16],
    scope: i64,
    after: u64,
    now: i64,
    limits: Limits,
) -> Result<MailboxResponse, DbError> {
    let after = i64::try_from(after).map_err(|_| DbError::AuthorizationRejected)?;
    let mut statement = tx.prepare(
        "SELECT sequence, digest, expires_at, length(ciphertext), ciphertext
         FROM mailbox_entries
         WHERE owner = ?1 AND scope = ?2 AND sequence > ?3 AND expires_at > ?4 AND ciphertext IS NOT NULL
         ORDER BY sequence LIMIT ?5",
    )?;
    let mut rows = statement.query(params![owner, scope, after, now, limits.fetch_items + 1])?;
    let mut items = Vec::new();
    let mut bytes = 0;
    let mut more = false;
    while let Some(row) = rows.next()? {
        let size: i64 = row.get(3)?;
        if items.len() == limits.fetch_items as usize || bytes + size > limits.fetch_bytes {
            more = true;
            break;
        }
        let envelope = Envelope::new(row.get(4)?).map_err(|_| DbError::Sqlite)?;
        items.push(Delivery {
            receipt: receipt(row)?,
            envelope,
        });
        bytes += size;
    }
    let page = Page::new(items, more).map_err(|_| DbError::Sqlite)?;
    Ok(MailboxResponse::Page(page))
}

fn receipt(row: &Row<'_>) -> rusqlite::Result<Receipt> {
    Ok(Receipt {
        sequence: row.get::<_, i64>(0)? as u64,
        digest: row.get(1)?,
        expires_at: row.get::<_, i64>(2)? as u64,
    })
}
