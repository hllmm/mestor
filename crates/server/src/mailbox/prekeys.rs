use super::capability::Grant;
use crate::db::DbError;
use mestor_protocol::{
    account::FlowId,
    error::ErrorCode,
    mailbox::{MailboxResponse, RETRY_SECONDS},
    prekeys::PublicPrekey,
};
use rusqlite::{OptionalExtension, Transaction, params};

const MAX_DEVICE: i64 = 128;
const MAX_GLOBAL: i64 = 4096;
const MAX_CLOCK_SKEW: i64 = 300;

pub(super) fn publish(
    tx: &Transaction<'_>,
    owner: &[u8; 16],
    generation: i64,
    created_at: u64,
    now: i64,
    bundle: &PublicPrekey,
) -> Result<Result<MailboxResponse, ErrorCode>, DbError> {
    let Ok(created_at) = i64::try_from(created_at) else {
        return Ok(Err(ErrorCode::MalformedPayload));
    };
    if created_at <= 0
        || created_at > now.saturating_add(MAX_CLOCK_SKEW)
        || now.saturating_sub(created_at) >= RETRY_SECONDS as i64
    {
        return Ok(Err(ErrorCode::SubmissionExpired));
    }
    let key = bundle.id();
    let existing = tx
        .query_row(
            "SELECT created_at = ?4 AND bundle = ?5 FROM prekey_bundles
         WHERE owner = ?1 AND generation = ?2 AND key_id = ?3",
            params![
                owner,
                generation,
                key,
                created_at,
                bundle.as_bytes().as_slice()
            ],
            |row| row.get::<_, bool>(0),
        )
        .optional()?;
    if let Some(same) = existing {
        return Ok(if same {
            Ok(MailboxResponse::Managed)
        } else {
            Err(ErrorCode::SubmissionConflict)
        });
    }
    let last: Option<u32> = tx
        .query_row(
            "SELECT last_id FROM prekey_heads WHERE owner = ?1 AND generation = ?2",
            params![owner, generation],
            |row| row.get(0),
        )
        .optional()?;
    if last.is_some_and(|last| key <= last) {
        return Ok(Err(ErrorCode::SubmissionExpired));
    }
    let (device, global): (i64, i64) = tx.query_row(
        "SELECT (SELECT count(*) FROM prekey_bundles WHERE owner = ?1 AND generation = ?2),
                (SELECT count(*) FROM prekey_bundles)",
        params![owner, generation],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if device >= MAX_DEVICE || global >= MAX_GLOBAL {
        return Ok(Err(ErrorCode::MailboxQuota));
    }
    let expiry = created_at
        .checked_add(RETRY_SECONDS as i64)
        .ok_or(DbError::Storage)?;
    tx.execute(
        "INSERT INTO prekey_heads VALUES (?1, ?2, ?3)
         ON CONFLICT(owner, generation) DO UPDATE SET last_id = excluded.last_id",
        params![owner, generation, key],
    )?;
    tx.execute(
        "INSERT INTO prekey_bundles(owner, generation, key_id, created_at, expires_at, bundle)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            owner,
            generation,
            key,
            created_at,
            expiry,
            bundle.as_bytes().as_slice()
        ],
    )?;
    Ok(Ok(MailboxResponse::Managed))
}

pub(super) fn claim(
    tx: &Transaction<'_>,
    grant: Grant,
    claimant: &[u8; 32],
    claim: FlowId,
    now: i64,
) -> Result<Result<MailboxResponse, ErrorCode>, DbError> {
    let existing = tx
        .query_row(
            "SELECT bundle, expires_at FROM prekey_bundles
         WHERE owner = ?1 AND generation = ?2 AND claimant = ?3 AND claim = ?4",
            params![grant.owner, grant.generation, claimant, claim.as_bytes()],
            |row| Ok((row.get(0)?, row.get::<_, i64>(1)?)),
        )
        .optional()?;
    let raw: Option<Vec<u8>> = match existing {
        Some((raw, expiry)) if expiry > now => Some(raw),
        Some(_) => return Ok(Err(ErrorCode::SubmissionExpired)),
        None => tx
            .query_row(
                "UPDATE prekey_bundles SET claimant = ?3, claim = ?4 WHERE sequence = (
                SELECT sequence FROM prekey_bundles WHERE owner = ?1 AND generation = ?2
                  AND claim IS NULL AND expires_at > ?5 ORDER BY key_id LIMIT 1
            ) RETURNING bundle",
                params![
                    grant.owner,
                    grant.generation,
                    claimant,
                    claim.as_bytes(),
                    now
                ],
                |row| row.get(0),
            )
            .optional()?,
    };
    let Some(raw) = raw else {
        return Ok(Err(ErrorCode::MailboxUnavailable));
    };
    let bundle = PublicPrekey::new(raw.try_into().map_err(|_| DbError::Storage)?)
        .map_err(|_| DbError::Storage)?;
    Ok(Ok(MailboxResponse::ClaimedPrekey(bundle)))
}

pub(super) fn expire(tx: &Transaction<'_>, now: i64, limit: i64) -> Result<(), DbError> {
    tx.execute(
        "DELETE FROM prekey_bundles WHERE sequence IN (
            SELECT sequence FROM prekey_bundles WHERE expires_at <= ?1 ORDER BY expires_at, sequence LIMIT ?2
        )",
        params![now, limit],
    )?;
    Ok(())
}
