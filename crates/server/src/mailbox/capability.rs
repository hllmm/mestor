use crate::{db::DbError, login::live_session};
use mestor_authentication::opaque::verify_device;
use mestor_protocol::{
    authentication::{SessionScope, SessionToken},
    error::ErrorCode,
    mailbox::{MailboxResponse, ManageAction},
};
use mestor_service_channel::BoundContext;
use rusqlite::{OptionalExtension, Transaction, params};

use super::quota::{MAX_GLOBAL_GRANTS, MAX_OWNER_GRANTS};

pub(super) struct Grant {
    pub owner: [u8; 16],
    pub scope: i64,
    pub generation: i64,
    pub contact: [u8; 16],
}

pub(super) fn authorize(
    tx: &Transaction<'_>,
    digest: &[u8; 32],
    scope: Option<i64>,
) -> Result<Grant, DbError> {
    tx.query_row(
        "SELECT m.owner, m.scope, m.contact, m.generation
         FROM mailbox_capabilities m JOIN accounts a ON a.account_id = m.owner
         JOIN device_authorizations d ON d.account_id = m.owner AND d.generation = m.generation
         WHERE m.digest = ?1 AND m.revoked = 0 AND a.deleted_at IS NULL AND d.revoked_at IS NULL
           AND ((?2 IS NULL AND m.scope IN (1, 2)) OR m.scope = ?2)
           AND (m.scope > 2 OR EXISTS(SELECT 1 FROM mailbox_contacts c
                WHERE c.owner = m.owner AND c.contact = m.contact AND c.blocked = 0))",
        params![digest, scope],
        |row| {
            Ok(Grant {
                owner: row.get(0)?,
                scope: row.get(1)?,
                contact: row.get(2)?,
                generation: row.get(3)?,
            })
        },
    )
    .optional()?
    .ok_or(DbError::AuthorizationRejected)
}

pub(super) fn manage(
    tx: &Transaction<'_>,
    binding: &BoundContext,
    token: &SessionToken,
    action: ManageAction,
    proof: &[u8; 64],
    now: i64,
) -> Result<Result<MailboxResponse, ErrorCode>, DbError> {
    let live = live_session(tx, &token.digest(), now)?;
    let Some(generation) = live
        .generation
        .filter(|_| live.scope == SessionScope::Device)
    else {
        return Err(DbError::AuthorizationRejected);
    };
    verify_device(
        &live.key,
        &action.proof_message(binding.as_bytes(), token),
        proof,
    )
    .map_err(|_| DbError::AuthorizationRejected)?;
    let owner = live.account.as_bytes();
    match action {
        ManageAction::Install { scope, digest } => {
            if digest == [0; 32] {
                return Ok(Err(ErrorCode::MalformedPayload));
            }
            let contact = scope.contact().map_or([0; 16], |id| *id.as_bytes());
            let prior = tx.query_row(
                "SELECT owner = ?2 AND generation = ?3 AND scope = ?4 AND contact = ?5 AND revoked = 0
                 FROM mailbox_capabilities WHERE digest = ?1",
                params![digest, owner, generation, scope.selector(), contact],
                |row| row.get::<_, bool>(0),
            ).optional()?;
            if let Some(same) = prior {
                return if same {
                    Ok(Ok(MailboxResponse::Managed))
                } else {
                    Err(DbError::AuthorizationRejected)
                };
            }
            if !space_for_grant(tx, owner, false)? {
                return Ok(Err(ErrorCode::MailboxQuota));
            }
            if scope.contact().is_some() && !reserve_contact(tx, owner, &contact, false)? {
                return Ok(Err(ErrorCode::MailboxQuota));
            }
            tx.execute(
                "INSERT INTO mailbox_capabilities(digest, owner, generation, scope, contact) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![digest, owner, generation, scope.selector(), contact],
            )?;
        }
        ManageAction::Revoke { digest } => {
            tx.execute(
                "UPDATE mailbox_capabilities SET revoked = 1 WHERE digest = ?1 AND owner = ?2",
                params![digest, owner],
            )?;
        }
        ManageAction::PublishPrekey { created_at, bundle } => {
            return super::prekeys::publish(tx, owner, generation, created_at, now, &bundle);
        }
        ManageAction::Block { contact } => {
            if !reserve_contact(tx, owner, contact.as_bytes(), true)? {
                return Ok(Err(ErrorCode::MailboxQuota));
            }
            tx.execute(
                "UPDATE mailbox_capabilities SET revoked = 1 WHERE owner = ?1 AND contact = ?2 AND revoked = 0",
                params![owner, contact.as_bytes()],
            )?;
        }
    }
    Ok(Ok(MailboxResponse::Managed))
}

// Reserve the contact row when granting submit access so blocking an existing
// contact is possible even after reaching the contact metadata ceiling.
fn reserve_contact(
    tx: &Transaction<'_>,
    owner: &[u8; 16],
    contact: &[u8; 16],
    block: bool,
) -> Result<bool, DbError> {
    let existing: Option<bool> = tx
        .query_row(
            "SELECT blocked FROM mailbox_contacts WHERE owner = ?1 AND contact = ?2",
            params![owner, contact],
            |row| row.get(0),
        )
        .optional()?;
    match (existing, block) {
        (Some(true), false) => return Err(DbError::AuthorizationRejected),
        (Some(false), true) => {
            tx.execute(
                "UPDATE mailbox_contacts SET blocked = 1 WHERE owner = ?1 AND contact = ?2",
                params![owner, contact],
            )?;
        }
        (Some(_), _) => {}
        (None, _) => {
            if !space_for_grant(tx, owner, true)? {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO mailbox_contacts(owner, contact, blocked) VALUES (?1, ?2, ?3)",
                params![owner, contact, block],
            )?;
        }
    }
    Ok(true)
}

fn space_for_grant(
    tx: &Transaction<'_>,
    owner: &[u8; 16],
    contacts: bool,
) -> Result<bool, DbError> {
    let sql = if contacts {
        "SELECT (SELECT count(*) FROM mailbox_contacts WHERE owner = ?1), (SELECT count(*) FROM mailbox_contacts)"
    } else {
        "SELECT (SELECT count(*) FROM mailbox_capabilities WHERE owner = ?1), (SELECT count(*) FROM mailbox_capabilities)"
    };
    let (local, global): (i64, i64) =
        tx.query_row(sql, [owner], |row| Ok((row.get(0)?, row.get(1)?)))?;
    Ok(local < MAX_OWNER_GRANTS && global < MAX_GLOBAL_GRANTS)
}
