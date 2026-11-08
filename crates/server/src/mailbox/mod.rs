#[cfg(feature = "registration-qualification")]
mod ack;
#[cfg(feature = "registration-qualification")]
mod capability;
mod expiry;
#[cfg(feature = "registration-qualification")]
mod prekeys;
mod quota;
#[cfg(feature = "registration-qualification")]
mod store;

pub(crate) use expiry::purge_owner;
pub use quota::Limits;

#[cfg(feature = "registration-qualification")]
use crate::{
    captcha::unix_seconds,
    db::{Database, DbError},
};
#[cfg(feature = "registration-qualification")]
use mestor_protocol::{
    error::ErrorCode,
    mailbox::{MailboxRequest, MailboxResponse},
};
#[cfg(feature = "registration-qualification")]
use mestor_service_channel::BoundContext;

#[cfg(feature = "registration-qualification")]
pub(crate) async fn handle(
    database: &Database,
    limits: Limits,
    binding: Option<BoundContext>,
    request: MailboxRequest,
) -> Result<MailboxResponse, ErrorCode> {
    database
        .transaction(move |tx| {
            let now = unix_seconds()?;
            match request {
                MailboxRequest::Manage {
                    token,
                    action,
                    proof,
                } => {
                    let binding = binding.as_ref().ok_or(DbError::AuthorizationRejected)?;
                    capability::manage(tx, binding, &token, action, &proof, now)
                }
                MailboxRequest::Submit {
                    capability,
                    submission,
                    created_at,
                    envelope,
                } => {
                    let grant = capability::authorize(tx, &capability.digest(), None)?;
                    store::submit(tx, grant, submission, created_at, envelope, now, limits)
                }
                MailboxRequest::Fetch { capability, after } => {
                    let grant = capability::authorize(tx, &capability.digest(), Some(3))?;
                    Ok(Ok(store::fetch(tx, &grant.owner, 2, after, now, limits)?))
                }
                MailboxRequest::FetchInvitations { capability, after } => {
                    let grant = capability::authorize(tx, &capability.digest(), Some(3))?;
                    Ok(Ok(store::fetch(tx, &grant.owner, 1, after, now, limits)?))
                }
                MailboxRequest::ClaimPrekey { capability, claim } => {
                    let digest = capability.digest();
                    let grant = capability::authorize(tx, &digest, None)?;
                    prekeys::claim(tx, grant, &digest, claim, now)
                }
                MailboxRequest::Ack {
                    capability,
                    sequence,
                    digest,
                } => {
                    let grant = capability::authorize(tx, &capability.digest(), Some(4))?;
                    Ok(Ok(ack::acknowledge(tx, &grant.owner, sequence, digest)?))
                }
            }
        })
        .await
        .map_err(|error| match error {
            DbError::AuthorizationRejected => ErrorCode::MailboxUnavailable,
            DbError::Busy => ErrorCode::Busy,
            _ => ErrorCode::Internal,
        })?
}

#[cfg(feature = "registration-qualification")]
pub(crate) async fn expire(database: &Database, limits: Limits) -> Result<(), DbError> {
    database
        .transaction(move |tx| {
            let now = unix_seconds()?;
            expiry::expire(tx, now, limits.cleanup_items)?;
            prekeys::expire(tx, now, limits.cleanup_items)
        })
        .await
}
