mod identity;
mod invitation;
mod secrets;
mod state;

pub use identity::{Fingerprint, IDENTITY_BYTES, Identity, InviteLink, contact_route};
pub use invitation::{Action, Invitation, OpenedInvitation, SignalStores};
pub use state::{Contact, Direction, PendingInvitation, State, Store};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Malformed,
    Expired,
    IdentityChanged,
    InvalidSignature,
    InvalidTransition,
    Conflict,
    Capacity,
    Storage,
    Encryption,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

pub(crate) const INVITATION_SECONDS: u64 = 7 * 24 * 60 * 60;

pub(crate) fn expiry(expires_at: u64, now: u64) -> Result<(), Error> {
    if expires_at <= now || expires_at - now > INVITATION_SECONDS {
        Err(Error::Expired)
    } else {
        Ok(())
    }
}
