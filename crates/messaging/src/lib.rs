mod crypto_adapter;
mod prekeys;
mod protection;
mod store;
pub mod sync;

pub use prekeys::{Publication, claimed_bundle};
pub use store::invites::InvitationSubmit;
pub use store::{
    Ack, ChatLine, DeliveryStatus, Messaging, PendingSend, Receive, RecoveryOutcome,
    RecoveryStatus, SendState, StagedHandoff, message_route,
};

pub const MAX_TEXT_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Malformed,
    Frozen,
    Identity,
    Conflict,
    Capacity,
    PrekeyUsed,
    Storage,
    Protection,
    Crypto,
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

impl From<libsignal_protocol::SignalProtocolError> for Error {
    fn from(_: libsignal_protocol::SignalProtocolError) -> Self {
        Self::Crypto
    }
}

impl From<mestor_contacts::Error> for Error {
    fn from(error: mestor_contacts::Error) -> Self {
        use mestor_contacts::Error as Contact;
        match error {
            Contact::Malformed | Contact::Expired => Self::Malformed,
            Contact::InvalidTransition | Contact::IdentityChanged | Contact::InvalidSignature => {
                Self::Identity
            }
            Contact::Encryption => Self::Crypto,
            Contact::Storage => Self::Storage,
            Contact::Capacity => Self::Capacity,
            Contact::Conflict => Self::Conflict,
        }
    }
}
