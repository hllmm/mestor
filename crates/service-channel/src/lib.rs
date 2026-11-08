//! TLS service authentication and one-use channel-binding data; not account auth.
mod binding;
mod mailbox;
mod tls;
mod trust;

pub use binding::BoundContext;
pub use mailbox::{MailboxConnection, MailboxConnector, MailboxFailure};
pub use tls::{ClientEndpoint, ServerEndpoint, VerifiedChannel};
pub use trust::{MAX_CERTIFICATE_BYTES, MAX_KEY_BYTES, ServiceTrust, read_bounded};

pub const ALPN: &[u8] = b"mestor/1";
pub const HANDSHAKE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelError {
    InvalidTrust,
    InvalidCertificate,
    InvalidKey,
    File,
    TooLarge,
    Configuration,
    Handshake,
    CertificateRejected,
    Timeout,
    Protocol,
    Exporter,
    BindingAlreadyTaken,
    ServiceKeyMismatch,
    DestinationMismatch,
}
impl std::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Service channel: {self:?}")
    }
}
impl std::error::Error for ChannelError {}
