//! Client-only, pinned-onion transport. No SOCKS listener, DNS API, exit-stream API,
//! arbitrary Arti configuration, or direct application-network fallback is exposed.
mod client;
mod config;
mod storage;

pub use client::{EmbeddedTor, TorMailboxConnector, initialize_crypto_provider};
pub use config::{OnionService, TorConfig};

/// Prepare/validate the dedicated private Tor root before native app metadata
/// persistence. Blocking filesystem work: invoke on a startup worker, not the UI.
pub fn prepare_storage_root(root: &std::path::Path) -> Result<(), TorError> {
    storage::prepare(root).map(|_| ())
}

/// Stable, payload-free application errors. Upstream errors can contain paths,
/// addresses or protocol details, so they are deliberately not retained here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TorError {
    InvalidOnion,
    InvalidPort,
    InvalidStorage,
    StoragePermissions,
    StorageBusy,
    Configuration,
    CryptoProvider,
    Runtime,
    Initialization,
    Busy,
    BootstrapTimeout,
    Bootstrap,
    ConnectTimeout,
    Connect,
    ServiceChannel(mestor_service_channel::ChannelError),
}

impl std::fmt::Display for TorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Tor transport: {self:?}")
    }
}
impl std::error::Error for TorError {}
