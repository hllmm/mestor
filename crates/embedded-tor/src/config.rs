use crate::TorError;
use std::{fmt, num::NonZeroU16, path::PathBuf, str::FromStr};
use tor_hscrypto::pk::{HsId, HsIdKey};

/// A v3 onion identity selected by trusted application configuration, not by a
/// server response, user message, redirect, environment variable or DNS lookup.
#[derive(Clone, Eq, PartialEq)]
pub struct OnionService {
    hostname: String,
    port: NonZeroU16,
}

impl OnionService {
    pub fn new(hostname: &str, port: u16) -> Result<Self, TorError> {
        // Bound input before upstream's base32 parser allocates. Excludes URLs,
        // subdomains, trailing dots, embedded ports, credentials and whitespace.
        if hostname.len() != 62 || !hostname.is_ascii() {
            return Err(TorError::InvalidOnion);
        }
        let id = HsId::from_str(hostname).map_err(|_| TorError::InvalidOnion)?;
        HsIdKey::try_from(id).map_err(|_| TorError::InvalidOnion)?;
        let port = NonZeroU16::new(port).ok_or(TorError::InvalidPort)?;
        Ok(Self {
            hostname: hostname.to_ascii_lowercase(),
            port,
        })
    }

    pub fn hostname(&self) -> &str {
        &self.hostname
    }
    pub fn port(&self) -> u16 {
        self.port.get()
    }
}

impl fmt::Debug for OnionService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OnionService([redacted])")
    }
}

/// Constructed by native startup using its OS-provided private application data
/// parent. The parent must exist and be trusted; no path comes from the network.
/// The adapter creates a dedicated root plus persistent `state` and `cache` children.
#[derive(Clone)]
pub struct TorConfig {
    pub(crate) service: OnionService,
    pub(crate) storage_root: PathBuf,
}

impl TorConfig {
    pub fn new(service: OnionService, storage_root: PathBuf) -> Result<Self, TorError> {
        crate::storage::validate_path(&storage_root)?;
        Ok(Self {
            service,
            storage_root,
        })
    }
}

impl fmt::Debug for TorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TorConfig([redacted])")
    }
}
