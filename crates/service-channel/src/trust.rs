use crate::ChannelError;
use serde::Deserialize;
use std::{io::Read, path::Path};

pub const MAX_CERTIFICATE_BYTES: usize = 16_384;
pub const MAX_KEY_BYTES: usize = 16_384;
const MAX_TRUST_BYTES: usize = 36_864;

#[derive(Clone)]
pub struct ServiceTrust {
    pub(crate) hostname: String,
    pub(crate) port: u16,
    pub(crate) revision: u64,
    pub(crate) opaque_pin: [u8; 32],
    pub(crate) ca: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema: u16,
    hostname: String,
    port: u16,
    revision: u64,
    opaque_server_key_hex: String,
    ca_der_hex: String,
}

fn unhex(value: &str, max: usize) -> Result<Vec<u8>, ChannelError> {
    if value.is_empty() || value.len() > 2 * max || !value.len().is_multiple_of(2) {
        return Err(ChannelError::InvalidTrust);
    }
    fn digit(byte: u8) -> Result<u8, ChannelError> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(ChannelError::InvalidTrust),
        }
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Ok(digit(pair[0])? * 16 + digit(pair[1])?))
        .collect()
}

pub fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, ChannelError> {
    // Limits are selected by the caller from fixed application constants.
    if max > MAX_TRUST_BYTES {
        return Err(ChannelError::TooLarge);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| ChannelError::File)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ChannelError::File)?;
    if bytes.len() > max {
        return Err(ChannelError::TooLarge);
    }
    Ok(bytes)
}

impl ServiceTrust {
    /// Read only an application-bundled or explicitly operator-provisioned public
    /// record. This function cannot establish that a file's provenance is trusted.
    pub fn load(path: &Path) -> Result<Self, ChannelError> {
        Self::from_json(&read_bounded(path, MAX_TRUST_BYTES)?)
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self, ChannelError> {
        if bytes.len() > MAX_TRUST_BYTES {
            return Err(ChannelError::TooLarge);
        }
        let record: Record =
            serde_json::from_slice(bytes).map_err(|_| ChannelError::InvalidTrust)?;
        let pin = unhex(&record.opaque_server_key_hex, 32)?;
        let opaque_pin: [u8; 32] = pin.try_into().map_err(|_| ChannelError::InvalidTrust)?;
        if record.schema != 1
            || record.revision == 0
            || record.port == 0
            || opaque_pin == [0; 32]
            || record.hostname.len() != 62
            || !record.hostname.ends_with(".onion")
            || !record.hostname.as_bytes()[..56]
                .iter()
                .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
        {
            return Err(ChannelError::InvalidTrust);
        }
        // This is a TLS DNS name / provisioned context, never a dial API. Embedded
        // Tor independently performs the full upstream v3 checksum/key validation.
        let ca = unhex(&record.ca_der_hex, MAX_CERTIFICATE_BYTES)?;
        Ok(Self {
            hostname: record.hostname,
            port: record.port,
            revision: record.revision,
            opaque_pin,
            ca,
        })
    }
    pub fn hostname(&self) -> &str {
        &self.hostname
    }
    pub fn opaque_server_key(&self) -> &[u8; 32] {
        &self.opaque_pin
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
}
impl std::fmt::Debug for ServiceTrust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServiceTrust([redacted])")
    }
}
