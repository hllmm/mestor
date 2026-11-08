use crate::error::ErrorCode;
use std::fmt;

pub const MAX_OPAQUE_BYTES: usize = 1024;
pub const MAX_USERNAME_BYTES: usize = 32;

#[derive(Clone, PartialEq, Eq)]
pub struct Username(String);
impl Username {
    /// Wire names are already canonical.
    pub fn new(value: &str) -> Result<Self, ErrorCode> {
        if !(3..=MAX_USERNAME_BYTES).contains(&value.len())
            || !value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(ErrorCode::InvalidUsername);
        }
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_reserved(&self) -> bool {
        matches!(
            self.as_str(),
            "admin" | "administrator" | "mestor" | "root" | "support" | "system"
        )
    }
}
impl fmt::Debug for Username {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Username([REDACTED])")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct OpaqueMessage(Vec<u8>);
impl OpaqueMessage {
    pub fn new(value: &[u8]) -> Result<Self, ErrorCode> {
        if value.len() > MAX_OPAQUE_BYTES {
            return Err(ErrorCode::FieldTooLarge);
        }
        if value.is_empty() {
            return Err(ErrorCode::MalformedPayload);
        }
        Ok(Self(value.to_vec()))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
impl fmt::Debug for OpaqueMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueMessage([REDACTED])")
    }
}

/// Correlation identifiers only; these do not grant authorization.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FlowId([u8; 16]);
impl FlowId {
    pub fn new(bytes: [u8; 16]) -> Result<Self, ErrorCode> {
        if bytes == [0; 16] {
            return Err(ErrorCode::MalformedPayload);
        }
        Ok(Self(bytes))
    }
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}
impl fmt::Debug for FlowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FlowId([REDACTED])")
    }
}

/// Draft PAKE envelope types. A1 never executes or accepts an account operation.
/// Full registration/backup/device-binding contracts are deferred to A2/A5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountRequest {
    RegisterStart {
        operation: FlowId,
        username: Username,
        opaque: OpaqueMessage,
    },
    RegisterFinish {
        flow: FlowId,
        opaque: OpaqueMessage,
    },
    LoginStart {
        username: Username,
        opaque: OpaqueMessage,
    },
    LoginFinish {
        flow: FlowId,
        opaque: OpaqueMessage,
    },
}
