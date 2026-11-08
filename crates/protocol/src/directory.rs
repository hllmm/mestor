use crate::{
    account::{FlowId, Username},
    authentication::SessionToken,
    error::ErrorCode,
};
use sha2::{Digest, Sha256};
use std::fmt;

pub const MAX_DISPLAY_NAME_BYTES: usize = 128;

#[derive(Clone, PartialEq, Eq)]
pub struct DisplayName(String);

impl DisplayName {
    pub fn new(value: &str) -> Result<Self, ErrorCode> {
        if value.len() > MAX_DISPLAY_NAME_BYTES {
            return Err(ErrorCode::FieldTooLarge);
        }
        if value.chars().any(char::is_control) {
            return Err(ErrorCode::MalformedPayload);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryAction {
    Lookup(Username),
    Own,
    Update {
        expected_revision: u64,
        display_name: DisplayName,
        discoverable: bool,
    },
}

#[derive(Clone, PartialEq, Eq)]
pub struct DirectoryRequest {
    pub token: SessionToken,
    pub action: DirectoryAction,
    pub proof: [u8; 64],
}

#[derive(Clone, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub account: FlowId,
    pub username: Username,
    pub display_name: DisplayName,
    pub ownership_key: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryResponse {
    Found(DirectoryEntry),
    Own {
        entry: DirectoryEntry,
        revision: u64,
        discoverable: bool,
    },
}

macro_rules! redacted {
    ($($kind:ident),+) => {$(
        impl fmt::Debug for $kind {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($kind), "([REDACTED])"))
            }
        }
    )+};
}
redacted!(DisplayName, DirectoryRequest, DirectoryEntry);

impl DirectoryAction {
    pub fn proof_message(&self, context: &[u8], token: &SessionToken) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mestor/directory/v1\0");
        hash.update(context);
        hash.update(token.digest());
        match self {
            Self::Lookup(username) => {
                hash.update([1]);
                hash.update(username.as_str().as_bytes());
            }
            Self::Own => hash.update([2]),
            Self::Update {
                expected_revision,
                display_name,
                discoverable,
            } => {
                hash.update([3, u8::from(*discoverable)]);
                hash.update(expected_revision.to_be_bytes());
                hash.update(display_name.as_str().as_bytes());
            }
        }
        hash.finalize().into()
    }
}
