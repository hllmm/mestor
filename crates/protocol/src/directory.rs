use crate::{
    account::{FlowId, Username},
    authentication::SessionToken,
    contact::MessagingCertificate,
    error::ErrorCode,
};
use sha2::{Digest, Sha256};
use std::fmt;

pub const MAX_DISPLAY_NAME_BYTES: usize = 128;
pub const MAILBOX_HOST_BYTES: usize = 62;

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
    Rename {
        expected_revision: u64,
        username: Username,
    },
    Mailbox,
    SetMailbox {
        expected_revision: u64,
        provider: MailboxProvider,
    },
    PublishMessaging(MessagingCertificate),
    LookupMessaging {
        account: FlowId,
        ownership_key: [u8; 32],
    },
    PrepareHandoff {
        operation: FlowId,
        expected_generation: u64,
        destination_key: [u8; 32],
        archive_digest: [u8; 32],
    },
    CancelHandoff {
        operation: FlowId,
    },
    VerifyHandoff {
        operation: FlowId,
        archive_digest: [u8; 32],
    },
    Delete {
        expected_revision: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailboxProvider {
    BuiltIn,
    Onion(OnionMailbox),
}

#[derive(Clone, PartialEq, Eq)]
pub struct OnionMailbox {
    hostname: String,
    port: u16,
}

impl OnionMailbox {
    pub fn new(hostname: &str, port: u16) -> Result<Self, ErrorCode> {
        if port == 0
            || hostname.len() != MAILBOX_HOST_BYTES
            || !hostname.ends_with(".onion")
            || !hostname.as_bytes()[..56]
                .iter()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'2'..=b'7'))
        {
            return Err(ErrorCode::MalformedPayload);
        }
        Ok(Self {
            hostname: hostname.into(),
            port,
        })
    }

    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    pub fn port(&self) -> u16 {
        self.port
    }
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
    Mailbox {
        revision: u64,
        provider: MailboxProvider,
    },
    Deleted,
    MessagingIdentity(MessagingCertificate),
    HandoffPrepared {
        expires_at: u64,
    },
    HandoffCancelled,
    HandoffActive,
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
redacted!(DisplayName, DirectoryRequest, DirectoryEntry, OnionMailbox);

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
            Self::Rename {
                expected_revision,
                username,
            } => {
                hash.update([4]);
                hash.update(expected_revision.to_be_bytes());
                hash.update(username.as_str().as_bytes());
            }
            Self::Mailbox => hash.update([5]),
            Self::SetMailbox {
                expected_revision,
                provider,
            } => {
                hash.update([6]);
                hash.update(expected_revision.to_be_bytes());
                match provider {
                    MailboxProvider::BuiltIn => hash.update([0]),
                    MailboxProvider::Onion(mailbox) => {
                        hash.update([1]);
                        hash.update(mailbox.hostname().as_bytes());
                        hash.update(mailbox.port().to_be_bytes());
                    }
                }
            }
            Self::PublishMessaging(certificate) => {
                hash.update([8]);
                hash.update(certificate.as_bytes());
            }
            Self::LookupMessaging {
                account,
                ownership_key,
            } => {
                hash.update([9]);
                hash.update(account.as_bytes());
                hash.update(ownership_key);
            }
            Self::PrepareHandoff {
                operation,
                expected_generation,
                destination_key,
                archive_digest,
            } => {
                hash.update([10]);
                hash.update(operation.as_bytes());
                hash.update(expected_generation.to_be_bytes());
                hash.update(destination_key);
                hash.update(archive_digest);
            }
            Self::CancelHandoff { operation } => {
                hash.update([11]);
                hash.update(operation.as_bytes());
            }
            Self::VerifyHandoff {
                operation,
                archive_digest,
            } => {
                hash.update([12]);
                hash.update(operation.as_bytes());
                hash.update(archive_digest);
            }
            Self::Delete { expected_revision } => {
                hash.update([7]);
                hash.update(expected_revision.to_be_bytes());
            }
        }
        hash.finalize().into()
    }
}
