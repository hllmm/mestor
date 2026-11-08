use crate::{
    account::FlowId, authentication::SessionToken, error::ErrorCode, prekeys::PublicPrekey,
};
use sha2::{Digest, Sha256};
use std::fmt;

pub const MAX_ENVELOPE_BYTES: usize = 64 * 1024;
pub const MAX_PAGE_ITEMS: usize = 50;
pub const MAX_PAGE_BYTES: usize = 512 * 1024;
pub const RETRY_SECONDS: u64 = 7 * 24 * 60 * 60;

#[derive(Clone, PartialEq, Eq)]
pub struct Capability([u8; 32]);

impl Capability {
    pub fn new(secret: [u8; 32]) -> Result<Self, ErrorCode> {
        if secret == [0; 32] {
            return Err(ErrorCode::MalformedPayload);
        }
        Ok(Self(secret))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mestor/mailbox-capability/v1\0");
        hash.update(self.0);
        hash.finalize().into()
    }
}

impl fmt::Debug for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Capability([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Invitation(FlowId),
    Contact(FlowId),
    Fetch,
    Ack,
}

impl Scope {
    pub fn selector(self) -> u8 {
        match self {
            Self::Invitation(_) => 1,
            Self::Contact(_) => 2,
            Self::Fetch => 3,
            Self::Ack => 4,
        }
    }

    pub fn contact(self) -> Option<FlowId> {
        match self {
            Self::Invitation(id) | Self::Contact(id) => Some(id),
            Self::Fetch | Self::Ack => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManageAction {
    Install {
        scope: Scope,
        digest: [u8; 32],
    },
    Revoke {
        digest: [u8; 32],
    },
    Block {
        contact: FlowId,
    },
    PublishPrekey {
        created_at: u64,
        bundle: PublicPrekey,
    },
}

impl ManageAction {
    pub(crate) fn encode(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Install { scope, digest } => {
                bytes.extend_from_slice(&[1, scope.selector()]);
                if let Some(contact) = scope.contact() {
                    bytes.extend_from_slice(contact.as_bytes());
                }
                bytes.extend_from_slice(digest);
            }
            Self::Revoke { digest } => {
                bytes.push(2);
                bytes.extend_from_slice(digest);
            }
            Self::Block { contact } => {
                bytes.push(3);
                bytes.extend_from_slice(contact.as_bytes());
            }
            Self::PublishPrekey { created_at, bundle } => {
                bytes.push(4);
                bytes.extend_from_slice(&created_at.to_be_bytes());
                bytes.extend_from_slice(bundle.as_bytes());
            }
        }
    }

    pub fn proof_message(&self, binding: &[u8], token: &SessionToken) -> [u8; 32] {
        let mut encoded = Vec::with_capacity(50);
        self.encode(&mut encoded);
        let mut hash = Sha256::new();
        hash.update(b"Mestor/mailbox-manage/v1\0");
        hash.update(binding);
        hash.update(token.digest());
        hash.update(encoded);
        hash.finalize().into()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Envelope(Vec<u8>);

impl Envelope {
    pub fn new(bytes: Vec<u8>) -> Result<Self, ErrorCode> {
        if bytes.is_empty() {
            return Err(ErrorCode::MalformedPayload);
        }
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(ErrorCode::FieldTooLarge);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.0).into()
    }
}

impl fmt::Debug for Envelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Envelope([REDACTED])")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum MailboxRequest {
    Manage {
        token: SessionToken,
        action: ManageAction,
        proof: [u8; 64],
    },
    Submit {
        capability: Capability,
        submission: FlowId,
        created_at: u64,
        envelope: Envelope,
    },
    Fetch {
        capability: Capability,
        after: u64,
    },
    FetchInvitations {
        capability: Capability,
        after: u64,
    },
    ClaimPrekey {
        capability: Capability,
        claim: FlowId,
    },
    Ack {
        capability: Capability,
        sequence: u64,
        digest: [u8; 32],
    },
}

impl fmt::Debug for MailboxRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MailboxRequest([REDACTED])")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub sequence: u64,
    pub digest: [u8; 32],
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub receipt: Receipt,
    pub envelope: Envelope,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    items: Vec<Delivery>,
    more: bool,
}

impl Page {
    pub fn new(items: Vec<Delivery>, more: bool) -> Result<Self, ErrorCode> {
        if items.len() > MAX_PAGE_ITEMS {
            return Err(ErrorCode::FieldTooLarge);
        }
        if more && items.is_empty() {
            return Err(ErrorCode::MalformedPayload);
        }
        let mut bytes = 0;
        let mut previous = 0;
        for item in &items {
            if item.receipt.sequence <= previous || item.receipt.expires_at == 0 {
                return Err(ErrorCode::MalformedPayload);
            }
            previous = item.receipt.sequence;
            bytes += item.envelope.as_bytes().len();
            if bytes > MAX_PAGE_BYTES {
                return Err(ErrorCode::FieldTooLarge);
            }
        }
        Ok(Self { items, more })
    }

    pub fn items(&self) -> &[Delivery] {
        &self.items
    }

    pub fn more(&self) -> bool {
        self.more
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailboxResponse {
    Managed,
    Submitted(Receipt),
    Page(Page),
    Acked,
    ClaimedPrekey(PublicPrekey),
}
