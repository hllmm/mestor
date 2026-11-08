use crate::{account::FlowId, mailbox::Capability};
use sha2::{Digest, Sha256};

pub const MESSAGING_KEY_BYTES: usize = 33;

pub fn messaging_key_proof(
    service: &[u8; 64],
    account: FlowId,
    generation: u64,
    key: &[u8; MESSAGING_KEY_BYTES],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"Mestor/messaging-identity/v1\0");
    hash.update(service);
    hash.update(account.as_bytes());
    hash.update(generation.to_be_bytes());
    hash.update(key);
    hash.finalize().into()
}

pub fn invitation_link_proof(
    service: &[u8; 64],
    account: FlowId,
    generation: u64,
    key: &[u8; MESSAGING_KEY_BYTES],
    route: FlowId,
    capability: &Capability,
    expires_at: u64,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"Mestor/invitation-link/v1\0");
    hash.update(service);
    hash.update(account.as_bytes());
    hash.update(generation.to_be_bytes());
    hash.update(key);
    hash.update(route.as_bytes());
    hash.update(capability.digest());
    hash.update(expires_at.to_be_bytes());
    hash.finalize().into()
}

pub const MESSAGING_CERTIFICATE_BYTES: usize = 16 + 32 + 8 + MESSAGING_KEY_BYTES + 64;

/// Canonical owner-signed device certificate. Its ownership proof is checked
/// by the directory against the live account and by peers against their pins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessagingCertificate([u8; MESSAGING_CERTIFICATE_BYTES]);

impl MessagingCertificate {
    pub fn new(bytes: [u8; MESSAGING_CERTIFICATE_BYTES]) -> Result<Self, crate::error::ErrorCode> {
        use crate::error::ErrorCode;
        let cert = Self(bytes);
        FlowId::new(*cert.account_bytes())?;
        if cert.owner_key() == &[0; 32]
            || !(1..=i64::MAX as u64).contains(&cert.generation())
            || cert.messaging_key()[0] != 5
        {
            return Err(ErrorCode::MalformedPayload);
        }
        Ok(cert)
    }

    pub fn as_bytes(&self) -> &[u8; MESSAGING_CERTIFICATE_BYTES] {
        &self.0
    }
    pub fn account_bytes(&self) -> &[u8; 16] {
        self.0[..16].try_into().expect("fixed account ID")
    }
    pub fn owner_key(&self) -> &[u8; 32] {
        self.0[16..48].try_into().expect("fixed ownership key")
    }
    pub fn generation(&self) -> u64 {
        u64::from_be_bytes(self.0[48..56].try_into().expect("fixed generation"))
    }
    pub fn messaging_key(&self) -> &[u8; MESSAGING_KEY_BYTES] {
        self.0[56..89].try_into().expect("fixed Signal identity")
    }
    pub fn proof(&self) -> &[u8; 64] {
        self.0[89..].try_into().expect("fixed ownership signature")
    }
}
