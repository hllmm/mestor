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
