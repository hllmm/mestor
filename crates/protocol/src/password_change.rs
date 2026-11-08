use crate::{
    account::{FlowId, OpaqueMessage},
    authentication::SessionToken,
    registration::BACKUP_BYTES,
};
use sha2::{Digest, Sha256};
use std::fmt;

#[derive(Clone, PartialEq, Eq)]
pub struct PasswordBasis {
    pub operation: FlowId,
    pub account: FlowId,
    pub device_key: [u8; 32],
    pub generation: u64,
    pub backup_revision: u64,
    pub credential_revision: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PasswordBegin {
    pub basis: PasswordBasis,
    pub opaque: OpaqueMessage,
    pub ownership_proof: [u8; 64],
}

#[derive(Clone, PartialEq, Eq)]
pub struct PasswordCommit {
    pub basis: PasswordBasis,
    pub upload: OpaqueMessage,
    pub backup: Box<[u8; BACKUP_BYTES]>,
    pub ownership_proof: [u8; 64],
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
redacted!(PasswordBasis, PasswordBegin, PasswordCommit);

impl PasswordBasis {
    fn hasher(&self, domain: &[u8], opaque: &OpaqueMessage) -> Sha256 {
        let mut hash = Sha256::new();
        hash.update(domain);
        hash.update(self.operation.as_bytes());
        hash.update(self.account.as_bytes());
        hash.update(self.device_key);
        hash.update(self.generation.to_be_bytes());
        hash.update(self.backup_revision.to_be_bytes());
        hash.update(self.credential_revision.to_be_bytes());
        hash.update((opaque.as_bytes().len() as u16).to_be_bytes());
        hash.update(opaque.as_bytes());
        hash
    }
}

impl PasswordBegin {
    pub fn ownership_message(&self, service: &[u8]) -> [u8; 32] {
        let mut hash = self
            .basis
            .hasher(b"Mestor/password-begin-owner/v1\0", &self.opaque);
        hash.update(service);
        hash.finalize().into()
    }

    pub fn device_message(&self, context: &[u8], token: &SessionToken) -> [u8; 32] {
        let mut hash = self
            .basis
            .hasher(b"Mestor/password-begin-device/v1\0", &self.opaque);
        hash.update(context);
        hash.update(token.digest());
        hash.update(self.ownership_proof);
        hash.finalize().into()
    }
}

impl PasswordCommit {
    pub fn ownership_message(&self, service: &[u8]) -> [u8; 32] {
        let mut hash = self
            .basis
            .hasher(b"Mestor/password-commit-owner/v1\0", &self.upload);
        hash.update(self.backup.as_ref());
        hash.update(service);
        hash.finalize().into()
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut hash = self
            .basis
            .hasher(b"Mestor/password-commit-receipt/v1\0", &self.upload);
        hash.update(self.backup.as_ref());
        hash.update(self.ownership_proof);
        hash.finalize().into()
    }

    pub fn device_message(&self, context: &[u8], token: &SessionToken) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mestor/password-commit-device/v1\0");
        hash.update(context);
        hash.update(token.digest());
        hash.update(self.digest());
        hash.finalize().into()
    }
}
