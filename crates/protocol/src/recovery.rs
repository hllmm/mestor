use crate::{
    account::FlowId,
    authentication::SessionToken,
    password_change::{PasswordBegin, PasswordCommit},
};
use sha2::{Digest, Sha256};
use std::fmt;

pub const RECOVERY_BYTES: usize = 61;
pub const RECOVERY_FORMAT: u8 = 1;

#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryRecord {
    pub account: FlowId,
    pub credential_revision: u64,
    pub verifier: [u8; 32],
    pub envelope: [u8; RECOVERY_BYTES],
    pub ownership_proof: [u8; 64],
}

#[derive(Clone, PartialEq, Eq)]
pub struct ResetChallenge {
    pub token: SessionToken,
    pub owner: [u8; 32],
    pub generation: u64,
    pub backup_revision: u64,
    pub credential_revision: u64,
    pub envelope: [u8; RECOVERY_BYTES],
}

#[derive(Clone, PartialEq, Eq)]
pub enum RecoveryRequest {
    Install {
        token: SessionToken,
        record: RecoveryRecord,
        proof: [u8; 64],
    },
    Open {
        account: FlowId,
        locator: [u8; 32],
        candidate: [u8; 32],
    },
    Begin {
        begin: PasswordBegin,
        device_proof: [u8; 64],
        recovery_proof: [u8; 64],
    },
    Commit {
        token: SessionToken,
        change: PasswordCommit,
        proof: [u8; 64],
    },
}

#[derive(Clone, PartialEq, Eq)]
pub enum RecoveryResponse {
    Installed,
    Challenge(ResetChallenge),
    Reset { generation: u64 },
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
redacted!(
    RecoveryRecord,
    ResetChallenge,
    RecoveryRequest,
    RecoveryResponse
);

pub fn recovery_locator(verifier: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"Mestor/recovery-locator/v1\0");
    hash.update(verifier);
    hash.finalize().into()
}

impl RecoveryRecord {
    pub fn ownership_message(&self, service: &[u8]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mestor/install-recovery-owner/v1\0");
        hash.update(service);
        hash.update(self.account.as_bytes());
        hash.update(self.credential_revision.to_be_bytes());
        hash.update(self.verifier);
        hash.update(self.envelope);
        hash.finalize().into()
    }

    pub fn device_message(&self, service: &[u8], context: &[u8], token: &SessionToken) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mestor/install-recovery-device/v1\0");
        hash.update(context);
        hash.update(token.digest());
        hash.update(self.ownership_message(service));
        hash.update(self.ownership_proof);
        hash.finalize().into()
    }
}

fn separated(domain: &[u8], digest: [u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(digest);
    hash.finalize().into()
}

pub fn recovery_begin_message(
    begin: &PasswordBegin,
    context: &[u8],
    token: &SessionToken,
) -> [u8; 32] {
    separated(
        b"Mestor/reset-recovery-proof/v1\0",
        begin.device_message(context, token),
    )
}

pub fn reset_owner_message(change: &PasswordCommit, service: &[u8]) -> [u8; 32] {
    separated(
        b"Mestor/reset-owner/v1\0",
        change.ownership_message(service),
    )
}

pub fn reset_device_message(
    change: &PasswordCommit,
    context: &[u8],
    token: &SessionToken,
) -> [u8; 32] {
    separated(
        b"Mestor/reset-device/v1\0",
        change.device_message(context, token),
    )
}
