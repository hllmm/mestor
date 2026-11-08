use crate::account::{FlowId, OpaqueMessage, Username};
use crate::directory::{DirectoryRequest, DirectoryResponse};
use crate::error::ErrorCode;
use crate::password_change::{PasswordBegin, PasswordCommit};
use crate::recovery::{RecoveryRequest, RecoveryResponse};
use crate::registration::BACKUP_BYTES;
use sha2::{Digest, Sha256};
use std::fmt;

#[derive(Clone, PartialEq, Eq)]
pub struct SessionToken([u8; 32]);

impl SessionToken {
    pub fn new(bytes: [u8; 32]) -> Result<Self, ErrorCode> {
        if bytes == [0; 32] {
            return Err(ErrorCode::MalformedPayload);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mestor/session-token/v1\0");
        hash.update(self.0);
        hash.finalize().into()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionScope {
    Device = 1,
    Recovery = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionAction {
    Resume,
    Logout,
    FetchBackup,
    PasswordBackup,
    ReplacementBackup,
}

#[derive(Clone, PartialEq, Eq)]
pub struct OwnershipBackup {
    pub account: FlowId,
    pub ownership_key: [u8; 32],
    pub backup_revision: u64,
    pub credential_revision: u64,
    pub device_generation: u64,
    pub envelope: Box<[u8; BACKUP_BYTES]>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct DeviceReplacement {
    pub operation: FlowId,
    pub account: FlowId,
    pub expected_generation: u64,
    pub backup_revision: u64,
    pub credential_revision: u64,
    pub device_key: [u8; 32],
    pub ownership_proof: [u8; 64],
}

#[derive(Clone, PartialEq, Eq)]
pub enum AuthenticationRequest {
    Directory(DirectoryRequest),
    Recovery(RecoveryRequest),
    Begin {
        username: Username,
        opaque: OpaqueMessage,
    },
    Finish {
        opaque: OpaqueMessage,
        device_key: [u8; 32],
        proof: [u8; 64],
    },
    Session {
        action: SessionAction,
        token: SessionToken,
        proof: [u8; 64],
    },
    ReplaceDevice {
        token: SessionToken,
        change: DeviceReplacement,
        handoff: Option<[u8; 32]>,
        proof: [u8; 64],
    },
    BeginPassword {
        token: SessionToken,
        begin: PasswordBegin,
        proof: [u8; 64],
    },
    CommitPassword {
        token: SessionToken,
        change: PasswordCommit,
        proof: [u8; 64],
    },
}

#[derive(Clone, PartialEq, Eq)]
pub enum AuthenticationResponse {
    Directory(DirectoryResponse),
    Recovery(RecoveryResponse),
    Challenge {
        account: FlowId,
        opaque: OpaqueMessage,
    },
    Accepted {
        scope: SessionScope,
        token: SessionToken,
    },
    Resumed(SessionScope),
    LoggedOut,
    Backup(OwnershipBackup),
    BackupForMutation(OwnershipBackup),
    DeviceReplaced(u64),
    PasswordPrepared(OpaqueMessage),
    PasswordChanged(u64),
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
    SessionToken,
    AuthenticationRequest,
    AuthenticationResponse,
    OwnershipBackup,
    DeviceReplacement
);

impl DeviceReplacement {
    fn hash_fields(&self, hash: &mut Sha256) {
        hash.update(self.operation.as_bytes());
        hash.update(self.account.as_bytes());
        hash.update(self.expected_generation.to_be_bytes());
        hash.update(self.backup_revision.to_be_bytes());
        hash.update(self.credential_revision.to_be_bytes());
        hash.update(self.device_key);
    }

    pub fn ownership_message(&self, service: &[u8]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mestor/replace-device-owner/v1\0");
        hash.update(service);
        self.hash_fields(&mut hash);
        hash.finalize().into()
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mestor/replace-device-commit/v1\0");
        self.hash_fields(&mut hash);
        hash.update(self.ownership_proof);
        hash.finalize().into()
    }

    pub fn commit_digest(&self, handoff: Option<&[u8; 32]>) -> [u8; 32] {
        if let Some(archive) = handoff {
            proof_message(
                b"Mestor/replace-device-handoff/v1\0",
                &self.digest(),
                archive,
            )
        } else {
            self.digest()
        }
    }

    pub fn device_message(&self, context: &[u8], token: &SessionToken) -> [u8; 32] {
        self.device_message_for_commit(context, token, None)
    }

    pub fn device_message_for_commit(
        &self,
        context: &[u8],
        token: &SessionToken,
        handoff: Option<&[u8; 32]>,
    ) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mestor/replace-device-candidate/v1\0");
        hash.update(context);
        hash.update(token.digest());
        hash.update(self.commit_digest(handoff));
        hash.finalize().into()
    }
}

pub fn login_proof_message(context: &[u8], finish: &OpaqueMessage) -> [u8; 32] {
    proof_message(b"Mestor/login-device/v1\0", context, finish.as_bytes())
}

pub fn session_proof_message(
    context: &[u8],
    action: SessionAction,
    token: &SessionToken,
) -> [u8; 32] {
    let domain: &[u8] = match action {
        SessionAction::Resume => b"Mestor/session-resume/v1\0",
        SessionAction::Logout => b"Mestor/session-logout/v1\0",
        SessionAction::FetchBackup => b"Mestor/session-backup/v1\0",
        SessionAction::PasswordBackup => b"Mestor/session-password-backup/v1\0",
        SessionAction::ReplacementBackup => b"Mestor/session-replacement-backup/v1\0",
    };
    proof_message(domain, context, &token.digest())
}

fn proof_message(domain: &[u8], context: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(context);
    hash.update(payload);
    hash.finalize().into()
}
