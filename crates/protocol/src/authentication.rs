use crate::account::{FlowId, OpaqueMessage, Username};
use crate::error::ErrorCode;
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
}

#[derive(Clone, PartialEq, Eq)]
pub struct OwnershipBackup {
    pub account: FlowId,
    pub ownership_key: [u8; 32],
    pub backup_revision: u64,
    pub credential_revision: u64,
    pub envelope: Box<[u8; BACKUP_BYTES]>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum AuthenticationRequest {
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
}

#[derive(Clone, PartialEq, Eq)]
pub enum AuthenticationResponse {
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
    OwnershipBackup
);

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
