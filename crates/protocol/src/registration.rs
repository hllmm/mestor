//! Private qualification registration messages. The legacy PAKE tags are separate.
use crate::{
    account::{FlowId, OpaqueMessage, Username},
    captcha::{GrantToken, RegistrationScope},
};
use sha2::{Digest, Sha256};
use std::fmt;

pub const BACKUP_FORMAT: u8 = 1;
pub const BACKUP_BYTES: usize = 121;
pub const QUALIFICATION_SUITE: i64 = 1;

#[derive(Clone, PartialEq, Eq)]
pub struct RegisterBegin {
    pub scope: RegistrationScope,
    pub grant: GrantToken,
    pub username: Username,
    pub channel: [u8; 32],
    pub opaque: OpaqueMessage,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RegisterFinish {
    pub account: FlowId,
    pub upload: OpaqueMessage,
    pub ownership_key: [u8; 32],
    pub device_key: [u8; 32],
    pub device_authorization: [u8; 64],
    pub backup: Box<[u8; BACKUP_BYTES]>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ReceiptQuery {
    pub scope: RegistrationScope,
    pub channel: [u8; 32],
    pub request_digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistrationRequest {
    Begin(RegisterBegin),
    Finish(RegisterFinish),
    Receipt(ReceiptQuery),
}

#[derive(Clone, PartialEq, Eq)]
pub struct RegisterPrepared {
    pub account: FlowId,
    pub channel: [u8; 32],
    pub opaque: OpaqueMessage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistrationResponse {
    Prepared(RegisterPrepared),
    Committed(FlowId),
}

macro_rules! redacted {
    ($($name:ident),+ $(,)?) => {
        $(impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        })+
    };
}
redacted!(
    RegisterBegin,
    RegisterFinish,
    ReceiptQuery,
    RegisterPrepared
);

pub fn channel_confirmation(context: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"Mestor/registration-channel/v1\0");
    hash.update(context);
    hash.finalize().into()
}

/// Digest of the exact committed payload and authorization. Independent of the
/// TLS connection so a client can query the receipt over a newly verified channel.
pub fn request_digest(begin: &RegisterBegin, finish: &RegisterFinish) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"Mestor/registration-commit/v1\0");
    hash.update(begin.scope.commitment());
    hash.update(begin.grant.as_bytes());
    hash.update([begin.username.as_str().len() as u8]);
    hash.update(begin.username.as_str().as_bytes());
    hash.update(finish.account.as_bytes());
    hash.update((finish.upload.as_bytes().len() as u16).to_be_bytes());
    hash.update(finish.upload.as_bytes());
    hash.update(finish.ownership_key);
    hash.update(finish.device_key);
    hash.update(finish.device_authorization);
    hash.update(finish.backup.as_ref());
    hash.finalize().into()
}

/// Initial device authorization signed by the ownership key. Generation is 1.
pub fn initial_device_statement(account: FlowId, device: &[u8; 32]) -> Vec<u8> {
    let mut statement = b"Mestor/initial-device/v1\0".to_vec();
    statement.extend_from_slice(account.as_bytes());
    statement.extend_from_slice(&1u64.to_be_bytes());
    statement.extend_from_slice(device);
    statement
}
