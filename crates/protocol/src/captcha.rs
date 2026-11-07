use crate::{account::FlowId, error::ErrorCode};
use sha2::{Digest, Sha256};
use std::fmt;

pub const IMAGE_SIDE: usize = 96;
pub const IMAGE_BYTES: usize = IMAGE_SIDE * IMAGE_SIDE;
pub const TURN_STEPS: u8 = 72;
pub const TTL_SECONDS: i64 = 120;
pub const MAX_ATTEMPTS: u8 = 3;

#[derive(Clone, PartialEq, Eq)]
pub struct RegistrationScope {
    operation: FlowId,
    nonce: [u8; 32],
}

impl RegistrationScope {
    pub fn new(operation: FlowId, nonce: [u8; 32]) -> Result<Self, ErrorCode> {
        if nonce == [0; 32] {
            return Err(ErrorCode::MalformedPayload);
        }
        Ok(Self { operation, nonce })
    }

    pub fn operation(&self) -> FlowId {
        self.operation
    }

    pub fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }

    /// The value a client may share with its registration operator.
    pub fn commitment(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"Mestor/registration-scope/v1\0");
        digest.update(self.operation.as_bytes());
        digest.update(self.nonce);
        digest.finalize().into()
    }
}

impl fmt::Debug for RegistrationScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistrationScope([REDACTED])")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct GrantToken([u8; 32]);

impl GrantToken {
    pub fn new(bytes: [u8; 32]) -> Result<Self, ErrorCode> {
        if bytes == [0; 32] {
            return Err(ErrorCode::MalformedPayload);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for GrantToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GrantToken([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turn(u8);

impl Turn {
    pub fn new(steps: u8) -> Result<Self, ErrorCode> {
        if steps >= TURN_STEPS {
            return Err(ErrorCode::MalformedPayload);
        }
        Ok(Self(steps))
    }

    pub fn steps(self) -> u8 {
        self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptchaRequest {
    Start(RegistrationScope),
    Solve {
        scope: RegistrationScope,
        challenge: FlowId,
        turn: Turn,
    },
}

#[derive(Clone, PartialEq, Eq)]
pub struct ChallengeImages {
    pub id: FlowId,
    pub reference: Box<[u8; IMAGE_BYTES]>,
    pub scrambled: Box<[u8; IMAGE_BYTES]>,
}

impl fmt::Debug for ChallengeImages {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChallengeImages([REDACTED])")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptchaResponse {
    Challenge(ChallengeImages),
    Granted(GrantToken),
}
