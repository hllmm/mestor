use crate::{account::FlowId, error::ErrorCode};
use sha2::{Digest, Sha256};

pub const OFFER_BYTES: usize = 177;
const OFFER_FIELDS: usize = OFFER_BYTES - 64;

#[derive(Clone, PartialEq, Eq)]
pub struct HandoffOffer {
    pub account: FlowId,
    pub operation: FlowId,
    pub source_generation: u64,
    pub destination_device: [u8; 32],
    pub destination_encryption: [u8; 33],
    pub expires_at: u64,
    pub ownership_proof: [u8; 64],
}

impl HandoffOffer {
    pub fn encode(&self) -> [u8; OFFER_BYTES] {
        let mut bytes = [0; OFFER_BYTES];
        bytes[..16].copy_from_slice(self.account.as_bytes());
        bytes[16..32].copy_from_slice(self.operation.as_bytes());
        bytes[32..40].copy_from_slice(&self.source_generation.to_be_bytes());
        bytes[40..72].copy_from_slice(&self.destination_device);
        bytes[72..105].copy_from_slice(&self.destination_encryption);
        bytes[105..113].copy_from_slice(&self.expires_at.to_be_bytes());
        bytes[113..].copy_from_slice(&self.ownership_proof);
        bytes
    }

    pub fn decode(bytes: &[u8; OFFER_BYTES]) -> Result<Self, ErrorCode> {
        fn field<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ErrorCode> {
            bytes.try_into().map_err(|_| ErrorCode::MalformedPayload)
        }
        let offer = Self {
            account: FlowId::new(field(&bytes[..16])?)?,
            operation: FlowId::new(field(&bytes[16..32])?)?,
            source_generation: u64::from_be_bytes(field(&bytes[32..40])?),
            destination_device: field(&bytes[40..72])?,
            destination_encryption: field(&bytes[72..105])?,
            expires_at: u64::from_be_bytes(field(&bytes[105..113])?),
            ownership_proof: field(&bytes[113..])?,
        };
        if !(1..i64::MAX as u64).contains(&offer.source_generation)
            || offer.destination_device == [0; 32]
            || offer.destination_encryption[0] != 5
            || !(1..=i64::MAX as u64).contains(&offer.expires_at)
        {
            return Err(ErrorCode::MalformedPayload);
        }
        Ok(offer)
    }

    pub fn ownership_message(&self, service: &[u8; 64]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mestor/messaging-handoff-offer/v1\0");
        hash.update(service);
        hash.update(&self.encode()[..OFFER_FIELDS]);
        hash.finalize().into()
    }
}
