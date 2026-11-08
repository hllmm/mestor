use crate::error::ErrorCode;

pub const EC_KEY_BYTES: usize = 33;
pub const KYBER_KEY_BYTES: usize = 1569;
pub const SIGNATURE_BYTES: usize = 64;
pub const PREKEY_BUNDLE_BYTES: usize = 8 + 2 * EC_KEY_BYTES + KYBER_KEY_BYTES + 2 * SIGNATURE_BYTES;

/// Public, one-use Signal prekey material. Account and device generation are
/// selected by the authorized mailbox route. The client authenticates the
/// signed keys against its pinned messaging identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicPrekey(Box<[u8; PREKEY_BUNDLE_BYTES]>);

impl PublicPrekey {
    pub fn new(bytes: [u8; PREKEY_BUNDLE_BYTES]) -> Result<Self, ErrorCode> {
        let bundle = Self(Box::new(bytes));
        if bundle.id() == 0 || !(1..=16380).contains(&bundle.registration()) {
            return Err(ErrorCode::MalformedPayload);
        }
        Ok(bundle)
    }

    pub fn as_bytes(&self) -> &[u8; PREKEY_BUNDLE_BYTES] {
        &self.0
    }

    pub fn id(&self) -> u32 {
        u32::from_be_bytes(self.0[..4].try_into().expect("fixed prekey ID"))
    }

    pub fn registration(&self) -> u32 {
        u32::from_be_bytes(self.0[4..8].try_into().expect("fixed registration ID"))
    }
}
