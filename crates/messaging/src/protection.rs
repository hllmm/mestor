use crate::Error;
use mestor_contacts::Identity;
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(crate) struct Protection {
    key: LessSafeKey,
    context: [u8; 32],
}

impl Protection {
    pub(crate) fn new(key: &[u8; 32], service: &[u8; 64], local: &Identity) -> Result<Self, Error> {
        if key == &[0; 32] {
            return Err(Error::Protection);
        }
        let mut hash = Sha256::new();
        hash.update(b"Mestor/messaging-storage/v1\0");
        hash.update(service);
        hash.update(local.account().as_bytes());
        hash.update(local.generation().to_be_bytes());
        Ok(Self {
            key: LessSafeKey::new(
                UnboundKey::new(&AES_256_GCM, key).map_err(|_| Error::Protection)?,
            ),
            context: hash.finalize().into(),
        })
    }

    fn aad(&self, kind: u8, locator: &[u8]) -> Aad<[u8; 32]> {
        let mut hash = Sha256::new();
        hash.update(self.context);
        hash.update([kind]);
        hash.update(locator);
        Aad::from(hash.finalize().into())
    }

    pub(crate) fn seal(
        &self,
        kind: u8,
        locator: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let mut nonce = [0; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Error::Protection)?;
        let mut body = Zeroizing::new(plaintext.to_vec());
        let tag = self
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                self.aad(kind, locator),
                &mut body,
            )
            .map_err(|_| Error::Protection)?;
        let mut output = nonce.to_vec();
        output.extend_from_slice(&body);
        output.extend_from_slice(tag.as_ref());
        Ok(output)
    }

    pub(crate) fn open(
        &self,
        kind: u8,
        locator: &[u8],
        ciphertext: Vec<u8>,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut protected = Zeroizing::new(ciphertext);
        let (nonce, body) = protected
            .split_at_mut_checked(NONCE_LEN)
            .ok_or(Error::Protection)?;
        let nonce = nonce.try_into().map_err(|_| Error::Protection)?;
        let raw = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                self.aad(kind, locator),
                body,
            )
            .map_err(|_| Error::Protection)?;
        Ok(Zeroizing::new(raw.to_vec()))
    }
}
