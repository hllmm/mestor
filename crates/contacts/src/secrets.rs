use crate::Error;
use mestor_protocol::{account::FlowId, mailbox::Capability};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(crate) struct Secrets {
    key: LessSafeKey,
    context: [u8; 32],
}

impl Secrets {
    pub(crate) fn new(key: &[u8; 32], service: &[u8; 64], account: FlowId) -> Result<Self, Error> {
        if key == &[0; 32] {
            return Err(Error::Malformed);
        }
        let mut hash = Sha256::new();
        hash.update(b"Mestor/contact-storage/v1\0");
        hash.update(service);
        hash.update(account.as_bytes());
        Ok(Self {
            key: LessSafeKey::new(
                UnboundKey::new(&AES_256_GCM, key).map_err(|_| Error::Encryption)?,
            ),
            context: hash.finalize().into(),
        })
    }

    fn aad(&self, peer: FlowId, request: Option<FlowId>) -> Aad<[u8; 32]> {
        let mut hash = Sha256::new();
        hash.update(self.context);
        hash.update(peer.as_bytes());
        if let Some(request) = request {
            hash.update(request.as_bytes());
        }
        Aad::from(hash.finalize().into())
    }

    pub(crate) fn seal(
        &self,
        peer: FlowId,
        request: Option<FlowId>,
        cap: &Capability,
    ) -> Result<Vec<u8>, Error> {
        let mut nonce = [0; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Error::Encryption)?;
        // Keep the encrypted capability with its nonce and authentication tag.
        let mut body = Zeroizing::new(*cap.as_bytes());
        let tag = self
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                self.aad(peer, request),
                &mut *body,
            )
            .map_err(|_| Error::Encryption)?;
        let mut sealed = nonce.to_vec();
        sealed.extend_from_slice(body.as_slice());
        sealed.extend_from_slice(tag.as_ref());
        Ok(sealed)
    }

    pub(crate) fn open(
        &self,
        peer: FlowId,
        request: Option<FlowId>,
        bytes: Vec<u8>,
    ) -> Result<Capability, Error> {
        if bytes.len() != NONCE_LEN + 32 + 16 {
            return Err(Error::Storage);
        }
        let mut bytes = Zeroizing::new(bytes);
        let (nonce, body) = bytes.split_at_mut(NONCE_LEN);
        let nonce = crate::identity::field(nonce)?;
        let raw = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                self.aad(peer, request),
                body,
            )
            .map_err(|_| Error::Encryption)?;
        Capability::new(crate::identity::field(raw)?).map_err(|_| Error::Storage)
    }
}
