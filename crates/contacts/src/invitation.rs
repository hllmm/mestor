use crate::{
    Error, Identity, expiry,
    identity::{field, flow},
};
use async_trait::async_trait;
use libsignal_protocol::{
    CiphertextMessage, Direction as SignalDirection, IdentityChange, IdentityKey, IdentityKeyPair,
    IdentityKeyStore, KyberPreKeyStore, PreKeyBundle, PreKeySignalMessage, PreKeyStore,
    ProtocolAddress, SessionStore, SignalMessage, SignalProtocolError, SignedPreKeyStore,
    initiate_session, message_decrypt, message_encrypt,
};
use mestor_protocol::{
    account::FlowId,
    mailbox::{Capability, Envelope},
};
use rand09::{
    SeedableRng,
    rngs::{OsRng, StdRng},
};
use sha2::{Digest, Sha256};
use std::time::{Duration, UNIX_EPOCH};
use zeroize::Zeroizing;

type SignalResult<T> = Result<T, SignalProtocolError>;

const MAX_CIPHERTEXT: usize = 16 * 1024;
const HEADER: usize = 2 + 16 * 3 + 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Request(Capability),
    Accept(Capability),
    Confirm(Capability),
    Reject,
    Remove,
}

impl Action {
    pub(crate) fn selector(&self) -> u8 {
        match self {
            Self::Request(_) => 1,
            Self::Accept(_) => 2,
            Self::Confirm(_) => 3,
            Self::Reject => 4,
            Self::Remove => 5,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    pub request: FlowId,
    pub sender: FlowId,
    pub recipient: FlowId,
    pub expires_at: u64,
    pub action: Action,
}

pub struct SignalStores<'a> {
    pub sessions: &'a mut dyn SessionStore,
    pub identity: &'a dyn IdentityKeyStore,
    pub prekeys: &'a mut dyn PreKeyStore,
    pub signed_prekeys: &'a dyn SignedPreKeyStore,
    pub kyber_prekeys: &'a mut dyn KyberPreKeyStore,
}

fn signal_failure(error: SignalProtocolError) -> Error {
    match error {
        SignalProtocolError::ApplicationCallbackError(..) => Error::Storage,
        SignalProtocolError::UntrustedIdentity(_) => Error::IdentityChanged,
        _ => Error::Encryption,
    }
}
impl SignalStores<'_> {
    pub async fn initiate(
        &mut self,
        service: &[u8; 64],
        local: &Identity,
        peer: &Identity,
        bundle: &PreKeyBundle,
        now: u64,
    ) -> Result<(), Error> {
        if bundle.identity_key().map_err(|_| Error::Malformed)? != peer.messaging_key() {
            return Err(Error::IdentityChanged);
        }
        let mut pin = Pin::new(service, local, peer, self.identity)?;
        pin.get_identity_key_pair()
            .await
            .map_err(|_| Error::IdentityChanged)?;
        let address = pin.address.clone();
        let mut rng = StdRng::try_from_rng(&mut OsRng).map_err(|_| Error::Encryption)?;
        let time = UNIX_EPOCH
            .checked_add(Duration::from_secs(now))
            .ok_or(Error::Malformed)?;
        initiate_session(
            &address,
            &local.address(),
            self.sessions,
            &mut pin,
            bundle,
            time,
            &mut rng,
        )
        .await
        .map_err(signal_failure)
    }

    pub async fn encrypt(
        &mut self,
        service: &[u8; 64],
        local: &Identity,
        peer: &Identity,
        now: u64,
        plaintext: &[u8],
    ) -> Result<Envelope, Error> {
        let mut pin = Pin::new(service, local, peer, self.identity)?;
        pin.get_identity_key_pair()
            .await
            .map_err(|_| Error::IdentityChanged)?;
        let mut rng = StdRng::try_from_rng(&mut OsRng).map_err(|_| Error::Encryption)?;
        let time = UNIX_EPOCH
            .checked_add(Duration::from_secs(now))
            .ok_or(Error::Malformed)?;
        let address = pin.address.clone();
        let message = message_encrypt(
            plaintext,
            &address,
            &local.address(),
            self.sessions,
            &mut pin,
            time,
            &mut rng,
        )
        .await
        .map_err(signal_failure)?;
        let selector = match &message {
            CiphertextMessage::SignalMessage(_) => 1,
            CiphertextMessage::PreKeySignalMessage(_) => 2,
            _ => return Err(Error::Encryption),
        };
        let mut wire = vec![selector];
        wire.extend_from_slice(message.serialize());
        Envelope::new(wire).map_err(|_| Error::Malformed)
    }

    pub async fn decrypt(
        &mut self,
        envelope: &Envelope,
        service: &[u8; 64],
        local: &Identity,
        peer: &Identity,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let wire = envelope.as_bytes();
        if wire.len() < 2 {
            return Err(Error::Malformed);
        }
        let message = match wire[0] {
            1 => CiphertextMessage::SignalMessage(
                SignalMessage::try_from(&wire[1..]).map_err(|_| Error::Malformed)?,
            ),
            2 => CiphertextMessage::PreKeySignalMessage(
                PreKeySignalMessage::try_from(&wire[1..]).map_err(|_| Error::Malformed)?,
            ),
            _ => return Err(Error::Malformed),
        };
        let mut pin = Pin::new(service, local, peer, self.identity)?;
        pin.get_identity_key_pair()
            .await
            .map_err(|_| Error::IdentityChanged)?;
        let mut rng = StdRng::try_from_rng(&mut OsRng).map_err(|_| Error::Encryption)?;
        let address = pin.address.clone();
        let plaintext = Zeroizing::new(
            message_decrypt(
                &message,
                &address,
                &local.address(),
                self.sessions,
                &mut pin,
                self.prekeys,
                self.signed_prekeys,
                self.kyber_prekeys,
                &mut rng,
            )
            .await
            .map_err(signal_failure)?,
        );
        Ok(plaintext)
    }
}

pub struct OpenedInvitation(pub(crate) Invitation, pub(crate) Identity);

impl OpenedInvitation {
    pub fn invitation(&self) -> &Invitation {
        &self.0
    }
}
impl Invitation {
    pub(crate) async fn seal(
        &self,
        service: &[u8; 64],
        local: &Identity,
        peer: &Identity,
        now: u64,
        stores: &mut SignalStores<'_>,
    ) -> Result<Envelope, Error> {
        self.check(local.account(), peer.account(), now)?;
        let envelope = stores
            .encrypt(service, local, peer, now, &self.encode())
            .await?;
        if envelope.as_bytes().len() > MAX_CIPHERTEXT {
            return Err(Error::Malformed);
        }
        Ok(envelope)
    }

    pub(crate) async fn open(
        envelope: &Envelope,
        service: &[u8; 64],
        local: &Identity,
        peer: &Identity,
        now: u64,
        stores: &mut SignalStores<'_>,
    ) -> Result<Self, Error> {
        if envelope.as_bytes().len() > MAX_CIPHERTEXT {
            return Err(Error::Malformed);
        }
        let plaintext = stores.decrypt(envelope, service, local, peer).await?;
        let invitation = Self::decode(&plaintext)?;
        invitation.check(peer.account(), local.account(), now)?;
        Ok(invitation)
    }
    pub(crate) fn check(&self, sender: FlowId, recipient: FlowId, now: u64) -> Result<(), Error> {
        if self.sender != sender || self.recipient != recipient || sender == recipient {
            return Err(Error::IdentityChanged);
        }
        expiry(self.expires_at, now)
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode().as_slice()).into()
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(HEADER + 32));
        bytes.extend_from_slice(&[1, self.action.selector()]);
        bytes.extend_from_slice(self.request.as_bytes());
        bytes.extend_from_slice(self.sender.as_bytes());
        bytes.extend_from_slice(self.recipient.as_bytes());
        bytes.extend_from_slice(&self.expires_at.to_be_bytes());
        match &self.action {
            Action::Request(cap) | Action::Accept(cap) | Action::Confirm(cap) => {
                bytes.extend_from_slice(cap.as_bytes())
            }
            Action::Reject | Action::Remove => {}
        }
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < HEADER || bytes[0] != 1 {
            return Err(Error::Malformed);
        }
        let action = match (bytes[1], bytes.len()) {
            (selector @ 1..=3, len) if len == HEADER + 32 => {
                let capability =
                    Capability::new(field(&bytes[HEADER..])?).map_err(|_| Error::Malformed)?;
                match selector {
                    1 => Action::Request(capability),
                    2 => Action::Accept(capability),
                    _ => Action::Confirm(capability),
                }
            }
            (4, HEADER) => Action::Reject,
            (5, HEADER) => Action::Remove,
            _ => return Err(Error::Malformed),
        };
        Ok(Self {
            request: flow(&bytes[2..18])?,
            sender: flow(&bytes[18..34])?,
            recipient: flow(&bytes[34..50])?,
            expires_at: u64::from_be_bytes(field(&bytes[50..58])?),
            action,
        })
    }
}

/// Signal receives the verified key for exactly one peer. Identity callbacks
/// cannot silently replace a pin while processing an invitation.
struct Pin<'a> {
    inner: &'a dyn IdentityKeyStore,
    local: IdentityKey,
    peer: IdentityKey,
    address: ProtocolAddress,
}

impl<'a> Pin<'a> {
    fn new(
        service: &[u8; 64],
        local: &Identity,
        peer: &Identity,
        inner: &'a dyn IdentityKeyStore,
    ) -> Result<Self, Error> {
        local.check_service(service)?;
        peer.check_service(service)?;
        Ok(Self {
            inner,
            local: *local.messaging_key(),
            peer: *peer.messaging_key(),
            address: peer.address(),
        })
    }
}

#[async_trait(?Send)]
impl IdentityKeyStore for Pin<'_> {
    async fn get_identity_key_pair(&self) -> SignalResult<IdentityKeyPair> {
        let local = self.inner.get_identity_key_pair().await?;
        if local.identity_key() != &self.local {
            return Err(SignalProtocolError::UntrustedIdentity(self.address.clone()));
        }
        Ok(local)
    }

    async fn get_local_registration_id(&self) -> SignalResult<u32> {
        self.inner.get_local_registration_id().await
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        key: &IdentityKey,
    ) -> SignalResult<IdentityChange> {
        if address != &self.address || key != &self.peer {
            return Err(SignalProtocolError::UntrustedIdentity(address.clone()));
        }
        Ok(IdentityChange::NewOrUnchanged)
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        key: &IdentityKey,
        _: SignalDirection,
    ) -> SignalResult<bool> {
        Ok(address == &self.address && key == &self.peer)
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> SignalResult<Option<IdentityKey>> {
        Ok((address == &self.address).then_some(self.peer))
    }
}
