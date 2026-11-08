use crate::{Error, expiry};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use libsignal_protocol::{DeviceId, IdentityKey, ProtocolAddress};
use mestor_protocol::{
    account::FlowId,
    contact::{MESSAGING_KEY_BYTES, invitation_link_proof, messaging_key_proof},
    directory::DirectoryEntry,
    mailbox::Capability,
};
use ring::signature::{ED25519, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use std::fmt;

const LINK_PREFIX: &str = "mestor://invite/v1/";
pub const IDENTITY_BYTES: usize = mestor_protocol::contact::MESSAGING_CERTIFICATE_BYTES;
const LINK_BYTES: usize = IDENTITY_BYTES + 16 + 32 + 8 + 64;
const FINGERPRINT_VERSION: u32 = 1;
const FINGERPRINT_ITERATIONS: u32 = 5200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    account: FlowId,
    owner: [u8; 32],
    generation: u64,
    messaging: IdentityKey,
    authorization: [u8; 64],
}

impl Identity {
    pub fn verify(
        service: &[u8; 64],
        account: FlowId,
        owner: [u8; 32],
        generation: u64,
        key: [u8; MESSAGING_KEY_BYTES],
        authorization: [u8; 64],
    ) -> Result<Self, Error> {
        if generation == 0 || generation > i64::MAX as u64 || owner == [0; 32] {
            return Err(Error::Malformed);
        }
        let messaging = IdentityKey::decode(&key).map_err(|_| Error::Malformed)?;
        if messaging.serialize().as_ref() != key {
            return Err(Error::Malformed);
        }
        verify(
            &owner,
            &messaging_key_proof(service, account, generation, &key),
            &authorization,
        )?;
        Ok(Self {
            account,
            owner,
            generation,
            messaging,
            authorization,
        })
    }

    pub fn check_directory(&self, entry: &DirectoryEntry) -> Result<(), Error> {
        if self.account != entry.account || self.owner != entry.ownership_key {
            return Err(Error::IdentityChanged);
        }
        Ok(())
    }

    pub fn account(&self) -> FlowId {
        self.account
    }
    pub fn owner_key(&self) -> &[u8; 32] {
        &self.owner
    }
    pub(crate) fn authorization(&self) -> &[u8; 64] {
        &self.authorization
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn messaging_key(&self) -> &IdentityKey {
        &self.messaging
    }

    pub fn address(&self) -> ProtocolAddress {
        let name = format!(
            "{}:{}",
            URL_SAFE_NO_PAD.encode(self.account.as_bytes()),
            self.generation
        );
        ProtocolAddress::new(name, DeviceId::new(1).expect("fixed Signal device ID"))
    }

    pub fn check_service(&self, service: &[u8; 64]) -> Result<(), Error> {
        let key = self.messaging.serialize();
        let key = key.as_ref().try_into().map_err(|_| Error::Malformed)?;
        verify(
            &self.owner,
            &messaging_key_proof(service, self.account, self.generation, key),
            &self.authorization,
        )
    }

    pub fn certificate(&self) -> [u8; IDENTITY_BYTES] {
        let mut bytes = [0; IDENTITY_BYTES];
        bytes[..16].copy_from_slice(self.account.as_bytes());
        bytes[16..48].copy_from_slice(&self.owner);
        bytes[48..56].copy_from_slice(&self.generation.to_be_bytes());
        bytes[56..89].copy_from_slice(&self.messaging.serialize());
        bytes[89..].copy_from_slice(&self.authorization);
        bytes
    }
    pub fn from_certificate(
        service: &[u8; 64],
        bytes: &[u8; IDENTITY_BYTES],
    ) -> Result<Self, Error> {
        Self::verify(
            service,
            flow(&bytes[..16])?,
            field(&bytes[16..48])?,
            u64::from_be_bytes(field(&bytes[48..56])?),
            field(&bytes[56..89])?,
            field(&bytes[89..])?,
        )
    }

    fn fingerprint_id(&self, service: &[u8; 64]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mestor/contact-fingerprint/v1\0");
        hash.update(service);
        hash.update(self.account.as_bytes());
        hash.update(self.owner);
        hash.update(self.generation.to_be_bytes());
        hash.finalize().into()
    }
}

pub struct InviteLink {
    identity: Identity,
    route: FlowId,
    capability: Capability,
    expires_at: u64,
    signature: [u8; 64],
}

impl InviteLink {
    pub fn new(
        service: &[u8; 64],
        identity: Identity,
        route: FlowId,
        capability: Capability,
        expires_at: u64,
        signature: [u8; 64],
        now: u64,
    ) -> Result<Self, Error> {
        expiry(expires_at, now)?;
        identity.check_service(service)?;
        verify(
            identity.owner_key(),
            &invitation_link_proof(
                service,
                identity.account(),
                identity.generation(),
                &field(&identity.messaging_key().serialize())?,
                route,
                &capability,
                expires_at,
            ),
            &signature,
        )?;
        Ok(Self {
            identity,
            route,
            capability,
            expires_at,
            signature,
        })
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }
    pub fn route(&self) -> FlowId {
        self.route
    }
    pub fn capability(&self) -> &Capability {
        &self.capability
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn encode(&self) -> String {
        let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(LINK_BYTES));
        bytes.extend_from_slice(&self.identity.certificate());
        bytes.extend_from_slice(self.route.as_bytes());
        bytes.extend_from_slice(self.capability.as_bytes());
        bytes.extend_from_slice(&self.expires_at.to_be_bytes());
        bytes.extend_from_slice(&self.signature);
        format!("{LINK_PREFIX}{}", URL_SAFE_NO_PAD.encode(&bytes))
    }

    pub fn parse(service: &[u8; 64], link: &str, now: u64) -> Result<Self, Error> {
        let encoded = link.strip_prefix(LINK_PREFIX).ok_or(Error::Malformed)?;
        if encoded.len() != (LINK_BYTES * 4).div_ceil(3) {
            return Err(Error::Malformed);
        }
        let bytes = zeroize::Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| Error::Malformed)?,
        );
        if bytes.len() != LINK_BYTES {
            return Err(Error::Malformed);
        }
        let (identity, route) = bytes.split_at(IDENTITY_BYTES);
        Self::new(
            service,
            Identity::from_certificate(service, &field(identity)?)?,
            flow(&route[..16])?,
            Capability::new(field(&route[16..48])?).map_err(|_| Error::Malformed)?,
            u64::from_be_bytes(field(&route[48..56])?),
            field(&route[56..])?,
            now,
        )
    }
}

impl fmt::Debug for InviteLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteLink([REDACTED])")
    }
}

pub struct Fingerprint(libsignal_protocol::Fingerprint);

impl Fingerprint {
    pub fn new(service: &[u8; 64], local: &Identity, peer: &Identity) -> Result<Self, Error> {
        local.check_service(service)?;
        peer.check_service(service)?;
        if local.account == peer.account {
            return Err(Error::Malformed);
        }
        libsignal_protocol::Fingerprint::new(
            FINGERPRINT_VERSION,
            FINGERPRINT_ITERATIONS,
            &local.fingerprint_id(service),
            local.messaging_key(),
            &peer.fingerprint_id(service),
            peer.messaging_key(),
        )
        .map(Self)
        .map_err(|_| Error::Malformed)
    }

    pub fn display(&self) -> Result<String, Error> {
        self.0.display_string().map_err(|_| Error::Malformed)
    }

    pub fn qr_payload(&self) -> Result<Vec<u8>, Error> {
        self.0.scannable.serialize().map_err(|_| Error::Malformed)
    }

    pub fn matches_scan(&self, payload: &[u8]) -> Result<bool, Error> {
        if payload.len() > 256 {
            return Err(Error::Malformed);
        }
        self.0
            .scannable
            .compare(payload)
            .map_err(|_| Error::Malformed)
    }
}

pub fn contact_route(service: &[u8; 64], a: FlowId, b: FlowId) -> Result<FlowId, Error> {
    if a == b {
        return Err(Error::Malformed);
    }
    let mut accounts = [a.as_bytes(), b.as_bytes()];
    accounts.sort_unstable();
    let mut hash = Sha256::new();
    hash.update(b"Mestor/contact-route/v1\0");
    hash.update(service);
    hash.update(accounts[0]);
    hash.update(accounts[1]);
    flow(&hash.finalize()[..16])
}

pub(crate) fn verify(key: &[u8; 32], message: &[u8; 32], proof: &[u8; 64]) -> Result<(), Error> {
    UnparsedPublicKey::new(&ED25519, key)
        .verify(message, proof)
        .map_err(|_| Error::InvalidSignature)
}

pub(crate) fn flow(bytes: &[u8]) -> Result<FlowId, Error> {
    FlowId::new(field(bytes)?).map_err(|_| Error::Malformed)
}

pub(crate) fn field<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::Malformed)
}
