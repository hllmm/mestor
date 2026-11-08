use crate::{Error, protection::Protection};
use async_trait::async_trait;
use libsignal_protocol::{
    Direction, GenericSignedPreKey, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore,
    KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyId, PreKeyRecord, PreKeyStore,
    ProtocolAddress, PublicKey, SessionRecord, SessionStore, SignalProtocolError as SignalError,
    SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore,
};
use mestor_contacts::SignalStores;
use rusqlite::{OptionalExtension, Transaction, params};
use zeroize::Zeroizing;

type SignalResult<T> = Result<T, SignalError>;
const SESSION: u8 = 1;
const SIGNED: u8 = 2;
const EC: u8 = 3;
const KYBER: u8 = 4;
pub(crate) const LOCAL_IDENTITY: u8 = 5;

#[derive(Clone, Copy)]
pub(crate) struct Records<'a, 'db> {
    pub(crate) tx: &'a Transaction<'db>,
    pub(crate) protection: &'a Protection,
}

impl Records<'_, '_> {
    fn read(self, kind: u8, locator: &[u8]) -> SignalResult<Option<Zeroizing<Vec<u8>>>> {
        let raw = self
            .tx
            .query_row(
                "SELECT record FROM messaging_signal WHERE kind = ?1 AND locator = ?2",
                params![kind, locator],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| {
                SignalError::for_application_callback("read protected record")(Error::Storage)
            })?;
        raw.map(|bytes| self.protection.open(kind, locator, bytes))
            .transpose()
            .map_err(SignalError::for_application_callback(
                "open protected record",
            ))
    }

    fn write(self, kind: u8, locator: &[u8], raw: Zeroizing<Vec<u8>>) -> SignalResult<()> {
        let protected = self.protection.seal(kind, locator, &raw).map_err(
            SignalError::for_application_callback("seal protected record"),
        )?;
        self.tx
            .execute(
                "INSERT INTO messaging_signal VALUES (?1, ?2, ?3)
             ON CONFLICT(kind, locator) DO UPDATE SET record = excluded.record",
                params![kind, locator, protected],
            )
            .map_err(|_| {
                SignalError::for_application_callback("write protected record")(Error::Storage)
            })?;
        Ok(())
    }

    fn remove(self, kind: u8, locator: &[u8]) -> SignalResult<()> {
        self.tx
            .execute(
                "DELETE FROM messaging_signal WHERE kind = ?1 AND locator = ?2",
                params![kind, locator],
            )
            .map_err(|_| {
                SignalError::for_application_callback("delete protected record")(Error::Storage)
            })?;
        Ok(())
    }

    pub(crate) fn forget_session(self, address: &ProtocolAddress) -> SignalResult<()> {
        self.remove(SESSION, address.to_string().as_bytes())
    }

    pub(crate) fn retire(self, id: u32) -> SignalResult<()> {
        self.remove(KYBER, &id.to_be_bytes())?;
        self.remove(EC, &id.to_be_bytes())
    }
    pub(crate) fn signed(self, id: SignedPreKeyId) -> SignalResult<Option<SignedPreKeyRecord>> {
        self.read(SIGNED, &u32::from(id).to_be_bytes())?
            .map(|bytes| SignedPreKeyRecord::deserialize(&bytes))
            .transpose()
    }
}

#[async_trait(?Send)]
impl SessionStore for Records<'_, '_> {
    async fn load_session(&self, address: &ProtocolAddress) -> SignalResult<Option<SessionRecord>> {
        self.read(SESSION, address.to_string().as_bytes())?
            .map(|raw| SessionRecord::deserialize(&raw))
            .transpose()
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> SignalResult<()> {
        self.write(
            SESSION,
            address.to_string().as_bytes(),
            Zeroizing::new(record.serialize()?),
        )
    }
}

#[async_trait(?Send)]
impl PreKeyStore for Records<'_, '_> {
    async fn get_pre_key(&self, id: PreKeyId) -> SignalResult<PreKeyRecord> {
        let raw = self
            .read(EC, &u32::from(id).to_be_bytes())?
            .ok_or(SignalError::InvalidPreKeyId)?;
        PreKeyRecord::deserialize(&raw)
    }

    async fn save_pre_key(&mut self, id: PreKeyId, record: &PreKeyRecord) -> SignalResult<()> {
        self.write(
            EC,
            &u32::from(id).to_be_bytes(),
            Zeroizing::new(record.serialize()?),
        )
    }

    async fn remove_pre_key(&mut self, id: PreKeyId) -> SignalResult<()> {
        self.remove(EC, &u32::from(id).to_be_bytes())
    }
}

#[async_trait(?Send)]
impl SignedPreKeyStore for Records<'_, '_> {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> SignalResult<SignedPreKeyRecord> {
        self.signed(id)?.ok_or(SignalError::InvalidSignedPreKeyId)
    }

    async fn save_signed_pre_key(
        &mut self,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> SignalResult<()> {
        self.write(
            SIGNED,
            &u32::from(id).to_be_bytes(),
            Zeroizing::new(record.serialize()?),
        )
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for Records<'_, '_> {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> SignalResult<KyberPreKeyRecord> {
        let raw = self
            .read(KYBER, &u32::from(id).to_be_bytes())?
            .ok_or(SignalError::InvalidKyberPreKeyId)?;
        KyberPreKeyRecord::deserialize(&raw)
    }

    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> SignalResult<()> {
        self.write(
            KYBER,
            &u32::from(id).to_be_bytes(),
            Zeroizing::new(record.serialize()?),
        )
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        id: KyberPreKeyId,
        _: SignedPreKeyId,
        _: &PublicKey,
    ) -> SignalResult<()> {
        let id = u32::from(id);
        let changed = self
            .tx
            .execute(
                "UPDATE messaging_publications SET consumed = 1 WHERE key_id = ?1 AND consumed = 0",
                [id],
            )
            .map_err(|_| {
                SignalError::for_application_callback("consume published prekey")(Error::Storage)
            })?;
        if changed != 1 {
            return Err(SignalError::InvalidKyberPreKeyId);
        }
        self.retire(id)
    }
}

pub(crate) struct LocalKey {
    pub(crate) pair: IdentityKeyPair,
    pub(crate) registration: u32,
}

impl LocalKey {
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let keys = Zeroizing::new(self.pair.serialize());
        let mut bytes = Zeroizing::new(self.registration.to_be_bytes().to_vec());
        bytes.extend_from_slice(&keys);
        bytes
    }

    pub(crate) fn decode(raw: &[u8]) -> Result<Self, Error> {
        let (registration, pair) = raw.split_first_chunk::<4>().ok_or(Error::Protection)?;
        let registration = u32::from_be_bytes(*registration);
        if !(1..=16380).contains(&registration) {
            return Err(Error::Protection);
        }
        Ok(Self {
            pair: IdentityKeyPair::try_from(pair)?,
            registration,
        })
    }
}

#[async_trait(?Send)]
impl IdentityKeyStore for LocalKey {
    async fn get_identity_key_pair(&self) -> SignalResult<IdentityKeyPair> {
        Ok(self.pair)
    }
    async fn get_local_registration_id(&self) -> SignalResult<u32> {
        Ok(self.registration)
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        _: &IdentityKey,
    ) -> SignalResult<IdentityChange> {
        Err(SignalError::UntrustedIdentity(address.clone()))
    }

    async fn is_trusted_identity(
        &self,
        _: &ProtocolAddress,
        _: &IdentityKey,
        _: Direction,
    ) -> SignalResult<bool> {
        Ok(false)
    }

    async fn get_identity(&self, _: &ProtocolAddress) -> SignalResult<Option<IdentityKey>> {
        Ok(None)
    }
}

/// Each callback shares the enclosing SQLite transaction. Dropping the
/// transaction also undoes partial upstream callback effects.
pub(crate) struct Adapter<'a, 'db> {
    local: LocalKey,
    sessions: Records<'a, 'db>,
    ec: Records<'a, 'db>,
    signed: Records<'a, 'db>,
    kyber: Records<'a, 'db>,
}

impl<'a, 'db> Adapter<'a, 'db> {
    pub(crate) fn new(records: Records<'a, 'db>, local: LocalKey) -> Self {
        Self {
            local,
            sessions: records,
            ec: records,
            signed: records,
            kyber: records,
        }
    }

    pub(crate) fn signal(&mut self) -> SignalStores<'_> {
        SignalStores {
            sessions: &mut self.sessions,
            identity: &self.local,
            prekeys: &mut self.ec,
            signed_prekeys: &self.signed,
            kyber_prekeys: &mut self.kyber,
        }
    }
}
