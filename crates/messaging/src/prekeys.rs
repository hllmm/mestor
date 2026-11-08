use crate::{
    Error,
    crypto_adapter::{LocalKey, Records},
};
use libsignal_protocol::{
    GenericSignedPreKey, KeyPair, KyberPreKeyRecord, KyberPreKeyStore, PreKeyBundle, PreKeyRecord,
    PreKeyStore, PublicKey, SignedPreKeyRecord, SignedPreKeyStore, Timestamp, kem,
};
use mestor_contacts::Identity;
use mestor_protocol::{
    account::FlowId,
    mailbox::{ManageAction, RETRY_SECONDS},
    prekeys::{EC_KEY_BYTES, KYBER_KEY_BYTES, PREKEY_BUNDLE_BYTES, PublicPrekey, SIGNATURE_BYTES},
};
use rand09::{
    SeedableRng,
    rngs::{OsRng, StdRng},
};
use rusqlite::OptionalExtension;

const SIGNED_ID: u32 = 1;
const MAX_ACTIVE: i64 = 128;
const MAX_PUBLICATIONS: i64 = 65536;
const PRIVATE_RETENTION: i64 = (3 * RETRY_SECONDS + 300) as i64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Publication {
    pub created_at: u64,
    pub bundle: PublicPrekey,
}

impl Publication {
    pub fn action(self) -> ManageAction {
        ManageAction::PublishPrekey {
            created_at: self.created_at,
            bundle: self.bundle,
        }
    }
}

/// Convert a claimed public record into a bundle for the already verified
/// peer. Signal checks the signatures during session establishment.
pub fn claimed_bundle(public: &PublicPrekey, peer: &Identity) -> Result<PreKeyBundle, Error> {
    let mut raw = &public.as_bytes()[8..];
    let ec = take(&mut raw, EC_KEY_BYTES);
    let signed = take(&mut raw, EC_KEY_BYTES);
    let signed_signature = take(&mut raw, SIGNATURE_BYTES);
    let kyber = take(&mut raw, KYBER_KEY_BYTES);
    let kyber_signature = take(&mut raw, SIGNATURE_BYTES);
    Ok(PreKeyBundle::new(
        public.registration(),
        peer.address().device_id(),
        Some((
            public.id().into(),
            PublicKey::deserialize(ec).map_err(|_| Error::Malformed)?,
        )),
        SIGNED_ID.into(),
        PublicKey::deserialize(signed).map_err(|_| Error::Malformed)?,
        signed_signature.to_vec(),
        public.id().into(),
        kem::PublicKey::deserialize(kyber)?,
        kyber_signature.to_vec(),
        *peer.messaging_key(),
    )?)
}

fn take<'a>(raw: &mut &'a [u8], len: usize) -> &'a [u8] {
    let (field, remaining) = raw.split_at(len);
    *raw = remaining;
    field
}

fn encode(bundle: &PreKeyBundle) -> Result<PublicPrekey, Error> {
    let mut raw = Vec::with_capacity(PREKEY_BUNDLE_BYTES);
    raw.extend_from_slice(&u32::from(bundle.kyber_pre_key_id()?).to_be_bytes());
    raw.extend_from_slice(&bundle.registration_id()?.to_be_bytes());
    raw.extend_from_slice(&bundle.pre_key_public()?.ok_or(Error::Crypto)?.serialize());
    raw.extend_from_slice(&bundle.signed_pre_key_public()?.serialize());
    raw.extend_from_slice(bundle.signed_pre_key_signature()?);
    raw.extend_from_slice(&bundle.kyber_pre_key_public()?.serialize());
    raw.extend_from_slice(bundle.kyber_pre_key_signature()?);
    PublicPrekey::new(raw.try_into().map_err(|_| Error::Crypto)?).map_err(|_| Error::Crypto)
}

fn retire_expired(records: Records<'_, '_>, now: i64) -> Result<(), Error> {
    let mut query = records.tx.prepare(
        "UPDATE messaging_publications SET consumed = 1 WHERE consumed = 0 AND created_at <= ?1 RETURNING key_id",
    )?;
    let expired = query
        .query_map([now.saturating_sub(PRIVATE_RETENTION)], |row| {
            row.get::<_, u32>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for id in expired {
        records.retire(id)?;
    }
    Ok(())
}
pub(crate) async fn reserve(
    mut records: Records<'_, '_>,
    identity: &Identity,
    local: &LocalKey,
    publication: FlowId,
    now: u64,
) -> Result<Publication, Error> {
    let timestamp_seconds = i64::try_from(now)
        .ok()
        .filter(|value| *value > 0)
        .ok_or(Error::Malformed)?;
    retire_expired(records, timestamp_seconds)?;
    let existing: Option<(u32, bool, i64)> = records
        .tx
        .query_row(
            "SELECT key_id, consumed, created_at FROM messaging_publications WHERE publication = ?1",
            [publication.as_bytes()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let (signed, ec, kyber, created_at) = if let Some((id, consumed, created_at)) = existing {
        if consumed {
            return Err(Error::PrekeyUsed);
        }
        (
            records.get_signed_pre_key(SIGNED_ID.into()).await?,
            records.get_pre_key(id.into()).await?,
            records.get_kyber_pre_key(id.into()).await?,
            created_at,
        )
    } else {
        let (active, total): (i64, i64) = records.tx.query_row(
            "SELECT count(*) FILTER (WHERE consumed = 0), count(*) FROM messaging_publications",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if active >= MAX_ACTIVE || total >= MAX_PUBLICATIONS {
            return Err(Error::Capacity);
        }

        let timestamp = Timestamp::from_epoch_millis(
            now.checked_mul(1000)
                .filter(|v| *v > 0)
                .ok_or(Error::Malformed)?,
        );
        let mut rng = StdRng::try_from_rng(&mut OsRng).map_err(|_| Error::Crypto)?;
        let signing = local.pair.private_key();
        let signed = match records.signed(SIGNED_ID.into())? {
            Some(signed) => signed,
            None => {
                let pair = KeyPair::generate(&mut rng);
                let signature = signing
                    .calculate_signature(&pair.public_key.serialize(), &mut rng)
                    .map_err(|_| Error::Crypto)?;
                let signed =
                    SignedPreKeyRecord::new(SIGNED_ID.into(), timestamp, &pair, &signature);
                records
                    .save_signed_pre_key(SIGNED_ID.into(), &signed)
                    .await?;
                signed
            }
        };
        let id: u32 = records.tx.query_row(
            "INSERT INTO messaging_publications(publication, created_at) VALUES (?1, ?2) RETURNING key_id",
            rusqlite::params![publication.as_bytes(), timestamp_seconds],
            |row| row.get(0),
        )?;
        let ec = PreKeyRecord::new(id.into(), &KeyPair::generate(&mut rng));
        let kem = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
        let signature = signing
            .calculate_signature(&kem.public_key.serialize(), &mut rng)
            .map_err(|_| Error::Crypto)?;
        let kyber = KyberPreKeyRecord::new(id.into(), timestamp, &kem, &signature);
        records.save_pre_key(id.into(), &ec).await?;
        records.save_kyber_pre_key(id.into(), &kyber).await?;
        (signed, ec, kyber, timestamp_seconds)
    };
    let bundle = PreKeyBundle::new(
        local.registration,
        identity.address().device_id(),
        Some((ec.id()?, ec.public_key()?)),
        signed.id()?,
        signed.public_key()?,
        signed.signature()?,
        kyber.id()?,
        kyber.public_key()?,
        kyber.signature()?,
        *identity.messaging_key(),
    )?;
    Ok(Publication {
        created_at: created_at as u64,
        bundle: encode(&bundle)?,
    })
}
