use super::*;
use libsignal_protocol::{KeyPair, PrivateKey, PublicKey};
use mestor_contacts::IDENTITY_BYTES;
use mestor_protocol::handoff::{HandoffOffer, OFFER_BYTES};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, Salt},
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, UnparsedPublicKey},
};
use rusqlite::Transaction;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    time::Duration,
};

const DOMAIN: &[u8; 4] = b"MHT\x01";
const HEADER: usize = 4 + OFFER_BYTES + IDENTITY_BYTES + 33 + 12;
const SIGNATURE: usize = 64;
const MAX_DATABASE: u64 = 32 * 1024 * 1024;
const MAX_ARCHIVE: u64 = MAX_DATABASE + (HEADER + 32 + 16 + SIGNATURE) as u64;
const STORE_KEY: u8 = 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagedHandoff {
    pub operation: FlowId,
    pub archive_digest: [u8; 32],
}

fn open_database(path: &Path) -> Result<Connection, Error> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.execute_batch(
        "PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF; PRAGMA synchronous = FULL;",
    )?;
    Ok(db)
}

fn exists(db: &Connection, table: &str) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
        [table],
        |row| row.get(0),
    )?)
}

pub(super) fn frozen(db: &Connection) -> Result<Option<HandoffOffer>, Error> {
    if !exists(db, "messaging_handoff_freeze")? {
        return Ok(None);
    }
    let raw: Option<[u8; OFFER_BYTES]> = db
        .query_row(
            "SELECT offer FROM messaging_handoff_freeze WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    raw.map(|raw| HandoffOffer::decode(&raw).map_err(|_| Error::Malformed))
        .transpose()
}

fn freeze(db: &mut Connection, offer: &HandoffOffer) -> Result<(), Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(prior) = frozen(&tx)? {
        return if prior == *offer {
            Ok(())
        } else {
            Err(Error::Conflict)
        };
    }
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS messaging_handoff_freeze (
            id INTEGER PRIMARY KEY CHECK (id = 1), offer BLOB NOT NULL CHECK (length(offer) = 177)
         ) STRICT;",
    )?;
    tx.execute(
        "INSERT INTO messaging_handoff_freeze VALUES (1, ?1)",
        [offer.encode().as_slice()],
    )?;
    let names = {
        let mut query = tx.prepare(
            "SELECT name FROM sqlite_schema WHERE type = 'table'
             AND (name GLOB 'messaging_*' OR name GLOB 'contact*')
             AND name NOT GLOB 'messaging_handoff_*'",
        )?;
        query
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for (index, table) in names.iter().enumerate() {
        for event in ["INSERT", "UPDATE", "DELETE"] {
            tx.execute_batch(&format!(
                "CREATE TRIGGER handoff_frozen_{index}_{event} BEFORE {event} ON \"{}\"
                 BEGIN SELECT RAISE(ABORT, 'chat handoff frozen'); END;",
                table.replace('"', "\"\""),
            ))?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn thaw(tx: &Transaction<'_>, offer: &HandoffOffer) -> Result<(), Error> {
    if frozen(tx)?.as_ref() != Some(offer) {
        return Err(Error::Conflict);
    }
    let triggers = {
        let mut query = tx.prepare(
            "SELECT name FROM sqlite_schema WHERE type = 'trigger' AND name GLOB 'handoff_frozen_*'",
        )?;
        query
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for trigger in triggers {
        tx.execute_batch(&format!(
            "DROP TRIGGER \"{}\"",
            trigger.replace('"', "\"\"")
        ))?;
    }
    tx.execute("DELETE FROM messaging_handoff_freeze", [])?;
    Ok(())
}

impl Messaging {
    pub fn frozen_handoff(path: &Path) -> Result<Option<HandoffOffer>, Error> {
        if !path.exists() {
            return Ok(None);
        }
        frozen(&Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?)
    }

    /// Call only after the current source session confirms cancellation.
    pub fn cancel_handoff(path: &Path, offer: &HandoffOffer) -> Result<(), Error> {
        let mut db = open_database(path)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        thaw(&tx, offer)?;
        tx.commit()?;
        Ok(())
    }

    pub fn handoff_encryption_key(device_storage: &[u8; 32]) -> Result<[u8; 33], Error> {
        destination_private(device_storage)?
            .public_key()
            .map_err(|_| Error::Crypto)?
            .serialize()
            .as_ref()
            .try_into()
            .map_err(|_| Error::Crypto)
    }

    pub fn handoff_storage_key(
        path: &Path,
        service: &[u8; 64],
        identity: &Identity,
        device_storage: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        if !exists(&db, "messaging_handoff_installed")? {
            return Ok(Zeroizing::new(*device_storage));
        }
        let raw: Vec<u8> = db.query_row(
            "SELECT wrapped_key FROM messaging_handoff_installed WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        let protector = Protection::new(device_storage, service, identity)?;
        let key = protector.open(STORE_KEY, &[], raw)?;
        Ok(Zeroizing::new(
            key.as_slice().try_into().map_err(|_| Error::Protection)?,
        ))
    }

    pub fn staged_handoff(path: &Path) -> Result<Option<StagedHandoff>, Error> {
        if !path.exists() {
            return Ok(None);
        }
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        if !exists(&db, "messaging_handoff_installed")? {
            return Ok(None);
        }
        let (operation, archive_digest) = db.query_row(
            "SELECT operation, archive_digest FROM messaging_handoff_installed WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok(Some(StagedHandoff {
            operation: flow(operation)?,
            archive_digest,
        }))
    }

    pub fn export_handoff(
        path: &Path,
        service: &[u8; 64],
        identity: &Identity,
        device_storage: &[u8; 32],
        offer: &HandoffOffer,
        archive: &Path,
        now: u64,
    ) -> Result<[u8; 32], Error> {
        verify_offer(offer, service, identity, now)?;
        let key = Self::handoff_storage_key(path, service, identity, device_storage)?;
        let mut db = open_database(path)?;
        let raw = db.query_row(
            "SELECT local_identity FROM messaging_context WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        let local = read_local(&Protection::new(&key, service, identity)?, identity, raw)?;
        let page_count: u64 =
            db.pragma_query_value(None, "page_count", |row| row.get::<_, i64>(0))? as u64;
        let page_size: u64 =
            db.pragma_query_value(None, "page_size", |row| row.get::<_, i64>(0))? as u64;
        if page_count.saturating_mul(page_size) > MAX_DATABASE {
            return Err(Error::Capacity);
        }
        freeze(&mut db, offer)?;
        if archive.exists() {
            let bytes = bounded(archive, MAX_ARCHIVE)?;
            let parsed = parse_archive(&bytes, service, identity.owner_key(), now)?;
            if parsed.offer != *offer || parsed.identity != *identity {
                return Err(Error::Conflict);
            }
            return Ok(Sha256::digest(&bytes).into());
        }
        let parent = archive.parent().ok_or(Error::Storage)?;
        let copy = tempfile::NamedTempFile::new_in(parent).map_err(|_| Error::Storage)?;
        {
            let mut target = Connection::open(copy.path())?;
            let backup = rusqlite::backup::Backup::new(&db, &mut target)?;
            backup.run_to_completion(64, Duration::from_millis(10), None)?;
        }
        let snapshot = bounded(copy.path(), MAX_DATABASE)?;
        let mut rng = StdRng::try_from_rng(&mut OsRng).map_err(|_| Error::Crypto)?;
        let ephemeral = KeyPair::generate(&mut rng);
        let public =
            PublicKey::deserialize(&offer.destination_encryption).map_err(|_| Error::Malformed)?;
        let agreement = Zeroizing::new(
            ephemeral
                .calculate_agreement(&public)
                .map_err(|_| Error::Crypto)?,
        );
        let mut nonce = [0; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Error::Crypto)?;
        let mut header = Vec::with_capacity(HEADER);
        header.extend_from_slice(DOMAIN);
        header.extend_from_slice(&offer.encode());
        header.extend_from_slice(&identity.certificate());
        header.extend_from_slice(&ephemeral.public_key.serialize());
        header.extend_from_slice(&nonce);
        let mut body = Zeroizing::new(Vec::with_capacity(32 + snapshot.len() + 16));
        body.extend_from_slice(key.as_slice());
        body.extend_from_slice(&snapshot);
        transfer_key(&agreement, &header)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&header),
                &mut *body,
            )
            .map_err(|_| Error::Protection)?;
        let mut hash = Sha256::new();
        hash.update(&header);
        hash.update(&body);
        let signature = local
            .pair
            .private_key()
            .calculate_signature(&hash.finalize(), &mut rng)
            .map_err(|_| Error::Crypto)?;
        let mut file = tempfile::NamedTempFile::new_in(parent).map_err(|_| Error::Storage)?;
        for bytes in [&header[..], &body[..], signature.as_ref()] {
            file.write_all(bytes).map_err(|_| Error::Storage)?;
        }
        persist(file, archive)?;
        let mut hash = Sha256::new();
        hash.update(header);
        hash.update(&body);
        hash.update(signature);
        Ok(hash.finalize().into())
    }

    pub fn copy_handoff(archive: &Path, output: &Path) -> Result<(), Error> {
        let bytes = bounded(archive, MAX_ARCHIVE)?;
        let mut pending = tempfile::NamedTempFile::new_in(output.parent().ok_or(Error::Storage)?)
            .map_err(|_| Error::Storage)?;
        pending.write_all(&bytes).map_err(|_| Error::Storage)?;
        persist(pending, output)
    }

    pub fn install_handoff(
        archive: &Path,
        path: &Path,
        service: &[u8; 64],
        account: FlowId,
        recipient: (&[u8; 32], &[u8; 32]),
        storage: &[u8; 32],
        now: u64,
    ) -> Result<StagedHandoff, Error> {
        let (owner, device) = recipient;
        let bytes = bounded(archive, MAX_ARCHIVE)?;
        let parsed = parse_archive(&bytes, service, owner, now)?;
        if parsed.offer.account != account
            || &parsed.offer.destination_device != device
            || parsed.offer.destination_encryption != Self::handoff_encryption_key(storage)?
        {
            return Err(Error::Identity);
        }
        let staged = StagedHandoff {
            operation: parsed.offer.operation,
            archive_digest: Sha256::digest(&bytes).into(),
        };
        if path.exists() {
            return if Self::staged_handoff(path)? == Some(staged) {
                Ok(staged)
            } else {
                Err(Error::Conflict)
            };
        }
        let ephemeral = PublicKey::deserialize(parsed.ephemeral).map_err(|_| Error::Malformed)?;
        let agreement = Zeroizing::new(
            destination_private(storage)?
                .calculate_agreement(&ephemeral)
                .map_err(|_| Error::Crypto)?,
        );
        let mut body = Zeroizing::new(parsed.body.to_vec());
        let raw = transfer_key(&agreement, parsed.header)?
            .open_in_place(
                Nonce::assume_unique_for_key(parsed.nonce),
                Aad::from(parsed.header),
                &mut body,
            )
            .map_err(|_| Error::Protection)?;
        let (key, database) = raw.split_first_chunk::<32>().ok_or(Error::Malformed)?;
        if database.len() as u64 > MAX_DATABASE {
            return Err(Error::Capacity);
        }
        let mut pending = tempfile::NamedTempFile::new_in(path.parent().ok_or(Error::Storage)?)
            .map_err(|_| Error::Storage)?;
        pending.write_all(database).map_err(|_| Error::Storage)?;
        if Self::saved_identity(pending.path(), service, account)?.as_ref()
            != Some(&parsed.identity)
        {
            return Err(Error::Identity);
        }
        {
            let mut db = open_database(pending.path())?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let raw = tx.query_row(
                "SELECT local_identity FROM messaging_context WHERE id = 1",
                [],
                |row| row.get(0),
            )?;
            read_local(
                &Protection::new(key, service, &parsed.identity)?,
                &parsed.identity,
                raw,
            )?;
            thaw(&tx, &parsed.offer)?;
            let protector = Protection::new(storage, service, &parsed.identity)?;
            let wrapped = protector.seal(STORE_KEY, &[], key)?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS messaging_handoff_installed (
                    id INTEGER PRIMARY KEY CHECK (id = 1), operation BLOB NOT NULL CHECK (length(operation) = 16),
                    archive_digest BLOB NOT NULL CHECK (length(archive_digest) = 32),
                    wrapped_key BLOB NOT NULL CHECK (length(wrapped_key) = 60)
                 ) STRICT;",
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO messaging_handoff_installed VALUES (1, ?1, ?2, ?3)",
                params![staged.operation.as_bytes(), staged.archive_digest, wrapped],
            )?;
            tx.execute("DELETE FROM messaging_mailbox_access", [])?;
            if exists(&tx, "messaging_notification_checkpoint")? {
                tx.execute(
                    "UPDATE messaging_notification_checkpoint SET handled = received WHERE id = 1",
                    [],
                )?;
            }
            tx.commit()?;
        }
        persist(pending, path)?;
        Ok(staged)
    }
}

fn verify_offer(
    offer: &HandoffOffer,
    service: &[u8; 64],
    local: &Identity,
    now: u64,
) -> Result<(), Error> {
    HandoffOffer::decode(&offer.encode()).map_err(|_| Error::Malformed)?;
    if offer.account != local.account() || offer.source_generation < local.generation() {
        return Err(Error::Identity);
    }
    if offer.expires_at <= now || offer.expires_at - now > 24 * 60 * 60 + 300 {
        return Err(Error::Malformed);
    }
    UnparsedPublicKey::new(&ED25519, local.owner_key())
        .verify(&offer.ownership_message(service), &offer.ownership_proof)
        .map_err(|_| Error::Identity)
}

struct Archive<'a> {
    offer: HandoffOffer,
    identity: Identity,
    header: &'a [u8],
    body: &'a [u8],
    ephemeral: &'a [u8],
    nonce: [u8; 12],
}

fn parse_archive<'a>(
    bytes: &'a [u8],
    service: &[u8; 64],
    owner: &[u8; 32],
    now: u64,
) -> Result<Archive<'a>, Error> {
    let (content, signature) = bytes
        .split_last_chunk::<SIGNATURE>()
        .ok_or(Error::Malformed)?;
    let (header, body) = content
        .split_first_chunk::<HEADER>()
        .ok_or(Error::Malformed)?;
    if &header[..4] != DOMAIN {
        return Err(Error::Malformed);
    }
    let (offer, rest) = header[4..]
        .split_first_chunk::<OFFER_BYTES>()
        .ok_or(Error::Malformed)?;
    let (certificate, rest) = rest
        .split_first_chunk::<IDENTITY_BYTES>()
        .ok_or(Error::Malformed)?;
    let (ephemeral, nonce) = rest.split_first_chunk::<33>().ok_or(Error::Malformed)?;
    let offer = HandoffOffer::decode(offer).map_err(|_| Error::Malformed)?;
    let identity = Identity::from_certificate(service, certificate)?;
    if identity.owner_key() != owner
        || !identity
            .messaging_key()
            .public_key()
            .verify_signature(&Sha256::digest(content), signature)
    {
        return Err(Error::Identity);
    }
    verify_offer(&offer, service, &identity, now)?;
    Ok(Archive {
        offer,
        identity,
        header,
        body,
        ephemeral,
        nonce: nonce.try_into().map_err(|_| Error::Malformed)?,
    })
}

fn destination_private(storage: &[u8; 32]) -> Result<PrivateKey, Error> {
    let key = derive(storage, b"Mestor/handoff-destination/v1", b"X25519")?;
    PrivateKey::deserialize(key.as_slice()).map_err(|_| Error::Crypto)
}

fn transfer_key(secret: &[u8], header: &[u8]) -> Result<LessSafeKey, Error> {
    let key = derive(
        secret,
        &Sha256::digest(header),
        b"Mestor/handoff-archive/v1",
    )?;
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key.as_slice()).map_err(|_| Error::Crypto)?,
    ))
}

fn derive(secret: &[u8], salt: &[u8], label: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let prk = Salt::new(HKDF_SHA256, salt).extract(secret);
    let info = [label];
    let mut key = Zeroizing::new([0; 32]);
    prk.expand(&info, HKDF_SHA256)
        .map_err(|_| Error::Crypto)?
        .fill(key.as_mut())
        .map_err(|_| Error::Crypto)?;
    Ok(key)
}

fn bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| Error::Storage)?
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Storage)?;
    if bytes.len() as u64 > maximum {
        return Err(Error::Capacity);
    }
    Ok(bytes)
}

fn persist(file: tempfile::NamedTempFile, path: &Path) -> Result<(), Error> {
    file.as_file().sync_all().map_err(|_| Error::Storage)?;
    file.persist_noclobber(path).map_err(|_| Error::Storage)?;
    #[cfg(unix)]
    File::open(path.parent().ok_or(Error::Storage)?)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| Error::Storage)?;
    Ok(())
}
