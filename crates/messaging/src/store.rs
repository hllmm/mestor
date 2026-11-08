use crate::{
    Error, MAX_TEXT_BYTES,
    crypto_adapter::{Adapter, LOCAL_IDENTITY, LocalKey, Records},
    prekeys,
    protection::Protection,
};
use libsignal_protocol::{IdentityKeyPair, PreKeyBundle};
use mestor_contacts::{Identity, Store as Contacts, contact_route};
use mestor_protocol::{
    account::FlowId,
    mailbox::{Delivery, Envelope, Receipt},
};
use rand09::{
    Rng, SeedableRng,
    rngs::{OsRng, StdRng},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::path::Path;
use zeroize::Zeroizing;

const SCHEMA: &str = include_str!("../../../migrations/client/0003_messaging.sql");
const ENVELOPE_DOMAIN: &[u8; 4] = b"MSE\x01";
const ROUTE_BYTES: usize = 20;
const TEXT_DOMAIN: &[u8; 4] = b"MST\x01";
const HEADER_BYTES: usize = TEXT_DOMAIN.len() + 3 * 16;
const HISTORY_OUT: u8 = 6;
const HISTORY_IN: u8 = 7;
const OUT: i64 = 1;
const IN: i64 = 2;
const PAGE: i64 = 50;
const MAX_PENDING: i64 = 1024;

pub struct Messaging {
    db: Connection,
    protection: Protection,
    service: [u8; 64],
    local: Identity,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingSend {
    pub message: FlowId,
    pub created_at: u64,
    pub envelope: Envelope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendState {
    Pending,
    Submitted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ack {
    pub sequence: u64,
    pub digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receive {
    pub message: FlowId,
    pub inserted: bool,
    pub ack: Ack,
}

impl Messaging {
    /// Provision the certified local private key on first open. Later opens
    /// authenticate the stored record and reject a different service or device.
    pub fn open(
        path: &Path,
        service: [u8; 64],
        local: Identity,
        storage_key: &[u8; 32],
        provision: Option<IdentityKeyPair>,
    ) -> Result<Self, Error> {
        local.check_service(&service)?;
        let protection = Protection::new(storage_key, &service, &local)?;
        let mut db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF; PRAGMA synchronous = FULL;",
        )?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        let existing: Option<(bool, Vec<u8>)> = tx
            .query_row(
                "SELECT service = ?1 AND account = ?2 AND generation = ?3, local_identity
             FROM messaging_context WHERE id = 1",
                params![
                    service,
                    local.account().as_bytes(),
                    local.generation() as i64
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((same, raw)) = existing {
            if !same {
                return Err(Error::Identity);
            }
            read_local(&protection, &local, raw)?;
        } else {
            let pair = provision.ok_or(Error::Identity)?;
            if pair.identity_key() != local.messaging_key() {
                return Err(Error::Identity);
            }
            let mut rng = StdRng::try_from_rng(&mut OsRng).map_err(|_| Error::Crypto)?;
            let key = LocalKey {
                pair,
                registration: rng.random_range(1..=16380),
            };
            let protected = protection.seal(LOCAL_IDENTITY, &[], &key.encode())?;
            tx.execute(
                "INSERT INTO messaging_context VALUES (1, ?1, ?2, ?3, ?4)",
                params![
                    service,
                    local.account().as_bytes(),
                    local.generation() as i64,
                    protected
                ],
            )?;
        }
        tx.commit()?;
        Ok(Self {
            db,
            protection,
            service,
            local,
        })
    }

    /// Reserve one durable EC/Kyber pair and return its public-only bundle.
    /// A retry with the same publication ID returns the same unused bundle.
    pub async fn reserve_publication(
        &mut self,
        publication: FlowId,
        now: u64,
    ) -> Result<crate::Publication, Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let records = Records {
            tx: &tx,
            protection: &self.protection,
        };
        let key = load_local(records, &self.local)?;
        let bundle = prekeys::reserve(records, &self.local, &key, publication, now).await?;
        tx.commit()?;
        Ok(bundle)
    }

    /// Commit an authenticated session with the current accepted contact.
    pub async fn initiate(
        &mut self,
        peer: &Identity,
        bundle: &PreKeyBundle,
        now: u64,
    ) -> Result<(), Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Contacts::require_accepted(&tx, &self.service, self.local.account(), peer)?;
        let records = Records {
            tx: &tx,
            protection: &self.protection,
        };
        if bundle.identity_key()? != peer.messaging_key() {
            return Err(Error::Identity);
        }
        if libsignal_protocol::SessionStore::load_session(&records, &peer.address())
            .await?
            .is_some()
        {
            return Ok(());
        }
        Adapter::new(records, load_local(records, &self.local)?)
            .signal()
            .initiate(&self.service, &self.local, peer, bundle, now)
            .await?;
        tx.commit()?;
        Ok(())
    }

    /// Record one send before exposing it to the network worker.
    pub async fn queue_text(
        &mut self,
        peer: &Identity,
        message: FlowId,
        text: &str,
        now: u64,
    ) -> Result<SendState, Error> {
        let created_at = positive(now)?;
        if text.is_empty() || text.len() > MAX_TEXT_BYTES {
            return Err(Error::Malformed);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Contacts::require_accepted(&tx, &self.service, self.local.account(), peer)?;
        let prior: Option<([u8; 16], bool)> = tx
            .query_row(
                "SELECT peer, ciphertext IS NOT NULL FROM messaging_outbox WHERE message = ?1",
                [message.as_bytes()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((recipient, pending)) = prior {
            if &recipient != peer.account().as_bytes() {
                return Err(Error::Conflict);
            }
            let stored = history(&tx, &self.protection, peer.account(), message, OUT)?
                .ok_or(Error::Storage)?;
            if stored.as_slice() != text.as_bytes() {
                return Err(Error::Conflict);
            }
            return Ok(if pending {
                SendState::Pending
            } else {
                SendState::Submitted
            });
        }
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM messaging_outbox WHERE ciphertext IS NOT NULL",
            [],
            |row| row.get(0),
        )?;
        if count >= MAX_PENDING {
            return Err(Error::Capacity);
        }

        let mut body = Zeroizing::new(Vec::with_capacity(HEADER_BYTES + text.len()));
        body.extend_from_slice(TEXT_DOMAIN);
        body.extend_from_slice(message.as_bytes());
        body.extend_from_slice(self.local.account().as_bytes());
        body.extend_from_slice(peer.account().as_bytes());
        body.extend_from_slice(text.as_bytes());
        let records = Records {
            tx: &tx,
            protection: &self.protection,
        };
        let envelope = Adapter::new(records, load_local(records, &self.local)?)
            .signal()
            .encrypt(&self.service, &self.local, peer, now, &body)
            .await?;
        let route = contact_route(&self.service, self.local.account(), peer.account())?;
        let mut routed = Vec::with_capacity(ROUTE_BYTES + envelope.as_bytes().len());
        routed.extend_from_slice(ENVELOPE_DOMAIN);
        routed.extend_from_slice(route.as_bytes());
        routed.extend_from_slice(envelope.as_bytes());
        let envelope = Envelope::new(routed).map_err(|_| Error::Malformed)?;
        save_history(
            &tx,
            &self.protection,
            peer.account(),
            message,
            OUT,
            text.as_bytes(),
        )?;
        tx.execute(
            "INSERT INTO messaging_outbox(peer, message, created_at, digest, ciphertext) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![peer.account().as_bytes(), message.as_bytes(), created_at, envelope.digest(), envelope.as_bytes()],
        )?;
        tx.commit()?;
        Ok(SendState::Pending)
    }

    pub fn pending_sends(&self, peer: &Identity) -> Result<Vec<PendingSend>, Error> {
        Contacts::require_accepted(&self.db, &self.service, self.local.account(), peer)?;
        let mut query = self.db.prepare(
            "SELECT message, created_at, ciphertext FROM messaging_outbox
             WHERE peer = ?1 AND ciphertext IS NOT NULL ORDER BY created_at, message LIMIT ?2",
        )?;
        let rows = query.query_map(params![peer.account().as_bytes(), PAGE], |row| {
            Ok((
                row.get::<_, [u8; 16]>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        rows.map(|row| {
            let (message, created_at, ciphertext) = row?;
            Ok(PendingSend {
                message: flow(message)?,
                created_at: created_at as u64,
                envelope: Envelope::new(ciphertext).map_err(|_| Error::Storage)?,
            })
        })
        .collect()
    }

    /// Confirm only the exact ciphertext uploaded for the message.
    pub fn record_uploaded(&self, message: FlowId, receipt: &Receipt) -> Result<(), Error> {
        positive(receipt.sequence)?;
        positive(receipt.expires_at)?;
        let changed = self.db.execute(
            "UPDATE messaging_outbox SET ciphertext = NULL WHERE message = ?1 AND digest = ?2",
            params![message.as_bytes(), receipt.digest],
        )?;
        if changed != 1 {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub async fn receive(
        &mut self,
        peer: &Identity,
        delivery: &Delivery,
    ) -> Result<Receive, Error> {
        let sequence = positive(delivery.receipt.sequence)?;
        positive(delivery.receipt.expires_at)?;
        let digest = delivery.envelope.digest();
        let expected_route = contact_route(&self.service, self.local.account(), peer.account())?;
        if message_route(&delivery.envelope)? != expected_route {
            return Err(Error::Identity);
        }
        if digest != delivery.receipt.digest {
            return Err(Error::Conflict);
        }
        let ack = Ack {
            sequence: delivery.receipt.sequence,
            digest,
        };
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prior: Option<([u8; 16], bool)> = tx.query_row(
            "SELECT message, peer = ?2 AND digest = ?3 FROM messaging_deliveries WHERE sequence = ?1",
            params![sequence, peer.account().as_bytes(), digest], |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        if let Some((message, matches)) = prior {
            if !matches {
                return Err(Error::Conflict);
            }
            let message = flow(message)?;
            tx.execute(
                "UPDATE messaging_deliveries SET pending = 1 WHERE sequence = ?1",
                [sequence],
            )?;
            tx.commit()?;
            return Ok(Receive {
                message,
                inserted: false,
                ack,
            });
        }
        Contacts::require_accepted(&tx, &self.service, self.local.account(), peer)?;
        let replay: Option<[u8; 16]> = tx
            .query_row(
                "SELECT message FROM messaging_deliveries WHERE peer = ?1 AND digest = ?2 LIMIT 1",
                params![peer.account().as_bytes(), digest],
                |row| row.get(0),
            )
            .optional()?;
        let (message, inserted) = if let Some(message) = replay {
            (flow(message)?, false)
        } else {
            let inner = Envelope::new(delivery.envelope.as_bytes()[ROUTE_BYTES..].to_vec())
                .map_err(|_| Error::Malformed)?;
            let records = Records {
                tx: &tx,
                protection: &self.protection,
            };
            let body = Adapter::new(records, load_local(records, &self.local)?)
                .signal()
                .decrypt(&inner, &self.service, &self.local, peer)
                .await?;
            let (message, text) = decode_text(&body, peer.account(), self.local.account())?;
            match history(&tx, &self.protection, peer.account(), message, IN)? {
                Some(prior) if prior.as_slice() == text.as_bytes() => (message, false),
                Some(_) => return Err(Error::Conflict),
                None => {
                    save_history(
                        &tx,
                        &self.protection,
                        peer.account(),
                        message,
                        IN,
                        text.as_bytes(),
                    )?;
                    (message, true)
                }
            }
        };
        tx.execute(
            "INSERT INTO messaging_deliveries(sequence, peer, message, digest) VALUES (?1, ?2, ?3, ?4)",
            params![sequence, peer.account().as_bytes(), message.as_bytes(), digest],
        )?;
        tx.commit()?;
        Ok(Receive {
            message,
            inserted,
            ack,
        })
    }

    pub fn pending_acks(&self) -> Result<Vec<Ack>, Error> {
        let mut query = self.db.prepare(
            "SELECT sequence, digest FROM messaging_deliveries WHERE pending = 1 ORDER BY sequence LIMIT ?1",
        )?;
        let rows = query.query_map([PAGE], |row| {
            Ok(Ack {
                sequence: row.get::<_, i64>(0)? as u64,
                digest: row.get(1)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn confirm_ack(&self, ack: Ack) -> Result<(), Error> {
        let changed = self.db.execute(
            "UPDATE messaging_deliveries SET pending = 0 WHERE sequence = ?1 AND digest = ?2",
            params![positive(ack.sequence)?, ack.digest],
        )?;
        if changed != 1 {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub fn text(
        &self,
        peer: FlowId,
        message: FlowId,
        outgoing: bool,
    ) -> Result<Option<Zeroizing<String>>, Error> {
        history(
            &self.db,
            &self.protection,
            peer,
            message,
            if outgoing { OUT } else { IN },
        )?
        .map(|raw| {
            std::str::from_utf8(&raw)
                .map(|text| Zeroizing::new(text.to_owned()))
                .map_err(|_| Error::Storage)
        })
        .transpose()
    }
}

/// Read the mailbox's opaque conversation route for local dispatch. The
/// recipient verifies the sender and recipient again inside the ciphertext.
pub fn message_route(envelope: &Envelope) -> Result<FlowId, Error> {
    let raw = envelope.as_bytes();
    if raw.len() <= ROUTE_BYTES || &raw[..4] != ENVELOPE_DOMAIN {
        return Err(Error::Malformed);
    }
    flow(
        raw[4..ROUTE_BYTES]
            .try_into()
            .map_err(|_| Error::Malformed)?,
    )
}
fn positive(value: u64) -> Result<i64, Error> {
    i64::try_from(value)
        .ok()
        .filter(|value| *value > 0)
        .ok_or(Error::Malformed)
}

fn flow(value: [u8; 16]) -> Result<FlowId, Error> {
    FlowId::new(value).map_err(|_| Error::Malformed)
}

fn load_local(records: Records<'_, '_>, local: &Identity) -> Result<LocalKey, Error> {
    let raw = records.tx.query_row(
        "SELECT local_identity FROM messaging_context WHERE id = 1",
        [],
        |row| row.get(0),
    )?;
    read_local(records.protection, local, raw)
}

fn read_local(protection: &Protection, local: &Identity, raw: Vec<u8>) -> Result<LocalKey, Error> {
    let key = LocalKey::decode(&protection.open(LOCAL_IDENTITY, &[], raw)?)?;
    if key.pair.identity_key() != local.messaging_key() {
        return Err(Error::Identity);
    }
    Ok(key)
}

fn decode_text(body: &[u8], sender: FlowId, recipient: FlowId) -> Result<(FlowId, &str), Error> {
    let (header, text) = body
        .split_first_chunk::<HEADER_BYTES>()
        .ok_or(Error::Malformed)?;
    if &header[..4] != TEXT_DOMAIN || text.is_empty() || text.len() > MAX_TEXT_BYTES {
        return Err(Error::Malformed);
    }
    if &header[20..36] != sender.as_bytes() || &header[36..] != recipient.as_bytes() {
        return Err(Error::Identity);
    }
    let message = flow(header[4..20].try_into().map_err(|_| Error::Malformed)?)?;
    Ok((
        message,
        std::str::from_utf8(text).map_err(|_| Error::Malformed)?,
    ))
}

fn history_key(peer: FlowId, message: FlowId, direction: i64) -> (u8, [u8; 32]) {
    let mut locator = [0; 32];
    locator[..16].copy_from_slice(peer.as_bytes());
    locator[16..].copy_from_slice(message.as_bytes());
    (
        if direction == OUT {
            HISTORY_OUT
        } else {
            HISTORY_IN
        },
        locator,
    )
}

fn save_history(
    db: &Connection,
    protection: &Protection,
    peer: FlowId,
    message: FlowId,
    direction: i64,
    text: &[u8],
) -> Result<(), Error> {
    let (kind, locator) = history_key(peer, message, direction);
    let protected = protection.seal(kind, &locator, text)?;
    db.execute(
        "INSERT INTO messaging_history VALUES (?1, ?2, ?3, ?4)",
        params![peer.as_bytes(), direction, message.as_bytes(), protected],
    )?;
    Ok(())
}

fn history(
    db: &Connection,
    protection: &Protection,
    peer: FlowId,
    message: FlowId,
    direction: i64,
) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    let raw = db.query_row(
        "SELECT content FROM messaging_history WHERE peer = ?1 AND direction = ?2 AND message = ?3",
        params![peer.as_bytes(), direction, message.as_bytes()], |row| row.get(0),
    ).optional()?;
    let (kind, locator) = history_key(peer, message, direction);
    raw.map(|bytes| protection.open(kind, &locator, bytes))
        .transpose()
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
