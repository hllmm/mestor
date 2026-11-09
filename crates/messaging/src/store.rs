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
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::path::Path;
use zeroize::Zeroizing;

#[path = "handoff.rs"]
mod handoff;
pub use handoff::StagedHandoff;

#[path = "recovery.rs"]
mod recovery;
pub use recovery::RecoveryOutcome;

#[path = "recovery_status.rs"]
mod recovery_status;
pub use recovery_status::RecoveryStatus;

#[path = "notifications.rs"]
mod notifications;

#[path = "receipts.rs"]
mod receipts;
pub use receipts::DeliveryStatus;

#[path = "chat.rs"]
mod chat;
#[path = "invites.rs"]
pub(crate) mod invites;
pub use chat::ChatLine;

const CHAT_SCHEMA: &str = include_str!("../../../migrations/client/0005_chat.sql");
const SYNC_SCHEMA: &str = include_str!("../../../migrations/client/0004_sync.sql");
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
const RECOVERY_QUERY_KIND: i64 = 3;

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
    Expired,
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
        if handoff::frozen(&tx)?.is_some() {
            return Err(Error::Frozen);
        }
        tx.execute_batch(SCHEMA)?;
        tx.execute_batch(SYNC_SCHEMA)?;
        let migrated: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'messaging_certificate')",
            [], |row| row.get(0),
        )?;
        if !migrated {
            tx.execute_batch(CHAT_SCHEMA)?;
        }
        tx.execute_batch(include_str!("../../../migrations/client/0006_invites.sql"))?;
        tx.execute_batch(include_str!(
            "../../../migrations/client/0008_message_recovery.sql"
        ))?;
        tx.execute_batch(include_str!(
            "../../../migrations/client/0009_recovery_queries.sql"
        ))?;
        tx.execute_batch(include_str!(
            "../../../migrations/client/0010_message_notifications.sql"
        ))?;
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
        tx.execute(
            "INSERT INTO messaging_certificate VALUES (1, ?1) ON CONFLICT(id) DO NOTHING",
            [local.certificate().as_slice()],
        )?;
        let saved: bool = tx.query_row(
            "SELECT certificate = ?1 FROM messaging_certificate WHERE id = 1",
            [local.certificate().as_slice()],
            |row| row.get(0),
        )?;
        if !saved {
            return Err(Error::Identity);
        }
        tx.commit()?;
        Ok(Self {
            db,
            protection,
            service,
            local,
        })
    }

    pub(crate) fn ensure_active(&self) -> Result<(), Error> {
        if handoff::frozen(&self.db)?.is_some() {
            return Err(Error::Frozen);
        }
        Ok(())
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
        self.initiate_inner(None, peer, bundle, now).await
    }

    async fn initiate_inner(
        &mut self,
        contacts: Option<&Contacts>,
        peer: &Identity,
        bundle: &PreKeyBundle,
        now: u64,
    ) -> Result<(), Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        match contacts {
            Some(contacts) => contacts.check_invitation_peer(&tx, &self.local, peer)?,
            None => Contacts::require_accepted(&tx, &self.service, self.local.account(), peer)?,
        }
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
        tx.execute(
            "DELETE FROM messaging_chat_claims WHERE peer = ?1",
            [peer.account().as_bytes()],
        )?;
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
        let prior: Option<([u8; 16], bool, bool)> = tx
            .query_row(
                "SELECT peer, ciphertext IS NOT NULL, coalesce(expired = 1 AND receipt_kind = 0, 0) FROM messaging_outbox LEFT JOIN messaging_sync_status USING(message) WHERE message = ?1",
                [message.as_bytes()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        if let Some((recipient, pending, expired)) = prior {
            if &recipient != peer.account().as_bytes() {
                return Err(Error::Conflict);
            }
            let stored = history(&tx, &self.protection, peer.account(), message, OUT)?
                .ok_or(Error::Storage)?;
            if !stored.matches(text.as_bytes()) {
                return Err(Error::Conflict);
            }
            return Ok(if expired {
                SendState::Expired
            } else if pending {
                SendState::Pending
            } else {
                SendState::Submitted
            });
        }
        let reserved: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM messaging_recovery_attempts WHERE attempt = ?1)",
            [message.as_bytes()],
            |row| row.get(0),
        )?;
        if reserved {
            return Err(Error::Conflict);
        }
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM messaging_outbox WHERE ciphertext IS NOT NULL",
            [],
            |row| row.get(0),
        )?;
        if count >= MAX_PENDING {
            return Err(Error::Capacity);
        }

        let body = encode_body(
            TEXT_DOMAIN,
            message,
            self.local.account(),
            peer.account(),
            text.as_bytes(),
        );
        let records = Records {
            tx: &tx,
            protection: &self.protection,
        };
        let envelope = seal_envelope(records, &self.service, &self.local, peer, now, &body).await?;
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
        read_pending(
            &self.db,
            peer.account(),
            "SELECT coalesce(r.attempt, o.message), o.created_at, o.ciphertext FROM messaging_outbox o
             LEFT JOIN messaging_recovery_attempts r USING(message)
             WHERE o.peer = ?1 AND o.ciphertext IS NOT NULL ORDER BY o.created_at, o.message LIMIT ?2",
        )
    }
    /// Confirm only the exact ciphertext uploaded for the message.
    pub fn record_uploaded(&self, message: FlowId, receipt: &Receipt) -> Result<(), Error> {
        positive(receipt.sequence)?;
        let expires_at = positive(receipt.expires_at)?;
        let tx = self.db.unchecked_transaction()?;
        let logical = logical_submission(&tx, message)?;
        let changed = tx.execute(
            "UPDATE messaging_outbox SET ciphertext = NULL WHERE message = ?1 AND digest = ?2
               AND NOT EXISTS (SELECT 1 FROM messaging_sync_status WHERE message = ?1 AND expired = 1)",
            params![logical.as_bytes(), receipt.digest],
        )?;
        if changed != 1 {
            return Err(Error::Conflict);
        }
        tx.execute(
            "INSERT INTO messaging_sync_status(message, expires_at) VALUES (?1, ?2)
             ON CONFLICT(message) DO UPDATE SET expires_at =
               min(coalesce(expires_at, excluded.expires_at), excluded.expires_at)",
            params![logical.as_bytes(), expires_at],
        )?;
        tx.execute(
            "UPDATE messaging_recovery_candidates SET expires_at = min(expires_at, ?2) WHERE message = ?1",
            params![logical.as_bytes(), expires_at],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub async fn receive(
        &mut self,
        peer: &Identity,
        delivery: &Delivery,
    ) -> Result<Receive, Error> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Malformed)?
            .as_secs();
        self.receive_at(peer, delivery, now).await
    }

    pub async fn receive_at(
        &mut self,
        peer: &Identity,
        delivery: &Delivery,
        now: u64,
    ) -> Result<Receive, Error> {
        let sequence = positive(delivery.receipt.sequence)?;
        let expires_at = positive(delivery.receipt.expires_at)?;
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
        let invite_sequence: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM messaging_invite_inbox WHERE sequence = ?1)",
            [sequence],
            |row| row.get(0),
        )?;
        if invite_sequence {
            return Err(Error::Conflict);
        }
        let prior: Option<([u8; 16], bool, i64)> = tx.query_row(
            "SELECT message, peer = ?2 AND digest = ?3, 0 FROM messaging_deliveries WHERE sequence = ?1
             UNION ALL SELECT message, peer = ?2 AND digest = ?3, kind FROM messaging_receipt_inbox WHERE sequence = ?1
             UNION ALL SELECT message, peer = ?2 AND digest = ?3, ?4 FROM messaging_recovery_query_inbox WHERE sequence = ?1",
            params![sequence, peer.account().as_bytes(), digest, RECOVERY_QUERY_KIND],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional()?;
        if let Some((message, matches, kind)) = prior {
            if !matches {
                return Err(Error::Conflict);
            }
            let update = match kind {
                0 => "UPDATE messaging_deliveries SET pending = 1 WHERE sequence = ?1",
                RECOVERY_QUERY_KIND => {
                    "UPDATE messaging_recovery_query_inbox SET pending = 1 WHERE sequence = ?1"
                }
                _ => "UPDATE messaging_receipt_inbox SET pending = 1 WHERE sequence = ?1",
            };
            tx.execute(update, [sequence])?;
            let message = flow(message)?;
            record_ack_deadline(&tx, sequence, expires_at)?;
            tx.commit()?;
            return Ok(Receive {
                message,
                inserted: false,
                ack,
            });
        }
        Contacts::require_accepted(&tx, &self.service, self.local.account(), peer)?;
        let replay: Option<([u8; 16], i64)> = tx.query_row(
            "SELECT message, 0 FROM messaging_deliveries WHERE peer = ?1 AND digest = ?2
             UNION ALL SELECT message, kind FROM messaging_receipt_inbox WHERE peer = ?1 AND digest = ?2
             UNION ALL SELECT message, ?3 FROM messaging_recovery_query_inbox WHERE peer = ?1 AND digest = ?2 LIMIT 1",
            params![peer.account().as_bytes(), digest, RECOVERY_QUERY_KIND], |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        let (message, kind, inserted) = if let Some((message, kind)) = replay {
            (flow(message)?, kind, false)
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
            let (message, payload) = decode_body(&body, peer.account(), self.local.account())?;
            match payload {
                Payload::Text(text) => (
                    message,
                    0,
                    save_received(
                        records,
                        &self.service,
                        &self.local,
                        peer,
                        message,
                        text,
                        (false, now),
                    )
                    .await?,
                ),
                Payload::Recovery(recovered) => {
                    let repeat_receipt =
                        recovered.record(&tx, &self.local, peer.account(), message, now)?;
                    (
                        message,
                        0,
                        save_received(
                            records,
                            &self.service,
                            &self.local,
                            peer,
                            message,
                            recovered.text,
                            (repeat_receipt, now),
                        )
                        .await?,
                    )
                }
                Payload::RecoveryStatus(packet) => {
                    packet
                        .receive(records, &self.service, &self.local, peer, message, now)
                        .await?;
                    (message, RECOVERY_QUERY_KIND, false)
                }
                Payload::Receipt(kind) => {
                    receipts::apply(&tx, peer.account(), message, kind)?;
                    (message, kind as i64, false)
                }
            }
        };
        if kind == 0 {
            tx.execute(
                "INSERT INTO messaging_deliveries(sequence, peer, message, digest) VALUES (?1, ?2, ?3, ?4)",
                params![sequence, peer.account().as_bytes(), message.as_bytes(), digest],
            )?;
        } else if kind == RECOVERY_QUERY_KIND {
            tx.execute(
                "INSERT INTO messaging_recovery_query_inbox(sequence, peer, message, digest, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![sequence, peer.account().as_bytes(), message.as_bytes(), digest, expires_at],
            )?;
        } else {
            tx.execute(
                "INSERT INTO messaging_receipt_inbox(sequence, peer, message, digest, kind) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![sequence, peer.account().as_bytes(), message.as_bytes(), digest, kind],
            )?;
        }
        record_ack_deadline(&tx, sequence, expires_at)?;
        tx.commit()?;
        Ok(Receive {
            message,
            inserted,
            ack,
        })
    }

    pub fn pending_acks(&self) -> Result<Vec<Ack>, Error> {
        self.pending_acks_after(0, PAGE as usize)
    }

    pub(crate) fn pending_acks_after(&self, after: u64, limit: usize) -> Result<Vec<Ack>, Error> {
        let after = i64::try_from(after).map_err(|_| Error::Malformed)?;
        let mut query = self.db.prepare(
            "SELECT sequence, digest FROM messaging_deliveries WHERE pending = 1 AND sequence > ?1
             UNION ALL SELECT sequence, digest FROM messaging_receipt_inbox WHERE pending = 1 AND sequence > ?1
             UNION ALL SELECT sequence, digest FROM messaging_invite_inbox WHERE pending = 1 AND sequence > ?1
             UNION ALL SELECT sequence, digest FROM messaging_recovery_query_inbox WHERE pending = 1 AND sequence > ?1
             ORDER BY sequence LIMIT ?2",
        )?;
        let rows = query.query_map(params![after, limit as i64], |row| {
            Ok(Ack {
                sequence: row.get::<_, i64>(0)? as u64,
                digest: row.get(1)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
    pub fn confirm_ack(&self, ack: Ack) -> Result<(), Error> {
        let sequence = positive(ack.sequence)?;
        for sql in [
            "UPDATE messaging_deliveries SET pending = 0 WHERE sequence = ?1 AND digest = ?2",
            "UPDATE messaging_receipt_inbox SET pending = 0 WHERE sequence = ?1 AND digest = ?2",
            "UPDATE messaging_invite_inbox SET pending = 0 WHERE sequence = ?1 AND digest = ?2",
            "UPDATE messaging_recovery_query_inbox SET pending = 0 WHERE sequence = ?1 AND digest = ?2",
        ] {
            if self.db.execute(sql, params![sequence, ack.digest])? == 1 {
                return Ok(());
            }
        }
        Err(Error::Conflict)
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
        .and_then(HistoryRecord::text)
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
fn logical_submission(db: &Connection, submission: FlowId) -> Result<FlowId, Error> {
    let raw = db
        .query_row(
            "SELECT message FROM messaging_recovery_attempts WHERE attempt = ?1
         UNION ALL
         SELECT message FROM messaging_outbox WHERE message = ?1
           AND NOT EXISTS (SELECT 1 FROM messaging_recovery_attempts WHERE message = ?1)",
            [submission.as_bytes()],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(Error::Conflict)?;
    flow(raw)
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

fn record_ack_deadline(db: &Connection, sequence: i64, expires_at: i64) -> Result<(), Error> {
    db.execute(
        "INSERT INTO messaging_ack_deadlines VALUES (?1, ?2)
         ON CONFLICT(sequence) DO UPDATE SET expires_at = min(expires_at, excluded.expires_at)",
        params![sequence, expires_at],
    )?;
    Ok(())
}
fn read_pending(db: &Connection, peer: FlowId, sql: &str) -> Result<Vec<PendingSend>, Error> {
    let mut query = db.prepare(sql)?;
    let rows = query.query_map(params![peer.as_bytes(), PAGE], |row| {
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

fn encode_body(
    domain: &[u8; 4],
    message: FlowId,
    sender: FlowId,
    recipient: FlowId,
    data: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut body = Zeroizing::new(Vec::with_capacity(HEADER_BYTES + data.len()));
    body.extend_from_slice(domain);
    body.extend_from_slice(message.as_bytes());
    body.extend_from_slice(sender.as_bytes());
    body.extend_from_slice(recipient.as_bytes());
    body.extend_from_slice(data);
    body
}

async fn seal_envelope(
    records: Records<'_, '_>,
    service: &[u8; 64],
    local: &Identity,
    peer: &Identity,
    now: u64,
    body: &[u8],
) -> Result<Envelope, Error> {
    let envelope = Adapter::new(records, load_local(records, local)?)
        .signal()
        .encrypt(service, local, peer, now, body)
        .await?;
    let route = contact_route(service, local.account(), peer.account())?;
    let mut routed = Vec::with_capacity(ROUTE_BYTES + envelope.as_bytes().len());
    routed.extend_from_slice(ENVELOPE_DOMAIN);
    routed.extend_from_slice(route.as_bytes());
    routed.extend_from_slice(envelope.as_bytes());
    Envelope::new(routed).map_err(|_| Error::Malformed)
}

enum Payload<'a> {
    Text(&'a str),
    Receipt(receipts::Kind),
    Recovery(recovery::RecoveredText<'a>),
    RecoveryStatus(recovery_status::Packet),
}

fn decode_body(
    body: &[u8],
    sender: FlowId,
    recipient: FlowId,
) -> Result<(FlowId, Payload<'_>), Error> {
    let (header, data) = body
        .split_first_chunk::<HEADER_BYTES>()
        .ok_or(Error::Malformed)?;
    if &header[20..36] != sender.as_bytes() || &header[36..] != recipient.as_bytes() {
        return Err(Error::Identity);
    }
    let message = flow(header[4..20].try_into().map_err(|_| Error::Malformed)?)?;
    let payload = match &header[..4] {
        tag if tag == TEXT_DOMAIN && (1..=MAX_TEXT_BYTES).contains(&data.len()) => {
            Payload::Text(std::str::from_utf8(data).map_err(|_| Error::Malformed)?)
        }
        tag if tag == receipts::DOMAIN => Payload::Receipt(receipts::Kind::decode(data)?),
        tag if tag == recovery::DOMAIN => Payload::Recovery(recovery::RecoveredText::decode(data)?),
        tag if tag == recovery_status::DOMAIN => {
            Payload::RecoveryStatus(recovery_status::Packet::decode(data)?)
        }
        _ => return Err(Error::Malformed),
    };
    Ok((message, payload))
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

async fn save_received(
    records: Records<'_, '_>,
    service: &[u8; 64],
    local: &Identity,
    peer: &Identity,
    message: FlowId,
    text: &str,
    receipt: (bool, u64),
) -> Result<bool, Error> {
    let (repeat_receipt, now) = receipt;
    let tx = records.tx;
    let new = match history(tx, records.protection, peer.account(), message, IN)? {
        Some(prior) if prior.matches(text.as_bytes()) => false,
        Some(_) => return Err(Error::Conflict),
        None => {
            save_history(
                tx,
                records.protection,
                peer.account(),
                message,
                IN,
                text.as_bytes(),
            )?;
            notifications::received(tx)?;
            true
        }
    };
    if repeat_receipt && !new {
        tx.execute(
            "DELETE FROM messaging_receipt_outbox WHERE peer = ?1 AND message = ?2 AND kind = 1 AND ciphertext IS NULL",
            params![peer.account().as_bytes(), message.as_bytes()],
        )?;
    }
    if new || repeat_receipt {
        receipts::queue(
            records,
            service,
            local,
            peer,
            message,
            receipts::Kind::Delivered,
            now,
        )
        .await?;
    }
    Ok(new)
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
    db.execute(
        "INSERT INTO messaging_history_order(peer, direction, message) VALUES (?1, ?2, ?3)",
        params![peer.as_bytes(), direction, message.as_bytes()],
    )?;
    Ok(())
}

const ERASED_OFFSET: u8 = 3;

enum HistoryRecord {
    Text(Zeroizing<Vec<u8>>),
    Erased([u8; 32]),
}

impl HistoryRecord {
    fn matches(&self, text: &[u8]) -> bool {
        match self {
            Self::Text(raw) => raw.as_slice() == text,
            Self::Erased(digest) => *digest == chat::digest(text),
        }
    }

    fn text(self) -> Option<Result<Zeroizing<String>, Error>> {
        match self {
            Self::Text(raw) => Some(
                std::str::from_utf8(&raw)
                    .map(|text| Zeroizing::new(text.to_owned()))
                    .map_err(|_| Error::Storage),
            ),
            Self::Erased(_) => None,
        }
    }
}

fn history(
    db: &Connection,
    protection: &Protection,
    peer: FlowId,
    message: FlowId,
    direction: i64,
) -> Result<Option<HistoryRecord>, Error> {
    let raw: Option<(bool, Vec<u8>)> = db
        .query_row(
            "SELECT o.hidden, h.content FROM messaging_history h JOIN messaging_history_order o
            USING(peer, direction, message)
         WHERE h.peer = ?1 AND h.direction = ?2 AND h.message = ?3",
            params![peer.as_bytes(), direction, message.as_bytes()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let (kind, locator) = history_key(peer, message, direction);
    raw.map(|(hidden, bytes)| {
        if hidden {
            let raw = protection.open(kind + ERASED_OFFSET, &locator, bytes)?;
            Ok(HistoryRecord::Erased(
                raw.as_slice().try_into().map_err(|_| Error::Protection)?,
            ))
        } else {
            Ok(HistoryRecord::Text(protection.open(kind, &locator, bytes)?))
        }
    })
    .transpose()
}
#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
