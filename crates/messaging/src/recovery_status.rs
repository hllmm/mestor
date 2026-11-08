use super::*;
use mestor_protocol::mailbox::RETRY_SECONDS;
use ring::rand::{SecureRandom, SystemRandom};

pub(super) const DOMAIN: &[u8; 4] = b"MSQ\x01";
const CLOCK_SKEW_SECONDS: u64 = 300;
const REPLY_INTERVAL_SECONDS: i64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryStatus {
    Unrequested,
    Waiting,
    CopyAvailable,
    NoCopyAvailable,
    Expired,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Reply {
    Available = 1,
    Unavailable = 2,
}

pub(super) struct Packet {
    generation: u64,
    expires: u64,
    reply: Option<Reply>,
}

impl Messaging {
    pub fn recovery_status(&self, peer: FlowId, now: u64) -> Result<RecoveryStatus, Error> {
        let now = positive(now)?;
        let row: Option<(i64, i64)> = self.db.query_row(
            "SELECT expires_at, result FROM messaging_recovery_queries WHERE peer = ?1 AND direction = 1",
            [peer.as_bytes()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        match row {
            None => Ok(RecoveryStatus::Unrequested),
            Some((expires, _)) if expires <= now => Ok(RecoveryStatus::Expired),
            Some((_, 0)) => Ok(RecoveryStatus::Waiting),
            Some((_, 1)) => Ok(RecoveryStatus::CopyAvailable),
            Some((_, 2)) => Ok(RecoveryStatus::NoCopyAvailable),
            _ => Err(Error::Storage),
        }
    }

    /// Ask an accepted contact whether they can recover a retained copy. A
    /// positive reply discloses availability only. Resending text is manual.
    pub async fn request_recovery_status(
        &mut self,
        peer: &Identity,
        request: FlowId,
        now: u64,
    ) -> Result<FlowId, Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Contacts::require_accepted(&tx, &self.service, self.local.account(), peer)?;
        if self.local.generation() <= 1 {
            return Err(Error::Identity);
        }
        if let Some((previous, _)) = active_query(&tx, peer.account(), OUT, now)? {
            return Ok(previous);
        }
        let packet = Packet {
            generation: self.local.generation(),
            expires: now.checked_add(RETRY_SECONDS).ok_or(Error::Malformed)?,
            reply: None,
        };
        packet
            .queue(
                Records {
                    tx: &tx,
                    protection: &self.protection,
                },
                &self.service,
                &self.local,
                peer,
                request,
                now,
            )
            .await?;
        tx.commit()?;
        Ok(request)
    }

    pub(crate) fn pending_recovery_queries(
        &self,
        peer: &Identity,
    ) -> Result<Vec<PendingSend>, Error> {
        Contacts::require_accepted(&self.db, &self.service, self.local.account(), peer)?;
        read_pending(
            &self.db,
            peer.account(),
            "SELECT submission, created_at, ciphertext FROM messaging_recovery_queries
             WHERE peer = ?1 AND ciphertext IS NOT NULL ORDER BY created_at, submission LIMIT ?2",
        )
    }

    pub(crate) fn confirm_recovery_query(
        &self,
        submission: FlowId,
        receipt: Option<&Receipt>,
    ) -> Result<(), Error> {
        if let Some(receipt) = receipt {
            positive(receipt.sequence)?;
            positive(receipt.expires_at)?;
        }
        let digest = receipt.map(|receipt| receipt.digest);
        let changed = self.db.execute(
            "UPDATE messaging_recovery_queries SET ciphertext = NULL WHERE submission = ?1
             AND (?2 IS NULL OR digest = ?2)",
            params![submission.as_bytes(), digest],
        )?;
        if changed != 1 {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

fn active_query(
    db: &Connection,
    peer: FlowId,
    direction: i64,
    now: u64,
) -> Result<Option<(FlowId, u64)>, Error> {
    let row: Option<([u8; 16], i64)> = db
        .query_row(
            "SELECT request, expires_at FROM messaging_recovery_queries
         WHERE peer = ?1 AND direction = ?2
               AND (expires_at > ?3 OR (direction = 2 AND created_at + ?4 > ?3))",
            params![
                peer.as_bytes(),
                direction,
                positive(now)?,
                REPLY_INTERVAL_SECONDS
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    row.map(|(request, expires)| Ok((flow(request)?, expires as u64)))
        .transpose()
}

impl Packet {
    pub(super) fn decode(data: &[u8]) -> Result<Self, Error> {
        let raw: &[u8; 17] = data.try_into().map_err(|_| Error::Malformed)?;
        let reply = match raw[0] {
            0 => None,
            1 => Some(Reply::Available),
            2 => Some(Reply::Unavailable),
            _ => return Err(Error::Malformed),
        };
        Ok(Self {
            generation: u64::from_be_bytes(raw[1..9].try_into().map_err(|_| Error::Malformed)?),
            expires: u64::from_be_bytes(raw[9..].try_into().map_err(|_| Error::Malformed)?),
            reply,
        })
    }

    pub(super) async fn receive(
        self,
        records: Records<'_, '_>,
        service: &[u8; 64],
        local: &Identity,
        peer: &Identity,
        request: FlowId,
        now: u64,
    ) -> Result<(), Error> {
        let requester = if self.reply.is_none() { peer } else { local };
        if self.generation <= 1 || self.generation != requester.generation() {
            return Err(Error::Identity);
        }
        if self.expires <= now || self.expires - now > RETRY_SECONDS + CLOCK_SKEW_SECONDS {
            return Err(Error::Malformed);
        }
        let db = records.tx;
        if let Some(reply) = self.reply {
            let changed = db.execute(
                "UPDATE messaging_recovery_queries SET result = ?4, ciphertext = NULL
                 WHERE peer = ?1 AND direction = 1 AND request = ?2 AND expires_at = ?3
                   AND generation = ?5 AND (result = 0 OR result = ?4)",
                params![
                    peer.account().as_bytes(),
                    request.as_bytes(),
                    positive(self.expires)?,
                    reply as u8,
                    positive(self.generation)?,
                ],
            )?;
            return if changed == 1 {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        if let Some(previous) = active_query(db, peer.account(), IN, now)? {
            return if previous == (request, self.expires) {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        let available: bool = db.query_row(
            "SELECT (SELECT enabled FROM messaging_recovery_preferences WHERE id = 1) AND EXISTS (
                SELECT 1 FROM messaging_recovery_candidates r
                JOIN messaging_history_order h ON h.peer = r.peer AND h.direction = 1 AND h.message = r.message
                JOIN messaging_sync_status s ON s.message = r.message
                LEFT JOIN messaging_recovery_attempts a ON a.message = r.message
                WHERE r.peer = ?1 AND r.generation = ?2 AND r.expires_at > ?3 AND h.hidden = 0
                  AND s.receipt_kind = 0 AND (a.attempt IS NULL OR s.expired = 0)
             )",
            params![peer.account().as_bytes(), positive(peer.generation())?, positive(now)?],
            |row| row.get(0),
        )?;
        let reply = if available {
            Reply::Available
        } else {
            Reply::Unavailable
        };
        Packet {
            reply: Some(reply),
            ..self
        }
        .queue(records, service, local, peer, request, now)
        .await
    }

    async fn queue(
        self,
        records: Records<'_, '_>,
        service: &[u8; 64],
        local: &Identity,
        peer: &Identity,
        request: FlowId,
        now: u64,
    ) -> Result<(), Error> {
        let (direction, submission) = if self.reply.is_some() {
            let mut id = [0; 16];
            SystemRandom::new()
                .fill(&mut id)
                .map_err(|_| Error::Crypto)?;
            (IN, flow(id)?)
        } else {
            (OUT, request)
        };
        let result = self.reply.map_or(0, |reply| reply as u8);
        let mut data = [0; 17];
        data[0] = result;
        data[1..9].copy_from_slice(&self.generation.to_be_bytes());
        data[9..].copy_from_slice(&self.expires.to_be_bytes());
        let body = encode_body(DOMAIN, request, local.account(), peer.account(), &data);
        let envelope = seal_envelope(records, service, local, peer, now, &body).await?;
        records.tx.execute(
            "INSERT INTO messaging_recovery_queries VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(peer, direction) DO UPDATE SET request = excluded.request, generation = excluded.generation,
                result = excluded.result, created_at = excluded.created_at, expires_at = excluded.expires_at,
                submission = excluded.submission, digest = excluded.digest, ciphertext = excluded.ciphertext",
            params![
                peer.account().as_bytes(), direction, request.as_bytes(), positive(self.generation)?,
                result, positive(now)?, positive(self.expires)?, submission.as_bytes(),
                envelope.digest(), envelope.as_bytes(),
            ],
        )?;
        Ok(())
    }
}
