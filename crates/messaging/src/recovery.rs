use super::*;
use mestor_protocol::mailbox::RETRY_SECONDS;

pub(super) const DOMAIN: &[u8; 4] = b"MSV\x01";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryOutcome {
    Queued(FlowId),
    AlreadyQueued(FlowId),
    HistoryUnavailable,
    Expired,
    Disabled,
}

impl Messaging {
    /// Adopt the newer, owner-authenticated pin and fence all old ciphertext
    /// for this peer in the same transaction. Text remains protected at rest.
    pub fn adopt_recovered_peer(
        &mut self,
        contacts: &Contacts,
        peer: FlowId,
        replacement: &Identity,
        now: u64,
    ) -> Result<bool, Error> {
        if replacement.account() != peer {
            return Err(Error::Identity);
        }
        let prior = contacts.peer_identity(peer)?.ok_or(Error::Identity)?;
        let now = positive(now)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !contacts.adopt_recovery_in(&tx, &prior, replacement)? {
            return Ok(false);
        }
        let peer = peer.as_bytes();
        tx.execute(
            "INSERT INTO messaging_recovery_candidates(peer, message, generation, expires_at)
             SELECT o.peer, o.message, ?2, min(o.created_at + ?3, coalesce(s.expires_at, o.created_at + ?3))
             FROM messaging_outbox o LEFT JOIN messaging_sync_status s USING(message)
             WHERE o.peer = ?1 AND coalesce(s.receipt_kind, 0) = 0 AND coalesce(s.expired, 0) = 0
               AND (o.ciphertext IS NOT NULL OR s.expires_at IS NOT NULL)
               AND min(o.created_at + ?3, coalesce(s.expires_at, o.created_at + ?3)) > ?4
             ON CONFLICT(message) DO NOTHING",
            params![peer, replacement.generation() as i64, RETRY_SECONDS as i64, now],
        )?;
        tx.execute(
            "UPDATE messaging_recovery_candidates SET generation = ?2 WHERE peer = ?1",
            params![peer, replacement.generation() as i64],
        )?;
        tx.execute(
            "INSERT INTO messaging_sync_status(message, expired)
             SELECT o.message, 1 FROM messaging_outbox o
             LEFT JOIN messaging_sync_status s USING(message)
             WHERE o.peer = ?1 AND coalesce(s.receipt_kind, 0) = 0
             ON CONFLICT(message) DO UPDATE SET expired = 1",
            [peer],
        )?;
        for sql in [
            "UPDATE messaging_outbox SET ciphertext = NULL WHERE peer = ?1",
            "DELETE FROM messaging_recovery_attempts WHERE message IN (SELECT message FROM messaging_outbox WHERE peer = ?1)",
            "UPDATE messaging_receipt_outbox SET ciphertext = NULL WHERE peer = ?1",
            "UPDATE messaging_invite_outbox SET ciphertext = NULL WHERE peer = ?1",
            "DELETE FROM messaging_introductions WHERE peer = ?1",
            "DELETE FROM messaging_invite_drafts WHERE peer = ?1",
            "DELETE FROM messaging_invite_secrets WHERE peer = ?1",
            "DELETE FROM messaging_chat_claims WHERE peer = ?1",
            "DELETE FROM messaging_recovery_queries WHERE peer = ?1",
        ] {
            tx.execute(sql, [peer])?;
        }
        Records {
            tx: &tx,
            protection: &self.protection,
        }
        .forget_session(&prior.address())?;
        tx.commit()?;
        Ok(true)
    }
}

impl Messaging {
    pub fn recovery_enabled(&self) -> Result<bool, Error> {
        Ok(self.db.query_row(
            "SELECT enabled FROM messaging_recovery_preferences WHERE id = 1",
            [],
            |row| row.get(0),
        )?)
    }

    pub fn set_recovery_enabled(&mut self, enabled: bool) -> Result<(), Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE messaging_recovery_preferences SET enabled = ?1 WHERE id = 1",
            [enabled],
        )?;
        if !enabled {
            tx.execute(
                "UPDATE messaging_sync_status SET expired = 1 WHERE message IN (
                    SELECT message FROM messaging_recovery_attempts JOIN messaging_outbox USING(message)
                    WHERE ciphertext IS NOT NULL)",
                [],
            )?;
            tx.execute(
                "UPDATE messaging_outbox SET ciphertext = NULL
                WHERE message IN (SELECT message FROM messaging_recovery_attempts)",
                [],
            )?;
            tx.execute(
                "UPDATE messaging_recovery_queries SET ciphertext = NULL
                 WHERE direction = 2 AND result = 1 AND ciphertext IS NOT NULL",
                [],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn recovery_candidates(
        &self,
        peer: FlowId,
        before: Option<u64>,
        now: u64,
    ) -> Result<Vec<FlowId>, Error> {
        let before = before.map(positive).transpose()?;
        let now = positive(now)?;
        let mut query = self.db.prepare(
            "SELECT r.message FROM messaging_recovery_candidates r
             JOIN messaging_history_order h ON h.peer = r.peer AND h.direction = 1 AND h.message = r.message
             LEFT JOIN messaging_sync_status s ON s.message = r.message
             LEFT JOIN messaging_recovery_attempts a ON a.message = r.message
             WHERE r.peer = ?1 AND r.expires_at > ?2 AND h.hidden = 0
               AND coalesce(s.receipt_kind, 0) = 0 AND a.attempt IS NULL
               AND (?3 IS NULL OR h.ordinal < ?3)
             ORDER BY h.ordinal DESC LIMIT 30",
        )?;
        let rows = query.query_map(params![peer.as_bytes(), now, before], |row| {
            row.get::<_, [u8; 16]>(0)
        })?;
        rows.map(|row| flow(row?)).collect()
    }

    /// Explicitly resend one retained logical message after the replacement
    /// has re-established contact permission and a new Signal session.
    pub async fn resend_after_recovery(
        &mut self,
        peer: &Identity,
        message: FlowId,
        attempt: FlowId,
        now: u64,
    ) -> Result<RecoveryOutcome, Error> {
        let now_db = positive(now)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Contacts::require_accepted(&tx, &self.service, self.local.account(), peer)?;
        let enabled: bool = tx.query_row(
            "SELECT enabled FROM messaging_recovery_preferences WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        if !enabled {
            return Ok(RecoveryOutcome::Disabled);
        }
        let prior: Option<(i64, i64, bool)> = tx
            .query_row(
                "SELECT r.generation, r.expires_at, s.receipt_kind != 0
             FROM messaging_recovery_candidates r JOIN messaging_sync_status s USING(message)
             WHERE r.peer = ?1 AND r.message = ?2",
                params![peer.account().as_bytes(), message.as_bytes()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((generation, expires_at, confirmed)) = prior else {
            return Ok(RecoveryOutcome::HistoryUnavailable);
        };
        if generation != peer.generation() as i64 {
            return Err(Error::Identity);
        }
        if expires_at <= now_db {
            return Ok(RecoveryOutcome::Expired);
        }
        let existing: Option<[u8; 16]> = tx.query_row(
            "SELECT attempt FROM messaging_recovery_attempts WHERE message = ?1 AND generation = ?2",
            params![message.as_bytes(), generation], |row| row.get(0),
        ).optional()?;
        if let Some(existing) = existing {
            return Ok(RecoveryOutcome::AlreadyQueued(flow(existing)?));
        }
        if confirmed {
            return Ok(RecoveryOutcome::HistoryUnavailable);
        }
        let Some(HistoryRecord::Text(text)) =
            history(&tx, &self.protection, peer.account(), message, OUT)?
        else {
            return Ok(RecoveryOutcome::HistoryUnavailable);
        };
        let (collision, count): (bool, i64) = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM messaging_outbox WHERE message = ?1)
               OR EXISTS(SELECT 1 FROM messaging_recovery_attempts WHERE attempt = ?1),
             (SELECT count(*) FROM messaging_outbox WHERE ciphertext IS NOT NULL)",
            [attempt.as_bytes()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if collision {
            return Err(Error::Conflict);
        }
        if count >= MAX_PENDING {
            return Err(Error::Capacity);
        }
        let mut data = Zeroizing::new(Vec::with_capacity(32 + text.len()));
        data.extend_from_slice(&peer.generation().to_be_bytes());
        data.extend_from_slice(attempt.as_bytes());
        data.extend_from_slice(&(expires_at as u64).to_be_bytes());
        data.extend_from_slice(&text);
        let body = encode_body(DOMAIN, message, self.local.account(), peer.account(), &data);
        let records = Records {
            tx: &tx,
            protection: &self.protection,
        };
        let envelope = seal_envelope(records, &self.service, &self.local, peer, now, &body).await?;
        tx.execute(
            "INSERT INTO messaging_recovery_attempts VALUES (?1, ?2, ?3, ?4)",
            params![
                message.as_bytes(),
                attempt.as_bytes(),
                generation,
                expires_at
            ],
        )?;
        tx.execute(
            "UPDATE messaging_sync_status SET expired = 0, expires_at = ?2 WHERE message = ?1",
            params![message.as_bytes(), expires_at],
        )?;
        tx.execute(
            "UPDATE messaging_outbox SET digest = ?2, ciphertext = ?3 WHERE message = ?1",
            params![message.as_bytes(), envelope.digest(), envelope.as_bytes()],
        )?;
        tx.commit()?;
        Ok(RecoveryOutcome::Queued(attempt))
    }
}

pub(super) struct RecoveredText<'a> {
    pub generation: u64,
    pub attempt: FlowId,
    pub expires_at: u64,
    pub text: &'a str,
}

impl<'a> RecoveredText<'a> {
    pub(super) fn decode(raw: &'a [u8]) -> Result<Self, Error> {
        let (header, text) = raw.split_first_chunk::<32>().ok_or(Error::Malformed)?;
        if !(1..=MAX_TEXT_BYTES).contains(&text.len()) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            generation: u64::from_be_bytes(header[..8].try_into().map_err(|_| Error::Malformed)?),
            attempt: flow(header[8..24].try_into().map_err(|_| Error::Malformed)?)?,
            expires_at: u64::from_be_bytes(header[24..].try_into().map_err(|_| Error::Malformed)?),
            text: std::str::from_utf8(text).map_err(|_| Error::Malformed)?,
        })
    }

    pub(super) fn record(
        &self,
        db: &Connection,
        local: &Identity,
        peer: FlowId,
        message: FlowId,
        now: u64,
    ) -> Result<bool, Error> {
        if self.generation != local.generation() {
            return Err(Error::Identity);
        }
        if self.expires_at <= now
            || self.expires_at - now > RETRY_SECONDS
            || self.attempt == message
        {
            return Err(Error::Malformed);
        }
        let prior: Option<bool> = db.query_row(
            "SELECT message = ?3 AND expires_at = ?4 FROM messaging_received_recovery WHERE peer = ?1 AND attempt = ?2",
            params![peer.as_bytes(), self.attempt.as_bytes(), message.as_bytes(), positive(self.expires_at)?],
            |row| row.get(0),
        ).optional()?;
        match prior {
            Some(true) => return Ok(false),
            Some(false) => return Err(Error::Conflict),
            None => {}
        }
        db.execute(
            "INSERT INTO messaging_received_recovery VALUES (?1, ?2, ?3, ?4)",
            params![
                peer.as_bytes(),
                self.attempt.as_bytes(),
                message.as_bytes(),
                positive(self.expires_at)?
            ],
        )?;
        Ok(true)
    }
}
