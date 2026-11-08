use super::*;
use mestor_contacts::IDENTITY_BYTES;
use sha2::{Digest, Sha256};

pub struct ChatLine {
    pub ordinal: u64,
    pub message: FlowId,
    pub outgoing: bool,
    pub text: Zeroizing<String>,
    pub status: Option<DeliveryStatus>,
}

pub(super) fn digest(text: &[u8]) -> [u8; 32] {
    Sha256::digest(text).into()
}

impl Messaging {
    /// Load the public certificate used to reopen a previously provisioned
    /// store. Opening the encrypted store still requires the device key.
    pub fn saved_identity(
        path: &Path,
        service: &[u8; 64],
        account: FlowId,
    ) -> Result<Option<Identity>, Error> {
        if !path.exists() {
            return Ok(None);
        }
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let has_certificate: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'messaging_certificate')",
            [], |row| row.get(0),
        )?;
        if !has_certificate {
            return Ok(None);
        }
        let raw: Option<[u8; IDENTITY_BYTES]> = db
            .query_row(
                "SELECT certificate FROM messaging_certificate WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        raw.map(|raw| {
            let identity = Identity::from_certificate(service, &raw)?;
            if identity.account() != account {
                return Err(Error::Identity);
            }
            Ok(identity)
        })
        .transpose()
    }

    /// Keep the exact prekey claim ID across canceled requests and restarts.
    /// An existing session needs no remote operation before queuing text.
    pub async fn prepare_claim(
        &mut self,
        peer: &Identity,
        attempt: FlowId,
    ) -> Result<Option<FlowId>, Error> {
        self.prepare_claim_inner(None, peer, attempt).await
    }

    pub(super) async fn prepare_claim_inner(
        &mut self,
        contacts: Option<&Contacts>,
        peer: &Identity,
        attempt: FlowId,
    ) -> Result<Option<FlowId>, Error> {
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
        if libsignal_protocol::SessionStore::load_session(&records, &peer.address())
            .await?
            .is_some()
        {
            return Ok(None);
        }
        let prior: Option<[u8; 16]> = tx
            .query_row(
                "SELECT claim FROM messaging_chat_claims WHERE peer = ?1",
                [peer.account().as_bytes()],
                |row| row.get(0),
            )
            .optional()?;
        let claim = if let Some(prior) = prior {
            flow(prior)?
        } else {
            tx.execute(
                "INSERT INTO messaging_chat_claims VALUES (?1, ?2)",
                params![peer.account().as_bytes(), attempt.as_bytes()],
            )?;
            attempt
        };
        tx.commit()?;
        Ok(Some(claim))
    }
    /// Newest first. A cursor of None opens the latest page.
    pub fn history_page(&self, peer: FlowId, before: Option<u64>) -> Result<Vec<ChatLine>, Error> {
        let before = before.map(positive).transpose()?.unwrap_or(i64::MAX);
        let mut query = self.db.prepare(
            "SELECT ordinal, message, direction FROM messaging_history_order
             WHERE peer = ?1 AND ordinal < ?2 AND hidden = 0 ORDER BY ordinal DESC LIMIT 30",
        )?;
        let rows = query.query_map(params![peer.as_bytes(), before], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, [u8; 16]>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        rows.map(|row| {
            let (ordinal, message, direction) = row?;
            let message = flow(message)?;
            let outgoing = direction == OUT;
            let text = self.text(peer, message, outgoing)?.ok_or(Error::Storage)?;
            let status = if outgoing {
                self.delivery_status(peer, message)?
            } else {
                None
            };
            Ok(ChatLine {
                ordinal: ordinal as u64,
                message,
                outgoing,
                text,
                status,
            })
        })
        .collect()
    }

    /// Erase the local message body and retain a protected deduplication
    /// marker. Already queued ciphertext and remote history are independent.
    pub fn erase_text(
        &mut self,
        peer: FlowId,
        message: FlowId,
        outgoing: bool,
    ) -> Result<bool, Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let direction = if outgoing { OUT } else { IN };
        let Some(HistoryRecord::Text(raw)) =
            history(&tx, &self.protection, peer, message, direction)?
        else {
            return Ok(false);
        };
        let (kind, locator) = history_key(peer, message, direction);
        let marker = self
            .protection
            .seal(kind + ERASED_OFFSET, &locator, &digest(&raw))?;
        tx.execute(
            "UPDATE messaging_history SET content = ?4 WHERE peer = ?1 AND direction = ?2 AND message = ?3",
            params![peer.as_bytes(), direction, message.as_bytes(), marker],
        )?;
        tx.execute(
            "UPDATE messaging_history_order SET hidden = 1 WHERE peer = ?1 AND direction = ?2 AND message = ?3",
            params![peer.as_bytes(), direction, message.as_bytes()],
        )?;
        tx.commit()?;
        Ok(true)
    }
}
