use super::*;
use mestor_contacts::{Action, Invitation, InviteLink};
use mestor_protocol::mailbox::{Capability, MailboxResponse};

const INTRODUCTION: u8 = 11;
const INVITE_SECRET: u8 = 12;
const OUTBOX_CAP: u8 = 13;
const DOMAIN: &[u8; 4] = b"MIV\x01";
const MAX_ENVELOPE: usize = 16 * 1024;

pub struct InvitationSubmit<'a> {
    pub submission: FlowId,
    pub capability: &'a Capability,
    pub now: u64,
    pub managed: Option<&'a MailboxResponse>,
}
pub(crate) struct InviteSend {
    pub submission: FlowId,
    pub created_at: u64,
    pub capability: Capability,
    pub envelope: Envelope,
}

impl Messaging {
    /// Out-of-band exchange supplies the peer's certified identity and its
    /// invitation grant. An imported link cannot replace an existing pin.
    pub fn remember_introduction(
        &mut self,
        contacts: &Contacts,
        link: &str,
        now: u64,
    ) -> Result<Identity, Error> {
        let parsed = InviteLink::parse(&self.service, link, now)?;
        let peer = parsed.identity().clone();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        contacts.check_invitation_peer(&tx, &self.local, &peer)?;
        let certificate = peer.certificate();
        let matches: Option<bool> = tx
            .query_row(
                "SELECT certificate = ?2 FROM messaging_introductions WHERE peer = ?1",
                params![peer.account().as_bytes(), certificate.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if matches == Some(false) {
            return Err(Error::Identity);
        }
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM messaging_introductions WHERE peer != ?1",
            [peer.account().as_bytes()],
            |row| row.get(0),
        )?;
        if count >= 256 {
            return Err(Error::Capacity);
        }
        let sealed =
            self.protection
                .seal(INTRODUCTION, peer.account().as_bytes(), link.as_bytes())?;
        tx.execute(
            "INSERT INTO messaging_introductions VALUES (?1, ?2, ?3)
             ON CONFLICT(peer) DO UPDATE SET sealed = excluded.sealed",
            params![peer.account().as_bytes(), certificate.as_slice(), sealed],
        )?;
        tx.commit()?;
        Ok(peer)
    }

    pub fn introduction(&self, peer: FlowId, now: u64) -> Result<Option<InviteLink>, Error> {
        introduction(&self.db, &self.protection, &self.service, peer, now)
    }

    pub(crate) fn invitation_peers(&self, now: u64) -> Result<Vec<Identity>, Error> {
        let mut query = self
            .db
            .prepare("SELECT peer FROM messaging_introductions ORDER BY peer")?;
        let rows = query.query_map([], |row| row.get::<_, [u8; 16]>(0))?;
        let mut identities = Vec::new();
        for row in rows {
            if let Some(link) = self.introduction(flow(row?)?, now)? {
                identities.push(link.identity().clone());
            }
        }
        Ok(identities)
    }

    pub fn invitation_draft(
        &self,
        peer: FlowId,
        next: FlowId,
        expires_at: u64,
        now: u64,
    ) -> Result<(FlowId, u64), Error> {
        let now = positive(now)?;
        let expiry = positive(expires_at)?;
        if expiry <= now {
            return Err(Error::Malformed);
        }
        let (request, expiry): ([u8; 16], i64) = self.db.query_row(
            "INSERT INTO messaging_invite_drafts VALUES (?1, ?2, ?3)
             ON CONFLICT(peer) DO UPDATE SET
                request = CASE WHEN expires_at <= ?4 THEN excluded.request ELSE request END,
                expires_at = CASE WHEN expires_at <= ?4 THEN excluded.expires_at ELSE expires_at END
             RETURNING request, expires_at",
            params![peer.as_bytes(), next.as_bytes(), expiry, now],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok((flow(request)?, expiry as u64))
    }
    pub fn invitation_capability(
        &mut self,
        peer: FlowId,
        request: FlowId,
        kind: u8,
    ) -> Result<Capability, Error> {
        use ring::rand::{SecureRandom, SystemRandom};
        if !(1..=3).contains(&kind) {
            return Err(Error::Malformed);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT sealed FROM messaging_invite_secrets WHERE peer = ?1 AND request = ?2 AND kind = ?3",
                params![peer.as_bytes(), request.as_bytes(), kind],
                |row| row.get(0),
            )
            .optional()?;
        let mut locator = [0; 33];
        locator[..16].copy_from_slice(peer.as_bytes());
        locator[16..32].copy_from_slice(request.as_bytes());
        locator[32] = kind;
        let capability = match existing {
            Some(raw) => open_capability(&self.protection, INVITE_SECRET, &locator, raw)?,
            None => {
                let count: i64 =
                    tx.query_row("SELECT count(*) FROM messaging_invite_secrets", [], |row| {
                        row.get(0)
                    })?;
                if count >= 4096 {
                    return Err(Error::Capacity);
                }
                let mut secret = Zeroizing::new([0; 32]);
                SystemRandom::new()
                    .fill(secret.as_mut())
                    .map_err(|_| Error::Crypto)?;
                let capability = Capability::new(*secret).map_err(|_| Error::Crypto)?;
                let sealed = self
                    .protection
                    .seal(INVITE_SECRET, &locator, secret.as_ref())?;
                tx.execute(
                    "INSERT INTO messaging_invite_secrets VALUES (?1, ?2, ?3, ?4)",
                    params![peer.as_bytes(), request.as_bytes(), kind, sealed],
                )?;
                capability
            }
        };
        tx.commit()?;
        Ok(capability)
    }

    pub async fn prepare_invitation_claim(
        &mut self,
        contacts: &Contacts,
        peer: &Identity,
        attempt: FlowId,
    ) -> Result<Option<FlowId>, Error> {
        self.prepare_claim_inner(Some(contacts), peer, attempt)
            .await
    }

    pub async fn initiate_invitation(
        &mut self,
        contacts: &Contacts,
        peer: &Identity,
        bundle: &PreKeyBundle,
        now: u64,
    ) -> Result<(), Error> {
        self.initiate_inner(Some(contacts), peer, bundle, now).await
    }

    pub async fn queue_invitation(
        &mut self,
        contacts: &Contacts,
        peer: &Identity,
        invite: &Invitation,
        submit: InvitationSubmit<'_>,
    ) -> Result<(), Error> {
        let InvitationSubmit {
            submission,
            capability,
            now,
            managed,
        } = submit;
        if matches!(invite.action, Action::Request(_)) && managed != Some(&MailboxResponse::Managed)
        {
            return Err(Error::Identity);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let kind = invite.action.selector();
        let prior: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM messaging_invite_outbox WHERE peer = ?1 AND request = ?2 AND kind = ?3)",
            params![peer.account().as_bytes(), invite.request.as_bytes(), kind], |row| row.get(0),
        )?;
        if prior {
            contacts.record_outgoing_in(&tx, peer, invite, now, managed)?;
            return Ok(());
        }
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM messaging_invite_outbox WHERE ciphertext IS NOT NULL",
            [],
            |row| row.get(0),
        )?;
        if count >= 128 {
            return Err(Error::Capacity);
        }
        let remove = matches!(invite.action, Action::Remove);
        if !remove {
            contacts.record_outgoing_in(&tx, peer, invite, now, managed)?;
        }
        let records = Records {
            tx: &tx,
            protection: &self.protection,
        };
        let inner = contacts
            .seal_invitation_in(
                &tx,
                &self.local,
                peer,
                invite,
                now,
                &mut Adapter::new(records, load_local(records, &self.local)?).signal(),
            )
            .await?;
        if remove {
            contacts.record_outgoing_in(&tx, peer, invite, now, None)?;
        }
        let route = contact_route(&self.service, self.local.account(), peer.account())?;
        let mut raw = Vec::with_capacity(ROUTE_BYTES + inner.as_bytes().len());
        raw.extend_from_slice(DOMAIN);
        raw.extend_from_slice(route.as_bytes());
        raw.extend_from_slice(inner.as_bytes());
        if raw.len() > MAX_ENVELOPE {
            return Err(Error::Malformed);
        }
        let envelope = Envelope::new(raw).map_err(|_| Error::Malformed)?;
        let protected =
            self.protection
                .seal(OUTBOX_CAP, submission.as_bytes(), capability.as_bytes())?;
        tx.execute(
            "INSERT INTO messaging_invite_outbox VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                submission.as_bytes(),
                peer.account().as_bytes(),
                invite.request.as_bytes(),
                kind,
                positive(now)?,
                positive(invite.expires_at)?,
                protected,
                envelope.digest(),
                envelope.as_bytes()
            ],
        )?;
        if matches!(invite.action, Action::Request(_)) {
            tx.execute(
                "DELETE FROM messaging_invite_drafts WHERE peer = ?1 AND request = ?2",
                params![peer.account().as_bytes(), invite.request.as_bytes()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn pending_invitations(&self, now: u64) -> Result<Vec<InviteSend>, Error> {
        let now = positive(now)?;
        self.db.execute("UPDATE messaging_invite_outbox SET ciphertext = NULL WHERE ciphertext IS NOT NULL AND expires_at <= ?1", [now])?;
        let mut query = self.db.prepare(
            "SELECT submission, created_at, capability, ciphertext FROM messaging_invite_outbox o
             WHERE ciphertext IS NOT NULL AND NOT EXISTS (
                 SELECT 1 FROM contacts c WHERE c.peer = o.peer AND c.state = 7)
             ORDER BY created_at, submission LIMIT 4",
        )?;
        let rows = query.query_map([], |row| {
            Ok((
                row.get::<_, [u8; 16]>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })?;
        rows.map(|row| {
            let (submission, created_at, capability, raw) = row?;
            let submission = flow(submission)?;
            Ok(InviteSend {
                submission,
                created_at: created_at as u64,
                capability: open_capability(
                    &self.protection,
                    OUTBOX_CAP,
                    submission.as_bytes(),
                    capability,
                )?,
                envelope: Envelope::new(raw).map_err(|_| Error::Storage)?,
            })
        })
        .collect()
    }

    pub(crate) fn invitation_uploaded(
        &self,
        submission: FlowId,
        receipt: &Receipt,
    ) -> Result<(), Error> {
        let changed = self.db.execute(
            "UPDATE messaging_invite_outbox SET ciphertext = NULL WHERE submission = ?1 AND digest = ?2",
            params![submission.as_bytes(), receipt.digest],
        )?;
        if changed != 1 {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub async fn receive_invitation(
        &mut self,
        contacts: &Contacts,
        peer: &Identity,
        delivery: &Delivery,
        now: u64,
    ) -> Result<bool, Error> {
        self.receive_invitation_inner(contacts, peer, delivery, now, false)
            .await
    }

    pub(crate) async fn receive_removal(
        &mut self,
        contacts: &Contacts,
        peer: &Identity,
        delivery: &Delivery,
        now: u64,
    ) -> Result<bool, Error> {
        self.receive_invitation_inner(contacts, peer, delivery, now, true)
            .await
    }

    async fn receive_invitation_inner(
        &mut self,
        contacts: &Contacts,
        peer: &Identity,
        delivery: &Delivery,
        now: u64,
        removal: bool,
    ) -> Result<bool, Error> {
        let sequence = positive(delivery.receipt.sequence)?;
        let expires_at = positive(delivery.receipt.expires_at)?;
        let digest = delivery.envelope.digest();
        let route = contact_route(&self.service, self.local.account(), peer.account())?;
        if invitation_route(&delivery.envelope)? != route || digest != delivery.receipt.digest {
            return Err(Error::Conflict);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let conflict: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM messaging_deliveries WHERE sequence = ?1)
               OR EXISTS(SELECT 1 FROM messaging_receipt_inbox WHERE sequence = ?1)
               OR EXISTS(SELECT 1 FROM messaging_recovery_query_inbox WHERE sequence = ?1)",
            [sequence],
            |row| row.get(0),
        )?;
        if conflict {
            return Err(Error::Conflict);
        }
        let prior: Option<bool> = tx
            .query_row(
                "SELECT peer = ?2 AND digest = ?3 FROM messaging_invite_inbox WHERE sequence = ?1",
                params![sequence, peer.account().as_bytes(), digest],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(same) = prior {
            if !same {
                return Err(Error::Conflict);
            }
            tx.execute(
                "UPDATE messaging_invite_inbox SET pending = 1 WHERE sequence = ?1",
                [sequence],
            )?;
            record_ack_deadline(&tx, sequence, expires_at)?;
            tx.commit()?;
            return Ok(false);
        }
        let replay: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM messaging_invite_inbox WHERE peer = ?1 AND digest = ?2)",
            params![peer.account().as_bytes(), digest],
            |row| row.get(0),
        )?;
        if !replay {
            let inner = Envelope::new(delivery.envelope.as_bytes()[ROUTE_BYTES..].to_vec())
                .map_err(|_| Error::Malformed)?;
            let records = Records {
                tx: &tx,
                protection: &self.protection,
            };
            let invitation = contacts
                .open_invitation_in(
                    &tx,
                    &self.local,
                    peer,
                    &inner,
                    now,
                    &mut Adapter::new(records, load_local(records, &self.local)?).signal(),
                )
                .await?;
            if removal != matches!(invitation.invitation().action, Action::Remove) {
                return Err(Error::Malformed);
            }
            contacts.receive_in(&tx, &invitation, now)?;
        }
        tx.execute(
            "INSERT INTO messaging_invite_inbox(sequence, peer, digest) VALUES (?1, ?2, ?3)",
            params![sequence, peer.account().as_bytes(), digest],
        )?;
        record_ack_deadline(&tx, sequence, expires_at)?;
        tx.commit()?;
        Ok(!replay)
    }

    pub(crate) fn invitation_route_for(&self, peer: FlowId) -> Result<FlowId, Error> {
        Ok(contact_route(&self.service, self.local.account(), peer)?)
    }
}

pub(crate) fn invitation_route(envelope: &Envelope) -> Result<FlowId, Error> {
    let raw = envelope.as_bytes();
    if !(ROUTE_BYTES + 1..=MAX_ENVELOPE).contains(&raw.len()) || &raw[..4] != DOMAIN {
        return Err(Error::Malformed);
    }
    flow(
        raw[4..ROUTE_BYTES]
            .try_into()
            .map_err(|_| Error::Malformed)?,
    )
}

fn introduction(
    db: &Connection,
    protection: &Protection,
    service: &[u8; 64],
    peer: FlowId,
    now: u64,
) -> Result<Option<InviteLink>, Error> {
    let raw: Option<Vec<u8>> = db
        .query_row(
            "SELECT sealed FROM messaging_introductions WHERE peer = ?1",
            [peer.as_bytes()],
            |row| row.get(0),
        )
        .optional()?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let link = protection.open(INTRODUCTION, peer.as_bytes(), raw)?;
    match InviteLink::parse(
        service,
        std::str::from_utf8(&link).map_err(|_| Error::Storage)?,
        now,
    ) {
        Ok(link) if link.identity().account() == peer => Ok(Some(link)),
        Err(mestor_contacts::Error::Expired) => Ok(None),
        _ => Err(Error::Identity),
    }
}

fn open_capability(
    protection: &Protection,
    kind: u8,
    locator: &[u8],
    raw: Vec<u8>,
) -> Result<Capability, Error> {
    let opened = protection.open(kind, locator, raw)?;
    Capability::new(
        opened
            .as_slice()
            .try_into()
            .map_err(|_| Error::Protection)?,
    )
    .map_err(|_| Error::Protection)
}
