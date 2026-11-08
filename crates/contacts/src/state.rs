use crate::{
    Action, Error, Fingerprint, Identity, Invitation, OpenedInvitation, SignalStores,
    contact_route, secrets::Secrets,
};
use mestor_protocol::{
    account::{FlowId, Username},
    directory::DirectoryEntry,
    mailbox::{Capability, Envelope, MailboxResponse, ManageAction, Scope},
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::path::Path;

const GENERATIONS: &str = include_str!("../../../migrations/client/0007_contact_generation.sql");
const SCHEMA: &str = include_str!("../../../migrations/client/0002_contacts.sql");
const MAX_CONTACTS: i64 = 256;
const MAX_EVENTS: i64 = 8192;
const MAX_PEER_EVENTS: i64 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
pub enum Direction {
    Incoming = 1,
    Outgoing = 2,
}

impl Direction {
    fn opposite(self) -> Self {
        match self {
            Self::Incoming => Self::Outgoing,
            Self::Outgoing => Self::Incoming,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
pub enum State {
    IncomingPending = 1,
    OutgoingPending = 2,
    ReciprocalPending = 3,
    Accepted = 4,
    Rejected = 5,
    Removed = 6,
    Blocked = 7,
}

impl State {
    fn decode(value: i64) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::IncomingPending),
            2 => Ok(Self::OutgoingPending),
            3 => Ok(Self::ReciprocalPending),
            4 => Ok(Self::Accepted),
            5 => Ok(Self::Rejected),
            6 => Ok(Self::Removed),
            7 => Ok(Self::Blocked),
            _ => Err(Error::Storage),
        }
    }

    fn terminal(self) -> bool {
        matches!(self, Self::Removed | Self::Blocked)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    pub state: State,
    pub conversation: FlowId,
    pub username: Option<Username>,
    pub verified: bool,
    pub pending_fence: bool,
    pub reconnect_required: bool,
}

pub struct PendingInvitation {
    pub peer: FlowId,
    pub request: FlowId,
    pub expires_at: u64,
}

pub struct Store {
    connection: Connection,
    service: [u8; 64],
    account: FlowId,
    secrets: Secrets,
}

impl Store {
    pub fn open(
        path: &Path,
        service: [u8; 64],
        account: FlowId,
        storage_key: &[u8; 32],
    ) -> Result<Self, Error> {
        let secrets = Secrets::new(storage_key, &service, account)?;
        let mut connection = Connection::open(path)?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF; PRAGMA synchronous = FULL;",
        )?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.execute_batch(GENERATIONS)?;
        tx.execute(
            "INSERT INTO contacts_context VALUES (1, ?1, ?2) ON CONFLICT(id) DO NOTHING",
            params![service, account.as_bytes()],
        )?;
        let matches: bool = tx.query_row(
            "SELECT service = ?1 AND local_account = ?2 FROM contacts_context WHERE id = 1",
            params![service, account.as_bytes()],
            |row| row.get(0),
        )?;
        if !matches {
            return Err(Error::IdentityChanged);
        }
        tx.commit()?;
        Ok(Self {
            connection,
            service,
            account,
            secrets,
        })
    }

    pub fn contact(&self, peer: FlowId) -> Result<Option<Contact>, Error> {
        let raw = self
            .connection
            .query_row(
                "SELECT state, username, verified, pending_fence,
                    state = 5 AND EXISTS(SELECT 1 FROM contact_generation_changes WHERE peer = ?1)
                 FROM contacts WHERE peer = ?1",
                [peer.as_bytes()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, bool>(2)?,
                        row.get::<_, bool>(3)?,
                        row.get::<_, bool>(4)?,
                    ))
                },
            )
            .optional()?;
        raw.map(
            |(state, name, verified, pending_fence, reconnect_required)| {
                Ok(Contact {
                    state: State::decode(state)?,
                    conversation: contact_route(&self.service, self.account, peer)?,
                    username: name
                        .map(|value| Username::new(&value))
                        .transpose()
                        .map_err(|_| Error::Storage)?,
                    verified,
                    pending_fence,
                    reconnect_required,
                })
            },
        )
        .transpose()
    }

    /// Check the current pin and contact permission on the caller's transaction.
    pub fn require_accepted(
        connection: &Connection,
        service: &[u8; 64],
        account: FlowId,
        peer: &Identity,
    ) -> Result<(), Error> {
        peer.check_service(service)?;
        let matches: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM contacts_context WHERE id = 1 AND service = ?1 AND local_account = ?2)",
            params![service, account.as_bytes()], |row| row.get(0),
        )?;
        if !matches
            || account == peer.account()
            || pinned(connection, peer)? != Some(State::Accepted)
        {
            return Err(Error::InvalidTransition);
        }
        Ok(())
    }
    /// Fence the old contact generation inside the caller's messaging transaction.
    /// Only a newer key signed by the already pinned owner can change the pin.
    pub fn adopt_recovery_in(
        &self,
        tx: &Transaction<'_>,
        prior: &Identity,
        replacement: &Identity,
    ) -> Result<bool, Error> {
        if !matches_context(tx, &self.service, self.account)?
            || prior.account() != replacement.account()
            || prior.owner_key() != replacement.owner_key()
        {
            return Err(Error::IdentityChanged);
        }
        replacement.check_service(&self.service)?;
        let state = pinned(tx, prior)?.ok_or(Error::IdentityChanged)?;
        if prior == replacement {
            return Ok(false);
        }
        if replacement.generation() <= prior.generation()
            || replacement.messaging_key() == prior.messaging_key()
        {
            return Err(Error::IdentityChanged);
        }
        let recovering: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM contact_generation_changes WHERE peer = ?1)",
            [prior.account().as_bytes()],
            |row| row.get(0),
        )?;
        if state != State::Accepted && !(recovering && state == State::Rejected) {
            return Err(Error::InvalidTransition);
        }
        let peer = prior.account();
        let key = replacement.messaging_key().serialize();
        tx.execute(
            "UPDATE contacts SET messaging_key = ?2, generation = ?3, authorization = ?4,
                 state = 5, verified = 0, remote_contact_cap = NULL WHERE peer = ?1",
            params![
                peer.as_bytes(),
                key.as_ref(),
                replacement.generation() as i64,
                replacement.authorization()
            ],
        )?;
        tx.execute(
            "DELETE FROM contact_requests WHERE peer = ?1",
            [peer.as_bytes()],
        )?;
        tx.execute(
            "INSERT INTO contact_generation_changes VALUES (?1, ?2, ?3)
             ON CONFLICT(peer) DO UPDATE SET prior_generation = excluded.prior_generation,
                 generation = excluded.generation",
            params![
                peer.as_bytes(),
                prior.generation() as i64,
                replacement.generation() as i64
            ],
        )?;
        Ok(true)
    }
    pub fn check_pin(&self, peer: &Identity) -> Result<(), Error> {
        peer.check_service(&self.service)?;
        pinned(&self.connection, peer)?.ok_or(Error::IdentityChanged)?;
        Ok(())
    }

    pub fn check_invitation_peer(
        &self,
        db: &Connection,
        local: &Identity,
        peer: &Identity,
    ) -> Result<(), Error> {
        let same = matches_context(db, &self.service, self.account)?;
        if !same || local.account() != self.account || peer.account() == self.account {
            return Err(Error::IdentityChanged);
        }
        peer.check_service(&self.service)?;
        if pinned(db, peer)?.is_some_and(State::terminal) {
            return Err(Error::InvalidTransition);
        }
        Ok(())
    }

    pub async fn seal_invitation(
        &self,
        local: &Identity,
        peer: &Identity,
        invite: &Invitation,
        now: u64,
        stores: &mut SignalStores<'_>,
    ) -> Result<Envelope, Error> {
        self.seal_invitation_in(&self.connection, local, peer, invite, now, stores)
            .await
    }

    pub async fn seal_invitation_in(
        &self,
        db: &Connection,
        local: &Identity,
        peer: &Identity,
        invite: &Invitation,
        now: u64,
        stores: &mut SignalStores<'_>,
    ) -> Result<Envelope, Error> {
        self.check_invitation_peer(db, local, peer)?;
        if matches!(invite.action, Action::Accept(_) | Action::Confirm(_))
            && !is_duplicate(db, peer.account(), Direction::Outgoing, invite)?
        {
            return Err(Error::InvalidTransition);
        }
        invite.seal(&self.service, local, peer, now, stores).await
    }

    pub async fn open_invitation(
        &self,
        local: &Identity,
        peer: &Identity,
        envelope: &Envelope,
        now: u64,
        stores: &mut SignalStores<'_>,
    ) -> Result<OpenedInvitation, Error> {
        self.open_invitation_in(&self.connection, local, peer, envelope, now, stores)
            .await
    }

    pub async fn open_invitation_in(
        &self,
        db: &Connection,
        local: &Identity,
        peer: &Identity,
        envelope: &Envelope,
        now: u64,
        stores: &mut SignalStores<'_>,
    ) -> Result<OpenedInvitation, Error> {
        self.check_invitation_peer(db, local, peer)?;
        Invitation::open(envelope, &self.service, local, peer, now, stores)
            .await
            .map(|invite| OpenedInvitation(invite, peer.clone()))
    }
    pub fn peers(&self) -> Result<Vec<(Identity, Contact)>, Error> {
        let mut query = self
            .connection
            .prepare("SELECT peer FROM contacts ORDER BY peer")?;
        let rows = query.query_map([], |row| row.get::<_, [u8; 16]>(0))?;
        rows.map(|row| {
            let peer = FlowId::new(row?).map_err(|_| Error::Storage)?;
            let identity = self.peer_identity(peer)?.ok_or(Error::Storage)?;
            let contact = self.contact(peer)?.ok_or(Error::Storage)?;
            Ok((identity, contact))
        })
        .collect()
    }
    pub fn peer_identity(&self, peer: FlowId) -> Result<Option<Identity>, Error> {
        let row = self.connection.query_row(
            "SELECT ownership_key, generation, messaging_key, authorization FROM contacts WHERE peer = ?1",
            [peer.as_bytes()],
            |row| Ok((row.get(0)?, row.get::<_, i64>(1)?, row.get(2)?, row.get(3)?)),
        ).optional()?;
        row.map(|(owner, generation, key, proof)| {
            Identity::verify(&self.service, peer, owner, generation as u64, key, proof)
        })
        .transpose()
    }

    pub async fn initiate_invitation(
        &self,
        local: &Identity,
        peer: &Identity,
        bundle: &libsignal_protocol::PreKeyBundle,
        now: u64,
        stores: &mut SignalStores<'_>,
    ) -> Result<(), Error> {
        self.check_invitation_peer(&self.connection, local, peer)?;
        stores
            .initiate(&self.service, local, peer, bundle, now)
            .await
    }

    pub fn reply_capability(
        &self,
        peer: FlowId,
        request: FlowId,
        now: u64,
    ) -> Result<Option<Capability>, Error> {
        let now = i64::try_from(now).map_err(|_| Error::Malformed)?;
        let raw: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT r.remote_reply_cap FROM contact_requests r JOIN contacts c USING(peer)
             WHERE r.peer = ?1 AND r.request = ?2 AND r.direction = 1 AND r.expires_at > ?3
               AND c.state NOT IN (6, 7) AND r.remote_reply_cap IS NOT NULL",
                params![peer.as_bytes(), request.as_bytes(), now],
                |row| row.get(0),
            )
            .optional()?;
        raw.map(|value| self.secrets.open(peer, Some(request), value))
            .transpose()
    }

    pub fn submission_capability(&self, peer: FlowId) -> Result<Option<Capability>, Error> {
        let raw: Option<Vec<u8>> = self.connection.query_row(
            "SELECT remote_contact_cap FROM contacts WHERE peer = ?1 AND state = 4 AND remote_contact_cap IS NOT NULL",
            [peer.as_bytes()], |row| row.get(0),
        ).optional()?;
        raw.map(|value| self.secrets.open(peer, None, value))
            .transpose()
    }
    pub fn refresh_directory(&self, peer: &Identity, entry: &DirectoryEntry) -> Result<(), Error> {
        peer.check_directory(entry)?;
        self.check_pin(peer)?;
        self.connection.execute(
            "UPDATE contacts SET username = ?1 WHERE peer = ?2",
            params![entry.username.as_str(), peer.account().as_bytes()],
        )?;
        Ok(())
    }

    pub fn verify_fingerprint(
        &self,
        local: &Identity,
        peer: &Identity,
        digits: &str,
    ) -> Result<bool, Error> {
        if digits.len() != 60 || !digits.bytes().all(|digit| digit.is_ascii_digit()) {
            return Err(Error::Malformed);
        }
        self.verify_contact(local, peer, |fingerprint| {
            Ok(fingerprint.display()? == digits)
        })
    }

    pub fn verify_scan(
        &self,
        local: &Identity,
        peer: &Identity,
        payload: &[u8],
    ) -> Result<bool, Error> {
        self.verify_contact(local, peer, |fingerprint| fingerprint.matches_scan(payload))
    }

    fn verify_contact(
        &self,
        local: &Identity,
        peer: &Identity,
        compare: impl FnOnce(Fingerprint) -> Result<bool, Error>,
    ) -> Result<bool, Error> {
        if local.account() != self.account {
            return Err(Error::IdentityChanged);
        }
        self.check_pin(peer)?;
        let matched = compare(Fingerprint::new(&self.service, local, peer)?)?;
        if matched {
            self.connection.execute(
                "UPDATE contacts SET verified = 1 WHERE peer = ?1",
                [peer.account().as_bytes()],
            )?;
        }
        Ok(matched)
    }
    pub fn grant_action(
        &self,
        peer: &Identity,
        invite: &Invitation,
        now: u64,
    ) -> Result<ManageAction, Error> {
        self.check_pin(peer)?;
        invite.check(self.account, peer.account(), now)?;
        let capability = match &invite.action {
            Action::Accept(capability) | Action::Confirm(capability) => capability,
            _ => return Err(Error::InvalidTransition),
        };
        let state = pinned(&self.connection, peer)?.ok_or(Error::InvalidTransition)?;
        if state.terminal() {
            return Err(Error::InvalidTransition);
        }
        let now = i64::try_from(now).map_err(|_| Error::Malformed)?;
        if !is_duplicate(
            &self.connection,
            peer.account(),
            Direction::Outgoing,
            invite,
        )? {
            authorize_response(
                &self.connection,
                peer.account(),
                Direction::Outgoing,
                invite,
                now,
            )?;
        }
        Ok(ManageAction::Install {
            scope: Scope::Contact(contact_route(&self.service, self.account, peer.account())?),
            digest: capability.digest(),
        })
    }

    pub fn receive(&mut self, invite: &OpenedInvitation, now: u64) -> Result<State, Error> {
        self.apply(&invite.1, invite.invitation(), Direction::Incoming, now)
    }

    pub fn record_outgoing(
        &mut self,
        peer: &Identity,
        invite: &Invitation,
        now: u64,
        receipt: Option<&MailboxResponse>,
    ) -> Result<State, Error> {
        check_grant_receipt(invite, receipt)?;
        self.apply(peer, invite, Direction::Outgoing, now)
    }

    pub fn block(&mut self, peer: &Identity) -> Result<ManageAction, Error> {
        peer.check_service(&self.service)?;
        let route = contact_route(&self.service, self.account, peer.account())?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_contact(&tx, peer, State::Blocked)?;
        set_terminal(&tx, peer.account(), State::Blocked)?;
        tx.commit()?;
        Ok(ManageAction::Block { contact: route })
    }

    pub fn incoming_requests(&self, now: u64) -> Result<Vec<PendingInvitation>, Error> {
        self.requests(now, 1, 0)
    }

    pub fn confirmations(&self, now: u64) -> Result<Vec<PendingInvitation>, Error> {
        self.requests(now, 2, 1)
    }

    fn requests(
        &self,
        now: u64,
        direction: i64,
        decision: i64,
    ) -> Result<Vec<PendingInvitation>, Error> {
        let now = i64::try_from(now).map_err(|_| Error::Malformed)?;
        let mut query = self.connection.prepare(
            "SELECT r.peer, r.request, r.expires_at FROM contact_requests r JOIN contacts c USING(peer)
             WHERE r.direction = ?1 AND r.decision = ?2 AND r.confirmed = 0 AND r.expires_at > ?3
               AND c.state NOT IN (6, 7) ORDER BY r.expires_at, r.request LIMIT 32",
        )?;
        let rows = query.query_map(params![direction, decision, now], |row| {
            Ok((
                row.get::<_, [u8; 16]>(0)?,
                row.get::<_, [u8; 16]>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        rows.map(|row| {
            let (peer, request, expires_at) = row?;
            Ok(PendingInvitation {
                peer: FlowId::new(peer).map_err(|_| Error::Storage)?,
                request: FlowId::new(request).map_err(|_| Error::Storage)?,
                expires_at: expires_at as u64,
            })
        })
        .collect()
    }
    pub fn pending_fences(&self) -> Result<Vec<(FlowId, ManageAction)>, Error> {
        let mut query = self
            .connection
            .prepare("SELECT peer FROM contacts WHERE pending_fence = 1 ORDER BY peer")?;
        let rows = query.query_map([], |row| row.get::<_, [u8; 16]>(0))?;
        rows.map(|row| {
            let peer = FlowId::new(row?).map_err(|_| Error::Storage)?;
            Ok((
                peer,
                ManageAction::Block {
                    contact: contact_route(&self.service, self.account, peer)?,
                },
            ))
        })
        .collect()
    }

    pub fn confirm_fence(&self, peer: FlowId, receipt: &MailboxResponse) -> Result<(), Error> {
        if receipt != &MailboxResponse::Managed {
            return Err(Error::InvalidTransition);
        }
        self.connection.execute(
            "UPDATE contacts SET pending_fence = 0 WHERE peer = ?1 AND state IN (6, 7)",
            [peer.as_bytes()],
        )?;
        Ok(())
    }

    pub fn receive_in(
        &self,
        tx: &Transaction<'_>,
        invite: &OpenedInvitation,
        now: u64,
    ) -> Result<State, Error> {
        apply_contact(
            tx,
            ContactContext {
                secrets: &self.secrets,
                service: &self.service,
                account: self.account,
            },
            &invite.1,
            invite.invitation(),
            Direction::Incoming,
            now,
        )
    }

    pub fn record_outgoing_in(
        &self,
        tx: &Transaction<'_>,
        peer: &Identity,
        invite: &Invitation,
        now: u64,
        receipt: Option<&MailboxResponse>,
    ) -> Result<State, Error> {
        check_grant_receipt(invite, receipt)?;
        apply_contact(
            tx,
            ContactContext {
                secrets: &self.secrets,
                service: &self.service,
                account: self.account,
            },
            peer,
            invite,
            Direction::Outgoing,
            now,
        )
    }

    fn apply(
        &mut self,
        peer: &Identity,
        invite: &Invitation,
        direction: Direction,
        now: u64,
    ) -> Result<State, Error> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let state = apply_contact(
            &tx,
            ContactContext {
                secrets: &self.secrets,
                service: &self.service,
                account: self.account,
            },
            peer,
            invite,
            direction,
            now,
        )?;
        tx.commit()?;
        Ok(state)
    }
}

fn matches_context(db: &Connection, service: &[u8; 64], account: FlowId) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM contacts_context WHERE id = 1 AND service = ?1 AND local_account = ?2)",
        params![service, account.as_bytes()], |row| row.get(0),
    )?)
}

fn check_grant_receipt(
    invite: &Invitation,
    receipt: Option<&MailboxResponse>,
) -> Result<(), Error> {
    if matches!(invite.action, Action::Accept(_) | Action::Confirm(_))
        && receipt != Some(&MailboxResponse::Managed)
    {
        return Err(Error::InvalidTransition);
    }
    Ok(())
}

struct ContactContext<'a> {
    secrets: &'a Secrets,
    service: &'a [u8; 64],
    account: FlowId,
}

fn apply_contact(
    tx: &Transaction<'_>,
    context: ContactContext<'_>,
    peer: &Identity,
    invite: &Invitation,
    direction: Direction,
    now: u64,
) -> Result<State, Error> {
    let ContactContext {
        secrets,
        service,
        account,
    } = context;
    if !matches_context(tx, service, account)? {
        return Err(Error::IdentityChanged);
    }
    peer.check_service(service)?;
    let remote = peer.account();
    match direction {
        Direction::Incoming => invite.check(remote, account, now)?,
        Direction::Outgoing => invite.check(account, remote, now)?,
    }
    let now = i64::try_from(now).map_err(|_| Error::Malformed)?;
    let expires_at = i64::try_from(invite.expires_at).map_err(|_| Error::Malformed)?;
    let current = pinned(tx, peer)?;
    if let Some(current) = current {
        if is_duplicate(tx, remote, direction, invite)? {
            return Ok(current);
        }
        if current.terminal() {
            return Err(Error::InvalidTransition);
        }
    }
    prune(tx, remote, now)?;
    check_budget(tx, remote)?;
    let state = if matches!(invite.action, Action::Request(_)) {
        if current == Some(State::Accepted) {
            return Err(Error::InvalidTransition);
        }
        ensure_contact(tx, peer, pending_state(direction))?;
        record_request(tx, remote, direction, invite.request, expires_at, now)?
    } else {
        let state = current.ok_or(Error::InvalidTransition)?;
        transition(tx, remote, direction, invite, now, state)?
    };
    tx.execute(
        "INSERT INTO contact_events(peer, request, direction, action, digest, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            remote.as_bytes(),
            invite.request.as_bytes(),
            direction as i64,
            invite.action.selector(),
            invite.digest(),
            expires_at
        ],
    )?;
    if direction == Direction::Incoming {
        match &invite.action {
            Action::Request(cap) => {
                let sealed = secrets.seal(remote, Some(invite.request), cap)?;
                tx.execute("UPDATE contact_requests SET remote_reply_cap = ?1 WHERE peer = ?2 AND request = ?3",
                        params![sealed, remote.as_bytes(), invite.request.as_bytes()])?;
            }
            Action::Accept(cap) | Action::Confirm(cap) => {
                let sealed = secrets.seal(remote, None, cap)?;
                tx.execute(
                    "UPDATE contacts SET remote_contact_cap = ?1 WHERE peer = ?2",
                    params![sealed, remote.as_bytes()],
                )?;
            }
            Action::Reject | Action::Remove => {}
        }
    }
    tx.execute(
        "UPDATE contacts SET state = ?1 WHERE peer = ?2",
        params![state as i64, remote.as_bytes()],
    )?;
    Ok(state)
}
fn pinned(connection: &Connection, peer: &Identity) -> Result<Option<State>, Error> {
    let raw = connection.query_row(
        "SELECT state, ownership_key = ?2 AND messaging_key = ?3 AND generation = ?4 FROM contacts WHERE peer = ?1",
        params![peer.account().as_bytes(), peer.owner_key(), peer.messaging_key().serialize().as_ref(), peer.generation() as i64],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?)),
    ).optional()?;
    raw.map(|(state, same)| {
        if same {
            State::decode(state)
        } else {
            Err(Error::IdentityChanged)
        }
    })
    .transpose()
}

fn ensure_contact(tx: &Transaction<'_>, peer: &Identity, state: State) -> Result<(), Error> {
    if pinned(tx, peer)?.is_some() {
        return Ok(());
    }
    let count: i64 = tx.query_row("SELECT count(*) FROM contacts", [], |row| row.get(0))?;
    if count >= MAX_CONTACTS {
        return Err(Error::Capacity);
    }
    tx.execute(
        "INSERT INTO contacts(peer, ownership_key, messaging_key, generation, authorization, state)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            peer.account().as_bytes(),
            peer.owner_key(),
            peer.messaging_key().serialize().as_ref(),
            peer.generation() as i64,
            peer.authorization(),
            state as i64
        ],
    )?;
    Ok(())
}

fn is_duplicate(
    connection: &Connection,
    peer: FlowId,
    direction: Direction,
    invite: &Invitation,
) -> Result<bool, Error> {
    let prior: Option<[u8; 32]> = connection.query_row(
        "SELECT digest FROM contact_events WHERE peer = ?1 AND request = ?2 AND direction = ?3 AND action = ?4",
        params![peer.as_bytes(), invite.request.as_bytes(), direction as i64, invite.action.selector()],
        |row| row.get(0),
    ).optional()?;
    match prior {
        Some(digest) if digest == invite.digest() => Ok(true),
        Some(_) => Err(Error::Conflict),
        None => Ok(false),
    }
}

fn check_budget(tx: &Transaction<'_>, peer: FlowId) -> Result<(), Error> {
    let (total, local): (i64, i64) = tx.query_row(
        "SELECT (SELECT count(*) FROM contact_events), (SELECT count(*) FROM contact_events WHERE peer = ?1)",
        [peer.as_bytes()], |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if total >= MAX_EVENTS || local >= MAX_PEER_EVENTS {
        return Err(Error::Capacity);
    }
    Ok(())
}

fn prune(tx: &Transaction<'_>, peer: FlowId, now: i64) -> Result<(), Error> {
    tx.execute(
        "DELETE FROM contact_events WHERE peer = ?1 AND expires_at <= ?2",
        params![peer.as_bytes(), now],
    )?;
    tx.execute(
        "DELETE FROM contact_requests WHERE peer = ?1 AND expires_at <= ?2",
        params![peer.as_bytes(), now],
    )?;
    tx.execute(
        "DELETE FROM contact_events WHERE (expires_at, peer, request, direction, action) IN (
            SELECT expires_at, peer, request, direction, action FROM contact_events
            WHERE expires_at <= ?1 ORDER BY expires_at, peer, request, direction, action LIMIT 32
        )",
        [now],
    )?;
    tx.execute(
        "DELETE FROM contact_requests WHERE (expires_at, peer, request) IN (
            SELECT expires_at, peer, request FROM contact_requests
            WHERE expires_at <= ?1 ORDER BY expires_at, peer, request LIMIT 32
        )",
        [now],
    )?;
    Ok(())
}

fn record_request(
    tx: &Transaction<'_>,
    peer: FlowId,
    direction: Direction,
    request: FlowId,
    expires_at: i64,
    now: i64,
) -> Result<State, Error> {
    let conflicting: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM contact_requests WHERE peer = ?1 AND
         (request = ?2 OR (direction = ?3 AND decision = 0 AND expires_at > ?4)))",
        params![peer.as_bytes(), request.as_bytes(), direction as i64, now],
        |row| row.get(0),
    )?;
    if conflicting {
        return Err(Error::Conflict);
    }
    tx.execute("INSERT INTO contact_requests(peer, request, direction, expires_at) VALUES (?1, ?2, ?3, ?4)",
        params![peer.as_bytes(), request.as_bytes(), direction as i64, expires_at])?;
    pending(tx, peer, now)
}

fn pending_state(direction: Direction) -> State {
    match direction {
        Direction::Incoming => State::IncomingPending,
        Direction::Outgoing => State::OutgoingPending,
    }
}

fn pending(tx: &Transaction<'_>, peer: FlowId, now: i64) -> Result<State, Error> {
    let (incoming, outgoing): (bool, bool) = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM contact_requests WHERE peer = ?1 AND direction = 1 AND decision = 0 AND expires_at > ?2),
                EXISTS(SELECT 1 FROM contact_requests WHERE peer = ?1 AND direction = 2 AND decision = 0 AND expires_at > ?2)",
        params![peer.as_bytes(), now], |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok(match (incoming, outgoing) {
        (true, true) => State::ReciprocalPending,
        (true, false) => State::IncomingPending,
        (false, true) => State::OutgoingPending,
        (false, false) => State::Rejected,
    })
}

fn authorize_response(
    connection: &Connection,
    peer: FlowId,
    direction: Direction,
    invite: &Invitation,
    now: i64,
) -> Result<(), Error> {
    let (expected_direction, expected_decision) = match invite.action {
        Action::Accept(_) | Action::Reject => (direction.opposite(), 0),
        Action::Confirm(_) => (direction, 1),
        _ => return Err(Error::InvalidTransition),
    };
    let valid: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM contact_requests
         WHERE peer = ?1 AND request = ?2 AND direction = ?3 AND decision = ?4
           AND confirmed = 0 AND expires_at > ?5 AND expires_at = ?6)",
        params![
            peer.as_bytes(),
            invite.request.as_bytes(),
            expected_direction as i64,
            expected_decision,
            now,
            invite.expires_at as i64
        ],
        |row| row.get(0),
    )?;
    if !valid {
        return Err(Error::InvalidTransition);
    }
    Ok(())
}

fn transition(
    tx: &Transaction<'_>,
    peer: FlowId,
    direction: Direction,
    invite: &Invitation,
    now: i64,
    current: State,
) -> Result<State, Error> {
    if matches!(invite.action, Action::Remove) {
        if current != State::Accepted {
            return Err(Error::InvalidTransition);
        }
        set_terminal(tx, peer, State::Removed)?;
        return Ok(State::Removed);
    }
    authorize_response(tx, peer, direction, invite, now)?;
    match invite.action {
        Action::Accept(_) | Action::Reject => {
            let accepted = matches!(invite.action, Action::Accept(_));
            tx.execute(
                "UPDATE contact_requests SET decision = ?1 WHERE peer = ?2 AND request = ?3",
                params![
                    if accepted { 1 } else { 2 },
                    peer.as_bytes(),
                    invite.request.as_bytes()
                ],
            )?;
            if accepted || current == State::Accepted {
                Ok(State::Accepted)
            } else {
                pending(tx, peer, now)
            }
        }
        Action::Confirm(_) => {
            tx.execute(
                "UPDATE contact_requests SET confirmed = 1 WHERE peer = ?1 AND request = ?2",
                params![peer.as_bytes(), invite.request.as_bytes()],
            )?;
            Ok(State::Accepted)
        }
        _ => Err(Error::InvalidTransition),
    }
}

fn set_terminal(tx: &Transaction<'_>, peer: FlowId, state: State) -> Result<(), Error> {
    tx.execute("UPDATE contacts SET state = ?1, pending_fence = 1, remote_contact_cap = NULL WHERE peer = ?2",
        params![state as i64, peer.as_bytes()])?;
    Ok(())
}
