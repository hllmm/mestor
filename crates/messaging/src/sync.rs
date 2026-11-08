use crate::{Error, Messaging, PendingSend, message_route};
use mestor_contacts::{Identity, State, Store as Contacts};
use mestor_protocol::{
    error::ErrorCode,
    mailbox::{Capability, MailboxRequest, MailboxResponse, ManageAction, Scope},
};
use mestor_service_channel::{MailboxConnection, MailboxConnector, MailboxFailure};
use std::{
    future::Future,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;

const WRITES: usize = 12;
const ACKS: usize = 16;
const PAGES: usize = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxAccess {
    pub fetch: Capability,
    pub ack: Capability,
}

impl MailboxAccess {
    pub fn install_actions(&self) -> [ManageAction; 2] {
        [
            ManageAction::Install {
                scope: Scope::Fetch,
                digest: self.fetch.digest(),
            },
            ManageAction::Install {
                scope: Scope::Ack,
                digest: self.ack.digest(),
            },
        ]
    }
}

pub trait MailboxTransport {
    fn request(
        &mut self,
        request: MailboxRequest,
    ) -> impl Future<Output = Result<MailboxResponse, MailboxFailure>>;
}

impl<C: MailboxConnector> MailboxTransport for MailboxConnection<C> {
    async fn request(
        &mut self,
        request: MailboxRequest,
    ) -> Result<MailboxResponse, MailboxFailure> {
        Self::request(self, request).await
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncProgress {
    pub uploaded: usize,
    pub received: usize,
    pub acknowledged: usize,
    pub deferred: usize,
    pub skipped: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncError {
    Store(Error),
    Transport(MailboxFailure),
}

impl From<Error> for SyncError {
    fn from(value: Error) -> Self {
        Self::Store(value)
    }
}

impl From<mestor_contacts::Error> for SyncError {
    fn from(value: mestor_contacts::Error) -> Self {
        Self::Store(value.into())
    }
}

impl From<MailboxFailure> for SyncError {
    fn from(value: MailboxFailure) -> Self {
        Self::Transport(value)
    }
}

#[derive(Clone, Copy)]
enum Outbound {
    Receipt,
    RecoveryStatus,
    Text,
}

pub struct Synchronizer<T> {
    transport: T,
    access: MailboxAccess,
    fetch_after: u64,
    invite_after: u64,
    ack_after: u64,
    peer_offset: usize,
}

impl<T: MailboxTransport> Synchronizer<T> {
    pub fn new(transport: T, access: MailboxAccess) -> Self {
        Self {
            transport,
            access,
            fetch_after: 0,
            invite_after: 0,
            ack_after: 0,
            peer_offset: 0,
        }
    }

    /// Run on the client's owned worker thread. Dropping the in-flight cycle
    /// leaves all committed sends and acknowledgments available on reopen.
    pub async fn run(
        &mut self,
        messaging: &mut Messaging,
        contacts: &Contacts,
        mut stop: watch::Receiver<bool>,
        mut publish: impl FnMut(Result<SyncProgress, SyncError>),
    ) {
        let mut failures = 0;
        while !*stop.borrow_and_update() {
            let result = tokio::select! {
                biased;
                _ = stop.changed() => return,
                result = async {
                    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| Error::Malformed)?.as_secs();
                    self.cycle(messaging, contacts, now).await
                } => result,
            };
            let delay = match result {
                Ok(progress) if progress.deferred == 0 => {
                    failures = 0;
                    if progress.uploaded + progress.received + progress.acknowledged > 0 {
                        Duration::from_millis(250)
                    } else {
                        Duration::from_secs(3)
                    }
                }
                _ => {
                    failures = (failures + 1).min(6);
                    Duration::from_secs(1 << (failures - 1))
                }
            };
            publish(result);
            tokio::select! {
                biased;
                _ = stop.changed() => return,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }

    /// A bounded pass. The fetch cursor advances over malformed or temporarily
    /// unknown envelopes and returns to zero after the last page.
    pub async fn cycle(
        &mut self,
        messaging: &mut Messaging,
        contacts: &Contacts,
        now: u64,
    ) -> Result<SyncProgress, SyncError> {
        messaging.ensure_active()?;
        messaging.expire_pending(now)?;
        let peers = contacts.peers()?;
        let mut progress = SyncProgress::default();
        self.acknowledge(messaging, &mut progress).await?;
        self.upload(messaging, contacts, &peers, &mut progress)
            .await?;
        for _ in 0..PAGES {
            let request = MailboxRequest::Fetch {
                capability: self.access.fetch.clone(),
                after: self.fetch_after,
            };
            let MailboxResponse::Page(page) = self.transport.request(request).await? else {
                return Err(MailboxFailure::Protocol.into());
            };
            for item in page.items() {
                let sequence = item.receipt.sequence;
                if sequence <= self.fetch_after {
                    self.fetch_after = 0;
                    return Err(MailboxFailure::Protocol.into());
                }
                if item.receipt.expires_at > now {
                    let ordinary = message_route(&item.envelope);
                    let removal = ordinary.is_err();
                    let route = ordinary
                        .or_else(|_| crate::store::invites::invitation_route(&item.envelope));
                    let peer = route.ok().and_then(|route| {
                        peers
                            .iter()
                            .find(|(_, contact)| contact.conversation == route)
                            .map(|(peer, _)| peer)
                    });
                    if let Some(peer) = peer {
                        let received = if removal {
                            messaging.receive_removal(contacts, peer, item, now).await
                        } else {
                            messaging
                                .receive_at(peer, item, now)
                                .await
                                .map(|result| result.inserted)
                        };
                        match received {
                            Ok(inserted) => progress.received += usize::from(inserted),
                            Err(
                                Error::Malformed
                                | Error::Crypto
                                | Error::Conflict
                                | Error::Identity,
                            ) => progress.skipped += 1,
                            Err(error) => return Err(error.into()),
                        }
                    } else {
                        progress.skipped += 1;
                    }
                } else {
                    progress.skipped += 1;
                }
                self.fetch_after = sequence;
            }
            if !page.more() {
                self.fetch_after = 0;
                break;
            }
        }
        Ok(progress)
    }

    pub async fn cycle_invitations(
        &mut self,
        messaging: &mut Messaging,
        contacts: &Contacts,
        now: u64,
    ) -> Result<SyncProgress, SyncError> {
        messaging.ensure_active()?;
        let mut progress = SyncProgress::default();
        for pending in messaging.pending_invitations(now)? {
            let request = MailboxRequest::Submit {
                capability: pending.capability,
                submission: pending.submission,
                created_at: pending.created_at,
                envelope: pending.envelope,
            };
            match self.transport.request(request).await {
                Ok(MailboxResponse::Submitted(receipt)) => {
                    messaging.invitation_uploaded(pending.submission, &receipt)?;
                    progress.uploaded += 1;
                }
                Err(MailboxFailure::Server(
                    ErrorCode::MailboxQuota | ErrorCode::MailboxUnavailable | ErrorCode::Busy,
                )) => {
                    progress.deferred += 1;
                }
                Err(error) => return Err(error.into()),
                Ok(_) => return Err(MailboxFailure::Protocol.into()),
            }
        }
        let request = MailboxRequest::FetchInvitations {
            capability: self.access.fetch.clone(),
            after: self.invite_after,
        };
        let MailboxResponse::Page(page) = self.transport.request(request).await? else {
            return Err(MailboxFailure::Protocol.into());
        };
        let mut peers = messaging.invitation_peers(now)?;
        peers.extend(contacts.peers()?.into_iter().map(|(identity, _)| identity));
        for item in page.items() {
            let sequence = item.receipt.sequence;
            if sequence <= self.invite_after {
                self.invite_after = 0;
                return Err(MailboxFailure::Protocol.into());
            }
            let peer = crate::store::invites::invitation_route(&item.envelope)
                .ok()
                .and_then(|route| {
                    peers.iter().find(|identity| {
                        messaging.invitation_route_for(identity.account()) == Ok(route)
                    })
                });
            if let Some(peer) = peer.filter(|_| item.receipt.expires_at > now) {
                match messaging
                    .receive_invitation(contacts, peer, item, now)
                    .await
                {
                    Ok(inserted) => progress.received += usize::from(inserted),
                    Err(Error::Malformed | Error::Crypto | Error::Conflict | Error::Identity) => {
                        progress.skipped += 1
                    }
                    Err(error) => return Err(error.into()),
                }
            } else {
                progress.skipped += 1;
            }
            self.invite_after = sequence;
        }
        if !page.more() {
            self.invite_after = 0;
        }
        Ok(progress)
    }
    async fn acknowledge(
        &mut self,
        messaging: &Messaging,
        progress: &mut SyncProgress,
    ) -> Result<(), SyncError> {
        let batch = messaging.pending_acks_after(self.ack_after, ACKS)?;
        if batch.is_empty() {
            self.ack_after = 0;
        }
        for ack in batch {
            let request = MailboxRequest::Ack {
                capability: self.access.ack.clone(),
                sequence: ack.sequence,
                digest: ack.digest,
            };
            match self.transport.request(request).await {
                Ok(MailboxResponse::Acked) => {
                    messaging.confirm_ack(ack)?;
                    progress.acknowledged += 1;
                }
                Err(MailboxFailure::Server(ErrorCode::MailboxUnavailable)) => {
                    progress.deferred += 1
                }
                Err(error) => return Err(error.into()),
                Ok(_) => return Err(MailboxFailure::Protocol.into()),
            }
            self.ack_after = ack.sequence;
        }
        Ok(())
    }

    async fn upload(
        &mut self,
        messaging: &mut Messaging,
        contacts: &Contacts,
        peers: &[(Identity, mestor_contacts::Contact)],
        progress: &mut SyncProgress,
    ) -> Result<(), SyncError> {
        if peers.is_empty() {
            return Ok(());
        }
        let mut writes = 0;
        for _ in 0..peers.len() {
            let index = self.peer_offset % peers.len();
            self.peer_offset = (index + 1) % peers.len();
            let (peer, contact) = &peers[index];
            if contact.state != State::Accepted {
                continue;
            }
            let Some(capability) = contacts.submission_capability(peer.account())? else {
                continue;
            };
            let pending = [
                (Outbound::Receipt, messaging.pending_receipts(peer)?),
                (
                    Outbound::RecoveryStatus,
                    messaging.pending_recovery_queries(peer)?,
                ),
                (Outbound::Text, messaging.pending_sends(peer)?),
            ];
            for (kind, item) in pending
                .into_iter()
                .filter_map(|(kind, items)| items.into_iter().next().map(|item| (kind, item)))
            {
                self.upload_item(messaging, progress, kind, &capability, item)
                    .await?;
                writes += 1;
                if writes >= WRITES {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    async fn upload_item(
        &mut self,
        messaging: &mut Messaging,
        progress: &mut SyncProgress,
        kind: Outbound,
        capability: &Capability,
        item: PendingSend,
    ) -> Result<(), SyncError> {
        let request = MailboxRequest::Submit {
            capability: capability.clone(),
            submission: item.message,
            created_at: item.created_at,
            envelope: item.envelope,
        };
        match self.transport.request(request).await {
            Ok(MailboxResponse::Submitted(receipt)) => {
                match kind {
                    Outbound::Receipt => {
                        messaging.record_receipt_uploaded(item.message, &receipt)?
                    }
                    Outbound::RecoveryStatus => {
                        messaging.confirm_recovery_query(item.message, Some(&receipt))?
                    }
                    Outbound::Text => messaging.record_uploaded(item.message, &receipt)?,
                }
                progress.uploaded += 1;
            }
            Err(MailboxFailure::Server(
                ErrorCode::MailboxQuota | ErrorCode::MailboxUnavailable | ErrorCode::Busy,
            )) => {
                progress.deferred += 1;
            }
            Err(MailboxFailure::Server(ErrorCode::SubmissionExpired)) => {
                match kind {
                    Outbound::Receipt => messaging.reject_expired(item.message, true)?,
                    Outbound::RecoveryStatus => {
                        messaging.confirm_recovery_query(item.message, None)?
                    }
                    Outbound::Text => messaging.reject_expired(item.message, false)?,
                }
                progress.skipped += 1;
            }
            Err(error) => return Err(error.into()),
            Ok(_) => return Err(MailboxFailure::Protocol.into()),
        }
        Ok(())
    }
}
