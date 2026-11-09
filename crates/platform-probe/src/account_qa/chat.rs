use super::{AccountClient, Failure, View, connect, flow, hex, random};
use libsignal_protocol::{IdentityKeyPair, PrivateKey};
use mestor_authentication::{device_storage::DeviceProtector, opaque::RecoveredOwnership};
use mestor_contacts::{
    Action, Contact, Fingerprint, Identity, Invitation, InviteLink, PendingInvitation, State,
    Store as Contacts, contact_route,
};
use mestor_embedded_tor::{EmbeddedTor, TorMailboxConnector};
use mestor_messaging::{
    ChatLine, DeliveryStatus, InvitationSubmit, Messaging, RecoveryOutcome, RecoveryStatus,
    claimed_bundle,
    sync::{MailboxAccess, SyncError, Synchronizer},
};
use mestor_protocol::{
    account::FlowId,
    authentication::{SessionAction, SessionScope},
    contact::MessagingCertificate,
    directory::{DirectoryAction, DirectoryResponse},
    frame::{RequestMessage, ResponseMessage},
    mailbox::{Capability, MailboxRequest, MailboxResponse, ManageAction, Scope},
};
use mestor_service_channel::{
    ClientEndpoint, MailboxConnection, MailboxConnector, MailboxFailure, VerifiedChannel,
};
use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub enum ChatCommand {
    Open,
    OpenFound,
    Retry,
    Enable(Zeroizing<String>),
    Close,
    Select(String),
    Earlier,
    Latest,
    Send(Zeroizing<String>),
    Erase(String, bool),
    Resend(String),
    RequestRecoveryStatus,
    RecoveryPreference(bool),
    MarkRead(String),
    ReadReceipts(bool),
    Verify(String),
    Block,
    Remove,
    CheckDevice,
    MakeLink(Zeroizing<String>),
    ImportLink(Zeroizing<String>),
    Request,
    Decide(bool),
}

pub enum ChatView {
    Setup,
    Ready(ChatSnapshot),
    Closed,
}

pub struct ChatSnapshot {
    pub peers: Vec<(String, String)>,
    pub history: Vec<ChatLine>,
    pub title: String,
    pub fingerprint: String,
    pub verified: bool,
    pub selected: bool,
    pub writable: bool,
    pub read_receipts: bool,
    pub recovery_enabled: bool,
    pub recovery_candidates: Vec<FlowId>,
    pub replacement_device: bool,
    pub recovery_notice: &'static str,
    pub recovery_status: RecoveryStatus,
    pub can_page: bool,
    pub network: &'static str,
    pub share: Zeroizing<String>,
    pub introduced: bool,
    pub incoming: bool,
    pub reconnect_required: bool,
}

struct Connector {
    tor: EmbeddedTor,
    endpoint: ClientEndpoint,
}

impl MailboxConnector for Connector {
    type Stream = arti_client::DataStream;

    async fn connect(&self) -> Result<VerifiedChannel<Self::Stream>, MailboxFailure> {
        TorMailboxConnector {
            tor: &self.tor,
            endpoint: &self.endpoint,
        }
        .connect()
        .await
    }
}

pub(super) struct Chat {
    messages: Messaging,
    local: Identity,
    service: [u8; 64],
    contacts: Contacts,
    sync: Synchronizer<MailboxConnection<Connector>>,
    access: MailboxAccess,
    selected: Option<FlowId>,
    before: Option<u64>,
    ready: bool,
    prekeys_day: Option<u64>,
    failures: u32,
    network: &'static str,
    share: Zeroizing<String>,
    introduced: Option<FlowId>,
    recovery_notice: &'static str,
}

impl Chat {
    fn new(
        mut messages: Messaging,
        contacts: Contacts,
        local: Identity,
        service: [u8; 64],
        tor: EmbeddedTor,
        endpoint: ClientEndpoint,
    ) -> Result<Self, Failure> {
        let access = messages.mailbox_access().map_err(|_| Failure::Chat)?;
        Ok(Self {
            messages,
            contacts,
            local,
            service,
            sync: Synchronizer::new(
                MailboxConnection::new(Connector { tor, endpoint }),
                access.clone(),
            ),
            access,
            selected: None,
            before: None,
            ready: false,
            prekeys_day: None,
            failures: 0,
            network: "Chat is waiting for mailbox sync",
            share: Zeroizing::new(String::new()),
            introduced: None,
            recovery_notice: "",
        })
    }

    fn peer(&self) -> Result<(Identity, Contact), Failure> {
        let peer = self
            .selected
            .ok_or(Failure::Input("Choose a conversation."))?;
        let identity = self
            .contacts
            .peer_identity(peer)
            .map_err(local)?
            .ok_or(Failure::Chat)?;
        let contact = self
            .contacts
            .contact(peer)
            .map_err(local)?
            .ok_or(Failure::Chat)?;
        Ok((identity, contact))
    }

    fn snapshot(&self) -> Result<ChatView, Failure> {
        let peers = self
            .contacts
            .peers()
            .map_err(local)?
            .into_iter()
            .map(|(peer, contact)| {
                let name = contact_name(peer.account(), &contact);
                let status = match contact.state {
                    State::IncomingPending => "Incoming request",
                    State::OutgoingPending => "Outgoing request",
                    State::ReciprocalPending => "Requests crossed",
                    State::Accepted => "Contact",
                    State::Rejected if contact.reconnect_required => "Device changed · reconnect",
                    State::Rejected => "Declined",
                    State::Removed => "Removed",
                    State::Blocked => "Blocked",
                };
                (hex(peer.account().as_bytes()), format!("{name} · {status}"))
            })
            .collect();
        let mut view = ChatSnapshot {
            peers,
            history: Vec::new(),
            title: "Choose a conversation".into(),
            fingerprint: String::new(),
            verified: false,
            selected: self.selected.is_some(),
            writable: false,
            read_receipts: self.messages.read_receipts().map_err(local)?,
            recovery_enabled: self.messages.recovery_enabled().map_err(local)?,
            recovery_candidates: Vec::new(),
            replacement_device: self.local.generation() > 1,
            recovery_notice: self.recovery_notice,
            recovery_status: RecoveryStatus::Unrequested,
            can_page: false,
            network: self.network,
            share: self.share.clone(),
            introduced: self.introduced.is_some(),
            incoming: false,
            reconnect_required: false,
        };
        if self.selected.is_some() {
            let (peer, contact) = self.peer()?;
            view.title = contact_name(peer.account(), &contact);
            view.incoming = self
                .contacts
                .incoming_requests(unix_now()?)
                .map_err(local)?
                .iter()
                .any(|request| request.peer == peer.account());
            view.writable = contact.state == State::Accepted;
            view.reconnect_required = contact.reconnect_required;
            if view.replacement_device && view.writable {
                view.recovery_status = self
                    .messages
                    .recovery_status(peer.account(), unix_now()?)
                    .map_err(local)?;
            }
            view.verified = contact.verified;
            view.fingerprint = Fingerprint::new(&self.service, &self.local, &peer)
                .and_then(|fingerprint| fingerprint.display())
                .map_err(local)?;
            view.history = self
                .messages
                .history_page(peer.account(), self.before)
                .map_err(local)?;
            if view.writable && view.recovery_enabled {
                view.recovery_candidates = self
                    .messages
                    .recovery_candidates(peer.account(), self.before, unix_now()?)
                    .map_err(local)?;
            }
            view.can_page = view.history.len() == 30;
            view.history.reverse();
        }
        Ok(ChatView::Ready(view))
    }
}

fn contact_name(peer: FlowId, contact: &Contact) -> String {
    contact
        .username
        .as_ref()
        .map(|name| format!("@{}", name.as_str()))
        .unwrap_or_else(|| format!("Contact {}", hex(&peer.as_bytes()[..4])))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Decision {
    Accept,
    Reject,
    Confirm,
}

impl<P: DeviceProtector> AccountClient<P> {
    pub(super) fn chat_path(&self) -> Result<PathBuf, Failure> {
        let signed = self.session.as_ref().ok_or(Failure::Login)?;
        if signed.session.scope() != SessionScope::Device {
            return Err(Failure::Login);
        }
        self.chat_slot_path()
    }

    pub(super) fn chat_slot_path(&self) -> Result<PathBuf, Failure> {
        let signed = self.session.as_ref().ok_or(Failure::Login)?;
        Ok(self.root.join(format!(
            "chat-{}-{}.sqlite",
            hex(signed.session.account().as_bytes()),
            hex(&signed.device_key)
        )))
    }

    fn chat_view(&self) -> Result<ChatView, Failure> {
        let chat = self.chat.as_ref().ok_or(Failure::Chat)?;
        chat.snapshot()
    }

    async fn chat_owner(&mut self, password: &str) -> Result<RecoveredOwnership, Failure> {
        let name = self
            .profile
            .as_ref()
            .ok_or(Failure::Login)?
            .entry
            .username
            .as_str()
            .to_owned();
        let mut fresh = self.login_exchange(&name, password, true).await?;
        let current = self.session.as_ref().ok_or(Failure::Login)?;
        if fresh.session.scope() != SessionScope::Device
            || fresh.session.account() != current.session.account()
            || fresh.device_key != current.device_key
        {
            return Err(Failure::Login);
        }
        let (mut exchange, binding) = connect(&self.tor, &self.endpoint).await?;
        let request = fresh
            .session
            .request_with_device(
                binding,
                SessionAction::PasswordBackup,
                &mut self.vault,
                &fresh.slot,
            )
            .map_err(|_| Failure::Local)?;
        fresh
            .session
            .open_backup(exchange.auth(request).await?)
            .map_err(|_| Failure::Backup)
    }

    async fn open_chat(&mut self, password: Option<&str>) -> Result<ChatView, Failure> {
        if self.chat.is_some() {
            return self.chat_view();
        }
        let path = self.chat_path()?;
        if Messaging::frozen_handoff(&path).map_err(local)?.is_some() {
            return Err(Failure::Input(
                "Conversations are paused for transfer. Open Transfer conversations in account settings.",
            ));
        }
        let staged = Messaging::staged_handoff(&path).map_err(local)?;
        if let Some(staged) = staged {
            self.verify_installed_handoff(staged).await?;
        }
        let signed = self.session.as_ref().ok_or(Failure::Login)?;
        let (service, account, slot) = (
            signed.service,
            signed.session.account(),
            signed.slot.clone(),
        );
        let saved = Messaging::saved_identity(&path, &service, account).map_err(local)?;
        let (identity, provision) = if let Some(identity) = saved {
            (identity, None)
        } else {
            let Some(password) = password else {
                return Ok(ChatView::Setup);
            };
            let owner = self.chat_owner(password).await?;
            let seed = Zeroizing::new(random::<32>()?);
            let pair =
                IdentityKeyPair::try_from(PrivateKey::deserialize(seed.as_ref()).map_err(local)?)
                    .map_err(local)?;
            let public = pair.identity_key().serialize();
            let key = public.as_ref().try_into().map_err(local)?;
            let signature = owner
                .authorize_messaging_key(&key)
                .map_err(|_| Failure::Backup)?;
            let identity = Identity::verify(
                &service,
                account,
                owner.public_key().map_err(|_| Failure::Backup)?,
                owner.device_generation(),
                key,
                signature,
            )
            .map_err(local)?;
            (identity, Some(pair))
        };
        if let Some(profile) = &self.profile {
            identity.check_directory(&profile.entry).map_err(local)?;
        }
        let storage = self
            .vault
            .messaging_storage_key(&slot)
            .map_err(|_| Failure::Local)?;
        let storage = if staged.is_some() {
            Messaging::handoff_storage_key(&path, &service, &identity, &storage).map_err(local)?
        } else {
            storage
        };
        let contacts = Contacts::open(&path, service, account, &storage).map_err(local)?;
        let messages = Messaging::open(&path, service, identity.clone(), &storage, provision)
            .map_err(local)?;
        self.chat = Some(Chat::new(
            messages,
            contacts,
            identity,
            service,
            self.tor.clone(),
            self.endpoint.clone(),
        )?);
        self.chat_view()
    }

    async fn manage_chat(&mut self, action: ManageAction) -> Result<MailboxResponse, Failure> {
        let signed = self.session.as_ref().ok_or(Failure::Login)?;
        let (mut exchange, binding) = connect(&self.tor, &self.endpoint).await?;
        let request = signed
            .session
            .mailbox_request_with_device(binding, action, &mut self.vault, &signed.slot)
            .map_err(|_| Failure::Local)?;
        let ResponseMessage::Mailbox(reply) =
            exchange.send(RequestMessage::Mailbox(request)).await?
        else {
            return Err(Failure::Protocol);
        };
        if reply != MailboxResponse::Managed {
            return Err(Failure::Protocol);
        }
        Ok(reply)
    }

    async fn messaging_directory(
        &mut self,
        action: DirectoryAction,
    ) -> Result<MessagingCertificate, Failure> {
        let signed = self.session.as_ref().ok_or(Failure::Login)?;
        let (mut exchange, binding) = connect(&self.tor, &self.endpoint).await?;
        let request = signed
            .session
            .directory_request_with_device(binding, action, &mut self.vault, &signed.slot)
            .map_err(|_| Failure::Local)?;
        match exchange.auth(request).await? {
            mestor_protocol::authentication::AuthenticationResponse::Directory(
                DirectoryResponse::MessagingIdentity(certificate),
            ) => Ok(certificate),
            _ => Err(Failure::Protocol),
        }
    }

    async fn check_peer_device(&mut self) -> Result<(), Failure> {
        let chat = self.chat.as_ref().ok_or(Failure::Chat)?;
        let (prior, _) = chat.peer()?;
        let action = DirectoryAction::LookupMessaging {
            account: prior.account(),
            ownership_key: *prior.owner_key(),
        };
        let certificate = match self.messaging_directory(action).await {
            Err(Failure::Server(mestor_protocol::error::ErrorCode::DirectoryUnavailable)) => {
                return Err(Failure::Input(
                    "This contact has no current messaging certificate.",
                ));
            }
            reply => reply?,
        };
        let chat = self.chat.as_mut().ok_or(Failure::Chat)?;
        let replacement = Identity::from_certificate(&chat.service, certificate.as_bytes())
            .map_err(|_| Failure::Trust)?;
        let adopted = chat
            .messages
            .adopt_recovered_peer(&chat.contacts, prior.account(), &replacement, unix_now()?)
            .map_err(|error| {
                if error == mestor_messaging::Error::Identity {
                    Failure::Trust
                } else {
                    Failure::Chat
                }
            })?;
        if adopted {
            chat.network = "Verified device change · exchange new invitation links";
        } else {
            chat.network = "Contact is on the current verified device";
        }
        Ok(())
    }
    async fn ensure_chat_ready(&mut self, now: u64) -> Result<(), Failure> {
        let day = now / 86_400;
        let chat = self.chat.as_ref().ok_or(Failure::Chat)?;
        if !chat.ready {
            let actions = chat.access.install_actions();
            let certificate = MessagingCertificate::new(chat.local.certificate()).map_err(local)?;
            let View::Mailbox(host, port) = self.directory(DirectoryAction::Mailbox).await? else {
                return Err(Failure::Protocol);
            };
            if !host.is_empty() || !port.is_empty() {
                return Err(Failure::Input(
                    "Chat synchronization requires the built-in mailbox.",
                ));
            }
            for action in actions {
                self.manage_chat(action).await?;
            }
            let published = self
                .messaging_directory(DirectoryAction::PublishMessaging(certificate.clone()))
                .await?;
            if published != certificate {
                return Err(Failure::Trust);
            }
            self.chat.as_mut().ok_or(Failure::Chat)?.ready = true;
        }
        if self.chat.as_ref().ok_or(Failure::Chat)?.prekeys_day != Some(day) {
            for index in 1..=4 {
                let mut publication = [0; 16];
                publication[..4].copy_from_slice(b"CPK1");
                publication[4..12].copy_from_slice(&day.to_be_bytes());
                publication[15] = index;
                let id = FlowId::new(publication).map_err(local)?;
                let messages = &mut self.chat.as_mut().ok_or(Failure::Chat)?.messages;
                match messages.reserve_publication(id, now).await {
                    Ok(publication) => {
                        self.manage_chat(publication.action()).await?;
                    }
                    Err(mestor_messaging::Error::PrekeyUsed) => {}
                    Err(_) => return Err(Failure::Chat),
                }
            }
            self.chat.as_mut().ok_or(Failure::Chat)?.prekeys_day = Some(day);
        }
        Ok(())
    }

    #[cfg(target_os = "android")]
    pub(super) async fn resume_existing_chat(&mut self) {
        if self.chat_path().is_ok_and(|path| path.is_file()) {
            let _ = self.open_chat(None).await;
        }
    }

    #[cfg(target_os = "android")]
    pub(in crate::account_qa) fn deliver_notification(&self, post: impl FnOnce() -> bool) {
        let Some(chat) = &self.chat else { return };
        if let Ok(Some(checkpoint)) = chat.messages.pending_notification()
            && post()
        {
            let _ = chat.messages.handle_notification(checkpoint);
        }
    }

    pub(in crate::account_qa) fn chat_delay(&self) -> Option<Duration> {
        self.chat.as_ref().map(|chat| {
            if chat.failures == 0 {
                if cfg!(target_os = "android") && !chat.ready {
                    Duration::ZERO
                } else {
                    Duration::from_secs(3)
                }
            } else {
                Duration::from_secs(1 << (chat.failures - 1))
            }
        })
    }

    pub(in crate::account_qa) async fn chat_tick(&mut self) -> Option<ChatView> {
        self.chat.as_ref()?;
        let result = self.sync_chat().await;
        #[cfg(feature = "account-qualification")]
        if let Err(error) = &result
            && let Ok(path) = self.chat_path()
        {
            let _ = std::fs::write(
                path.with_file_name("r2-chat-error.txt"),
                format!("{error:?}"),
            );
        }
        let chat = self.chat.as_mut()?;
        if result.is_ok() {
            chat.failures = 0;
            chat.network = "Tor connected · mailbox synchronized";
        } else {
            chat.failures = (chat.failures + 1).min(6);
            chat.network = match result {
                Err(Failure::Trust) => "Mailbox service verification failed",
                Err(Failure::Input(_)) => "Chat needs the built-in mailbox",
                _ => "Mailbox unavailable · committed work will retry",
            };
        }
        self.chat_view().ok()
    }

    async fn sync_chat(&mut self) -> Result<(), Failure> {
        let now = unix_now()?;
        self.ensure_chat_ready(now).await?;
        let fences = self
            .chat
            .as_ref()
            .ok_or(Failure::Chat)?
            .contacts
            .pending_fences()
            .map_err(local)?;
        for (peer, action) in fences.into_iter().take(4) {
            let receipt = self.manage_chat(action).await?;
            self.chat
                .as_ref()
                .ok_or(Failure::Chat)?
                .contacts
                .confirm_fence(peer, &receipt)
                .map_err(local)?;
        }
        let chat = self.chat.as_mut().ok_or(Failure::Chat)?;
        let text = chat
            .sync
            .cycle(&mut chat.messages, &chat.contacts, now)
            .await
            .map_err(sync_error)?;
        let invitations = chat
            .sync
            .cycle_invitations(&mut chat.messages, &chat.contacts, now)
            .await
            .map_err(sync_error)?;
        let confirms = chat.contacts.confirmations(now).map_err(local)?;
        for request in confirms.into_iter().take(2) {
            self.respond(request, Decision::Confirm, now).await?;
        }
        if text.deferred + invitations.deferred > 0 {
            return Err(Failure::Offline);
        }
        Ok(())
    }

    async fn make_link(&mut self, password: &str) -> Result<(), Failure> {
        let owner = self.chat_owner(password).await?;
        let now = unix_now()?;
        self.ensure_chat_ready(now).await?;
        let chat = self.chat.as_ref().ok_or(Failure::Chat)?;
        let identity = chat.local.clone();
        let service = chat.service;
        if owner.public_key().map_err(|_| Failure::Backup)? != *identity.owner_key()
            || owner.device_generation() < identity.generation()
        {
            return Err(Failure::Trust);
        }
        let route = flow()?;
        let capability = Capability::new(random()?).map_err(local)?;
        let expires_at = now + mestor_protocol::mailbox::RETRY_SECONDS;
        let key = identity.messaging_key().serialize();
        let signature = owner
            .authorize_invitation_link_at_generation(
                identity.generation(),
                key.as_ref().try_into().map_err(local)?,
                route,
                &capability,
                expires_at,
            )
            .map_err(|_| Failure::Backup)?;
        let link = InviteLink::new(
            &service,
            identity,
            route,
            capability.clone(),
            expires_at,
            signature,
            now,
        )
        .map_err(local)?;
        self.manage_chat(ManageAction::Install {
            scope: Scope::Invitation(route),
            digest: capability.digest(),
        })
        .await?;
        let encoded = link.encode();
        #[cfg(feature = "account-qualification")]
        {
            // QA-only export for the traffic rehearsal. The marker is created by
            // the instrumentation inside the app-private root; release builds and
            // normal debug runs never write the bearer link to disk.
            let root = self
                .chat_path()?
                .parent()
                .ok_or(Failure::Local)?
                .to_path_buf();
            if root.join("r2-export-invitation").is_file() {
                std::fs::write(root.join("r2-invitation-link"), encoded.as_bytes())
                    .map_err(|_| Failure::Local)?;
            }
        }
        self.chat.as_mut().ok_or(Failure::Chat)?.share = Zeroizing::new(encoded);
        Ok(())
    }

    async fn send_request(&mut self) -> Result<(), Failure> {
        let now = unix_now()?;
        self.ensure_chat_ready(now).await?;
        let chat = self.chat.as_mut().ok_or(Failure::Chat)?;
        let target = chat
            .introduced
            .ok_or(Failure::Input("Save your contact’s invitation link first."))?;
        let link = chat
            .messages
            .introduction(target, now)
            .map_err(local)?
            .ok_or(Failure::Input(
                "Ask your contact for a current invitation link.",
            ))?;
        if chat
            .contacts
            .contact(target)
            .map_err(local)?
            .is_some_and(|contact| {
                !matches!(contact.state, State::IncomingPending | State::Rejected)
            })
        {
            return Err(Failure::Input(
                "This contact already has a request or a conversation.",
            ));
        }
        let peer = link.identity().clone();
        let claim = chat
            .messages
            .prepare_invitation_claim(&chat.contacts, &peer, flow()?)
            .await
            .map_err(local)?;
        if let Some(claim) = claim {
            let mut transport = MailboxConnection::new(Connector {
                tor: self.tor.clone(),
                endpoint: self.endpoint.clone(),
            });
            let MailboxResponse::ClaimedPrekey(public) = transport
                .request(MailboxRequest::ClaimPrekey {
                    capability: link.capability().clone(),
                    claim,
                })
                .await
                .map_err(transport_error)?
            else {
                return Err(Failure::Protocol);
            };
            let bundle = claimed_bundle(&public, &peer).map_err(local)?;
            chat.messages
                .initiate_invitation(&chat.contacts, &peer, &bundle, now)
                .await
                .map_err(local)?;
        }
        let (request, expires_at) = chat
            .messages
            .invitation_draft(target, flow()?, link.expires_at(), now)
            .map_err(local)?;
        let reply = chat
            .messages
            .invitation_capability(target, request, 1)
            .map_err(local)?;
        let invite = Invitation {
            request,
            sender: chat.local.account(),
            recipient: target,
            expires_at,
            action: Action::Request(reply.clone()),
        };
        let route = contact_route(&chat.service, chat.local.account(), target).map_err(local)?;
        let managed = self
            .manage_chat(ManageAction::Install {
                scope: Scope::Invitation(route),
                digest: reply.digest(),
            })
            .await?;
        let chat = self.chat.as_mut().ok_or(Failure::Chat)?;
        chat.messages
            .queue_invitation(
                &chat.contacts,
                &peer,
                &invite,
                InvitationSubmit {
                    submission: flow()?,
                    capability: link.capability(),
                    now,
                    managed: Some(&managed),
                },
            )
            .await
            .map_err(local)?;
        chat.selected = Some(target);
        chat.before = None;
        chat.introduced = None;
        Ok(())
    }

    async fn respond(
        &mut self,
        request: PendingInvitation,
        decision: Decision,
        now: u64,
    ) -> Result<(), Failure> {
        let chat = self.chat.as_mut().ok_or(Failure::Chat)?;
        let peer = chat
            .contacts
            .peer_identity(request.peer)
            .map_err(local)?
            .ok_or(Failure::Chat)?;
        let capability = if decision == Decision::Confirm {
            chat.messages
                .introduction(request.peer, now)
                .map_err(local)?
                .map(|link| link.capability().clone())
        } else {
            chat.contacts
                .reply_capability(request.peer, request.request, now)
                .map_err(local)?
        }
        .ok_or(Failure::Input("This request’s reply grant is unavailable."))?;
        let action = match decision {
            Decision::Accept => Action::Accept(
                chat.messages
                    .invitation_capability(request.peer, request.request, 2)
                    .map_err(local)?,
            ),
            Decision::Confirm => Action::Confirm(
                chat.messages
                    .invitation_capability(request.peer, request.request, 3)
                    .map_err(local)?,
            ),
            Decision::Reject => Action::Reject,
        };
        let invite = Invitation {
            request: request.request,
            sender: chat.local.account(),
            recipient: request.peer,
            expires_at: request.expires_at,
            action,
        };
        let managed = if decision == Decision::Reject {
            None
        } else {
            let grant = chat
                .contacts
                .grant_action(&peer, &invite, now)
                .map_err(local)?;
            Some(self.manage_chat(grant).await?)
        };
        let chat = self.chat.as_mut().ok_or(Failure::Chat)?;
        chat.messages
            .queue_invitation(
                &chat.contacts,
                &peer,
                &invite,
                InvitationSubmit {
                    submission: flow()?,
                    capability: &capability,
                    now,
                    managed: managed.as_ref(),
                },
            )
            .await
            .map_err(local)?;
        Ok(())
    }
    async fn chat_send(&mut self, text: &str) -> Result<(), Failure> {
        if text.trim().is_empty() || text.len() > mestor_messaging::MAX_TEXT_BYTES {
            return Err(Failure::Input("Write a message up to 16 KiB."));
        }
        let now = unix_now()?;
        let (peer, _) = self.chat.as_ref().ok_or(Failure::Chat)?.peer()?;
        self.ensure_peer_session(&peer, now).await?;
        let chat = self.chat.as_mut().ok_or(Failure::Chat)?;
        chat.messages
            .queue_text(&peer, flow()?, text, now)
            .await
            .map_err(local)?;
        chat.before = None;
        chat.recovery_notice = "";
        Ok(())
    }

    async fn resend_recovered_text(&mut self, message: FlowId) -> Result<(), Failure> {
        let now = unix_now()?;
        let (peer, _) = self.chat.as_ref().ok_or(Failure::Chat)?.peer()?;
        self.ensure_peer_session(&peer, now).await?;
        let chat = self.chat.as_mut().ok_or(Failure::Chat)?;
        chat.recovery_notice = match chat
            .messages
            .resend_after_recovery(&peer, message, flow()?, now)
            .await
            .map_err(local)?
        {
            RecoveryOutcome::Queued(_) => "Resend scheduled for this contact’s replacement device.",
            RecoveryOutcome::AlreadyQueued(_) => "A resend was already scheduled for this device.",
            RecoveryOutcome::HistoryUnavailable => "A retained copy is unavailable for resend.",
            RecoveryOutcome::Expired => "The original message’s retry period has expired.",
            RecoveryOutcome::Disabled => "Resending retained messages is disabled.",
        };
        Ok(())
    }

    async fn request_recovery_status(&mut self) -> Result<(), Failure> {
        let now = unix_now()?;
        let (peer, _) = self.chat.as_ref().ok_or(Failure::Chat)?.peer()?;
        self.ensure_peer_session(&peer, now).await?;
        self.chat
            .as_mut()
            .ok_or(Failure::Chat)?
            .messages
            .request_recovery_status(&peer, flow()?, now)
            .await
            .map_err(local)?;
        Ok(())
    }

    async fn ensure_peer_session(&mut self, peer: &Identity, now: u64) -> Result<(), Failure> {
        let chat = self.chat.as_mut().ok_or(Failure::Chat)?;
        if let Some(claim) = chat
            .messages
            .prepare_claim(peer, flow()?)
            .await
            .map_err(local)?
        {
            let capability = chat
                .contacts
                .submission_capability(peer.account())
                .map_err(local)?
                .ok_or(Failure::Input(
                    "This contact has not granted message submission.",
                ))?;
            let mut transport = MailboxConnection::new(Connector {
                tor: self.tor.clone(),
                endpoint: self.endpoint.clone(),
            });
            let MailboxResponse::ClaimedPrekey(public) = transport
                .request(MailboxRequest::ClaimPrekey { capability, claim })
                .await
                .map_err(transport_error)?
            else {
                return Err(Failure::Protocol);
            };
            let bundle = claimed_bundle(&public, peer).map_err(local)?;
            chat.messages
                .initiate(peer, &bundle, now)
                .await
                .map_err(local)?;
        }
        Ok(())
    }

    pub(super) async fn chat_command(&mut self, command: ChatCommand) -> Result<ChatView, Failure> {
        match command {
            ChatCommand::Open => return self.open_chat(None).await,
            ChatCommand::OpenFound => {
                let entry = self.found.clone().ok_or(Failure::Chat)?;
                let view = self.open_chat(None).await?;
                if let Some(chat) = self.chat.as_mut()
                    && let Some(peer) = chat.contacts.peer_identity(entry.account).map_err(local)?
                {
                    chat.contacts
                        .refresh_directory(&peer, &entry)
                        .map_err(|_| Failure::Trust)?;
                    chat.selected = Some(entry.account);
                    chat.before = None;
                    return self.chat_view();
                }
                return Ok(view);
            }
            ChatCommand::Retry => return self.chat_tick().await.ok_or(Failure::Chat),
            ChatCommand::Enable(password) => return self.open_chat(Some(&password)).await,
            ChatCommand::Close => {
                #[cfg(windows)]
                {
                    self.chat = None;
                }
                #[cfg(target_os = "android")]
                if let Some(chat) = self.chat.as_mut() {
                    chat.selected = None;
                    chat.before = None;
                    chat.share.clear();
                    chat.introduced = None;
                    chat.recovery_notice = "";
                }
                return Ok(ChatView::Closed);
            }
            ChatCommand::Send(text) => self.chat_send(&text).await?,
            ChatCommand::Resend(message) => self.resend_recovered_text(parse_id(&message)?).await?,
            ChatCommand::RequestRecoveryStatus => self.request_recovery_status().await?,
            ChatCommand::MakeLink(password) => self.make_link(&password).await?,
            ChatCommand::Request => self.send_request().await?,
            ChatCommand::CheckDevice => self.check_peer_device().await?,
            ChatCommand::Decide(accepted) => {
                let chat = self.chat.as_ref().ok_or(Failure::Chat)?;
                let peer = chat.selected.ok_or(Failure::Chat)?;
                let now = unix_now()?;
                let request = chat
                    .contacts
                    .incoming_requests(now)
                    .map_err(local)?
                    .into_iter()
                    .find(|request| request.peer == peer)
                    .ok_or(Failure::Input("This request is no longer pending."))?;
                self.respond(
                    request,
                    if accepted {
                        Decision::Accept
                    } else {
                        Decision::Reject
                    },
                    now,
                )
                .await?;
            }
            command => {
                let chat = self.chat.as_mut().ok_or(Failure::Chat)?;
                match command {
                    ChatCommand::Select(id) => {
                        let id = parse_id(&id)?;
                        chat.contacts
                            .peer_identity(id)
                            .map_err(local)?
                            .ok_or(Failure::Chat)?;
                        chat.selected = Some(id);
                        chat.recovery_notice = "";
                        chat.before = None;
                    }
                    ChatCommand::Latest => chat.before = None,
                    ChatCommand::Earlier => {
                        let (peer, _) = chat.peer()?;
                        if let Some(line) = chat
                            .messages
                            .history_page(peer.account(), chat.before)
                            .map_err(local)?
                            .last()
                        {
                            chat.before = Some(line.ordinal);
                        }
                    }
                    ChatCommand::Erase(message, outgoing) => {
                        let (peer, _) = chat.peer()?;
                        chat.messages
                            .erase_text(peer.account(), parse_id(&message)?, outgoing)
                            .map_err(local)?;
                    }
                    ChatCommand::MarkRead(message) => {
                        let (peer, _) = chat.peer()?;
                        chat.messages
                            .mark_read(&peer, parse_id(&message)?, unix_now()?)
                            .await
                            .map_err(local)?;
                    }
                    ChatCommand::RecoveryPreference(enabled) => {
                        chat.messages.set_recovery_enabled(enabled).map_err(local)?;
                        chat.recovery_notice = "";
                    }
                    ChatCommand::ReadReceipts(enabled) => {
                        chat.messages.set_read_receipts(enabled).map_err(local)?
                    }
                    ChatCommand::Verify(digits) => {
                        let (peer, _) = chat.peer()?;
                        if !chat
                            .contacts
                            .verify_fingerprint(&chat.local, &peer, &digits)
                            .map_err(local)?
                        {
                            return Err(Failure::Input(
                                "The fingerprint differs from your contact’s.",
                            ));
                        }
                    }
                    ChatCommand::ImportLink(link) => {
                        let peer = chat
                            .messages
                            .remember_introduction(&chat.contacts, link.trim(), unix_now()?)
                            .map_err(local)?;
                        chat.introduced = Some(peer.account());
                    }
                    ChatCommand::Remove => {
                        let (peer, _) = chat.peer()?;
                        let now = unix_now()?;
                        let capability = chat
                            .contacts
                            .submission_capability(peer.account())
                            .map_err(local)?
                            .ok_or(Failure::Input(
                                "This contact has not granted message submission.",
                            ))?;
                        let invite = Invitation {
                            request: flow()?,
                            sender: chat.local.account(),
                            recipient: peer.account(),
                            expires_at: now + mestor_protocol::mailbox::RETRY_SECONDS,
                            action: Action::Remove,
                        };
                        chat.messages
                            .queue_invitation(
                                &chat.contacts,
                                &peer,
                                &invite,
                                InvitationSubmit {
                                    submission: flow()?,
                                    capability: &capability,
                                    now,
                                    managed: None,
                                },
                            )
                            .await
                            .map_err(local)?;
                    }
                    ChatCommand::Block => {
                        let (peer, _) = chat.peer()?;
                        chat.contacts.block(&peer).map_err(local)?;
                    }
                    _ => unreachable!(),
                }
            }
        }
        self.chat_view()
    }
}

pub fn delivery_label(status: DeliveryStatus) -> &'static str {
    match status {
        DeliveryStatus::Sending => "Sending",
        DeliveryStatus::Queued => "Queued",
        DeliveryStatus::Delivered => "Delivered",
        DeliveryStatus::Read => "Read",
        DeliveryStatus::Expired => "Expired",
    }
}

fn parse_id(value: &str) -> Result<FlowId, Failure> {
    if value.len() != 32 || !value.is_ascii() {
        return Err(Failure::Chat);
    }
    let mut id = [0; 16];
    for (index, slot) in id.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(local)?;
    }
    FlowId::new(id).map_err(local)
}

fn unix_now() -> Result<u64, Failure> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(local)?
        .as_secs())
}

fn local<T>(_: T) -> Failure {
    Failure::Chat
}

fn transport_error(error: MailboxFailure) -> Failure {
    match error {
        MailboxFailure::Offline => Failure::Offline,
        MailboxFailure::Trust => Failure::Trust,
        MailboxFailure::Protocol => Failure::Protocol,
        MailboxFailure::Server(code) => Failure::Server(code),
    }
}

fn sync_error(error: SyncError) -> Failure {
    match error {
        SyncError::Store(_) => Failure::Chat,
        SyncError::Transport(error) => transport_error(error),
    }
}
