#[path = "chat.rs"]
mod chat;
#[path = "handoff.rs"]
mod handoff;
#[path = "recovery.rs"]
mod recovery;
use super::exchange::{Failure, connect};
use crate::network_qa::{BUNDLE, check_creation_policy, revision};
pub(super) use chat::{ChatCommand, ChatView, delivery_label};
use mestor_authentication::{
    device_storage::{DeviceProtector, DeviceSlot, DeviceVault},
    opaque::{
        AuthError, ClientEnrollment, ClientLoginExchange, ClientSession, PasswordChange,
        RecoveredOwnership,
    },
};
use mestor_embedded_tor::{EmbeddedTor, OnionService, TorConfig};
use mestor_protocol::{
    account::{FlowId, Username},
    authentication::{
        AuthenticationRequest, AuthenticationResponse, DeviceReplacement, SessionAction,
        SessionScope,
    },
    captcha::{
        CaptchaRequest, CaptchaResponse, ChallengeImages, GrantToken, RegistrationScope, Turn,
    },
    directory::{
        DirectoryAction, DirectoryEntry, DirectoryResponse, DisplayName, MailboxProvider,
        OnionMailbox,
    },
    frame::{RequestMessage, ResponseMessage},
    registration::{RegistrationRequest, RegistrationResponse},
};
use mestor_service_channel::{ClientEndpoint, ServiceTrust};
use rusqlite::{Connection, OptionalExtension, params};
use std::{fmt::Write, path::Path};
use zeroize::Zeroizing;

pub enum Command {
    Retry,
    NewRegistration(bool),
    Solve(i32),
    Register(String, Zeroizing<String>, Zeroizing<String>),
    Login(String, Zeroizing<String>),
    Replace,
    HandoffOpen,
    HandoffExport(String, String),
    HandoffCancel,
    HandoffImport(String),
    HandoffDiscard,
    Cancel,
    Logout,
    Search(String),
    Refresh,
    Update(String, bool),
    Rename(String),
    Mailbox(String, String),
    ReadMailbox,
    ChangePassword(Zeroizing<String>, Zeroizing<String>),
    PrepareRecovery(Zeroizing<String>),
    ActivateRecovery,
    CloseRecoverySetup,
    ResetPassword(String, Zeroizing<String>, Zeroizing<String>),
    BackToLogin,
    Delete,
    Chat(ChatCommand),
}

pub enum View {
    Online,
    Registration(String, Option<ChallengeImages>),
    PuzzleSolved,
    Replace { offer: String, staged: bool },
    Handoff { frozen: bool, notice: &'static str },
    Welcome,
    SignedOut(&'static str),
    SignedIn(Profile),
    Profile(Profile),
    Found(DirectoryEntry),
    Mailbox(String, String),
    RecoveryPrepared(Zeroizing<String>),
    RecoverySetupClosed(&'static str),
    Chat(ChatView),
}

pub struct Profile {
    pub entry: DirectoryEntry,
    pub revision: u64,
    pub discoverable: bool,
}

struct SignedIn {
    session: ClientSession,
    slot: DeviceSlot,
    service: [u8; 64],
    device_key: [u8; 32],
}

struct Registration {
    scope: RegistrationScope,
    challenge: Option<FlowId>,
    grant: Option<GrantToken>,
}

pub struct AccountClient<P> {
    pub tor: EmbeddedTor,
    endpoint: ClientEndpoint,
    root: std::path::PathBuf,
    chat: Option<chat::Chat>,
    vault: DeviceVault<P>,
    slots: Connection,
    registration: Option<Registration>,
    recovery_setup: Option<recovery::RecoverySetup>,
    session: Option<SignedIn>,
    replacement: Option<DeviceReplacement>,
    replacement_owner: Option<RecoveredOwnership>,
    profile: Option<Profile>,
    found: Option<DirectoryEntry>,
}

impl<P: DeviceProtector> AccountClient<P> {
    pub async fn new(parent: &Path, protector: P) -> Result<Self, Failure> {
        let trust = ServiceTrust::from_json(BUNDLE).map_err(|_| Failure::Trust)?;
        let onion =
            OnionService::new(trust.hostname(), trust.port()).map_err(|_| Failure::Trust)?;
        let endpoint = ClientEndpoint::new(trust).map_err(|_| Failure::Trust)?;
        let state_directory = if cfg!(feature = "release-accounts") {
            "mestor-account-release"
        } else if cfg!(feature = "alpha-candidate") {
            "mestor-account-candidate"
        } else {
            "mestor-account-qa"
        };
        let root = parent
            .canonicalize()
            .map_err(|_| Failure::Local)?
            .join(state_directory);
        check_creation_policy().map_err(|_| Failure::Local)?;
        mestor_embedded_tor::prepare_storage_root(&root).map_err(|_| Failure::Local)?;
        revision::accept(&root.join("trust.sqlite"), endpoint.trust(), BUNDLE)
            .map_err(|_| Failure::Trust)?;
        let device = root.join("device");
        mestor_embedded_tor::prepare_storage_root(&device).map_err(|_| Failure::Local)?;
        let vault = DeviceVault::new(device, protector).map_err(|_| Failure::Local)?;
        let slots = Connection::open(root.join("slots.sqlite")).map_err(|_| Failure::Local)?;
        slots
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS slots (
            service BLOB NOT NULL, account BLOB NOT NULL, public_key BLOB NOT NULL,
            PRIMARY KEY (service, account)
        ) STRICT, WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS pending_resets (
            service BLOB NOT NULL, account BLOB NOT NULL, public_key BLOB NOT NULL,
            PRIMARY KEY (service, account)
        ) STRICT, WITHOUT ROWID;",
            )
            .map_err(|_| Failure::Local)?;
        let tor =
            EmbeddedTor::new(TorConfig::new(onion, root.clone()).map_err(|_| Failure::Local)?)
                .await
                .map_err(|_| Failure::Local)?;
        Ok(Self {
            tor,
            endpoint,
            root,
            chat: None,
            vault,
            slots,
            registration: None,
            recovery_setup: None,
            session: None,
            replacement: None,
            replacement_owner: None,
            profile: None,
            found: None,
        })
    }

    pub fn lock(&mut self) {
        self.chat = None;
        self.vault.lock();
        self.session = None;
        self.replacement = None;
        self.replacement_owner = None;
        self.profile = None;
        self.found = None;
        self.registration = None;
        self.recovery_setup = None;
    }

    pub async fn execute(&mut self, command: Command) -> Result<View, Failure> {
        match command {
            Command::Chat(command) => self.chat_command(command).await.map(View::Chat),
            Command::Retry => {
                let (mut exchange, _) = connect(&self.tor, &self.endpoint).await?;
                match exchange.send(RequestMessage::Ping { nonce: 1 }).await? {
                    ResponseMessage::Pong { nonce: 1 } => Ok(View::Online),
                    _ => Err(Failure::Protocol),
                }
            }
            Command::NewRegistration(visual) => self.start_registration(visual).await,
            Command::Solve(turn) => self.solve(turn).await,
            Command::Register(name, password, grant) => self.register(&name, &password, &grant).await,
            Command::Login(name, password) => {
                self.lock();
                self.vault.unlock();
                let result = self.sign_in(&name, &password).await;
                if result.is_err() {
                    self.lock();
                }
                result
            }
            Command::Replace => self.replace().await,
            Command::HandoffOpen => self.handoff_view(""),
            Command::HandoffExport(code, path) => self.export_handoff(&code, &path).await,
            Command::HandoffCancel => self.cancel_handoff().await,
            Command::HandoffImport(path) => self.import_handoff(&path).await,
            Command::HandoffDiscard => self.discard_handoff().await,
            Command::Cancel => {
                self.lock();
                Ok(View::Welcome)
            }
            Command::Logout => {
                let result = self.session_action(SessionAction::Logout).await;
                self.lock();
                match result {
                    Ok(AuthenticationResponse::LoggedOut) => Ok(View::SignedOut("Signed out.")),
                    _ => Ok(View::SignedOut("Signed out on this device.")),
                }
            }
            Command::Search(name) => {
                self.found = None;
                self.directory(DirectoryAction::Lookup(username(&name)?)).await
            }
            Command::Refresh => self.directory(DirectoryAction::Own).await,
            Command::Update(name, discoverable) => self.directory(DirectoryAction::Update {
                expected_revision: self.revision()?,
                display_name: DisplayName::new(&name).map_err(|_| Failure::Input("Use a display name of at most 128 UTF-8 bytes without control characters."))?,
                discoverable,
            }).await,
            Command::Rename(name) => self.directory(DirectoryAction::Rename {
                expected_revision: self.revision()?,
                username: username(&name)?,
            }).await,
            Command::Mailbox(host, port) => {
                let provider = if host.is_empty() && port.is_empty() {
                    MailboxProvider::BuiltIn
                } else {
                    let invalid = Failure::Input("Enter a lowercase v3 onion hostname and a port from 1 to 65535, or clear both fields.");
                    MailboxProvider::Onion(OnionMailbox::new(&host, port.parse().map_err(|_| invalid)?).map_err(|_| {
                        Failure::Input("Enter a lowercase v3 onion hostname and a port from 1 to 65535, or clear both fields.")
                    })?)
                };
                self.directory(DirectoryAction::SetMailbox { expected_revision: self.revision()?, provider }).await
            }
            Command::ChangePassword(current, next) => self.change_password(&current, &next).await,
            Command::PrepareRecovery(password) => self.prepare_recovery(&password).await,
            Command::ActivateRecovery => self.activate_recovery().await,
            Command::CloseRecoverySetup => {
                self.recovery_setup = None;
                Ok(View::RecoverySetupClosed(""))
            }
            Command::ResetPassword(account, code, password) => {
                self.lock();
                self.vault.unlock();
                let result = self.reset_password(&account, &code, &password).await;
                self.lock();
                result
            }
            Command::BackToLogin => {
                self.lock();
                Ok(View::SignedOut(""))
            }
            Command::ReadMailbox => self.directory(DirectoryAction::Mailbox).await,
            Command::Delete => self.directory(DirectoryAction::Delete { expected_revision: self.revision()? }).await,
        }
    }

    async fn start_registration(&mut self, visual: bool) -> Result<View, Failure> {
        let scope = RegistrationScope::new(flow()?, random()?).map_err(|_| Failure::Local)?;
        let (challenge, images) = if visual {
            let (mut exchange, _) = connect(&self.tor, &self.endpoint).await?;
            let reply = exchange
                .send(RequestMessage::Captcha(CaptchaRequest::Start(
                    scope.clone(),
                )))
                .await?;
            let ResponseMessage::Captcha(CaptchaResponse::Challenge(images)) = reply else {
                return Err(Failure::Protocol);
            };
            (Some(images.id), Some(images))
        } else {
            (None, None)
        };
        let code = format!(
            "{} {}",
            hex(scope.operation().as_bytes()),
            hex(&scope.commitment())
        );
        self.registration = Some(Registration {
            scope,
            challenge,
            grant: None,
        });
        Ok(View::Registration(code, images))
    }

    async fn solve(&mut self, turn: i32) -> Result<View, Failure> {
        let turn = u8::try_from(turn)
            .ok()
            .and_then(|turn| Turn::new(turn).ok())
            .ok_or(Failure::Protocol)?;
        let state = self.registration.as_mut().ok_or(Failure::Protocol)?;
        let challenge = state
            .challenge
            .ok_or(Failure::Input("Request a new rotation challenge."))?;
        let (mut exchange, _) = connect(&self.tor, &self.endpoint).await?;
        let reply = exchange
            .send(RequestMessage::Captcha(CaptchaRequest::Solve {
                scope: state.scope.clone(),
                challenge,
                turn,
            }))
            .await?;
        let ResponseMessage::Captcha(CaptchaResponse::Granted(grant)) = reply else {
            return Err(Failure::Protocol);
        };
        state.grant = Some(grant);
        state.challenge = None;
        Ok(View::PuzzleSolved)
    }

    async fn register(
        &mut self,
        name: &str,
        password: &str,
        grant_text: &str,
    ) -> Result<View, Failure> {
        let state = self
            .registration
            .as_ref()
            .ok_or(Failure::Input("Choose a registration verification method."))?;
        let grant = match &state.grant {
            Some(grant) => grant.clone(),
            None => GrantToken::new(
                unhex(grant_text)
                    .ok_or(Failure::Input("Enter the 64-character operator grant."))?,
            )
            .map_err(|_| Failure::Input("Enter the 64-character operator grant."))?,
        };
        let (mut exchange, binding) = connect(&self.tor, &self.endpoint).await?;
        let service: [u8; 64] = binding
            .service_identity()
            .try_into()
            .map_err(|_| Failure::Trust)?;
        let enrollment = ClientEnrollment::start(
            binding,
            state.scope.clone(),
            grant,
            username(name)?,
            password,
        )
        .map_err(auth_input)?;
        let reply = exchange
            .send(RequestMessage::Registration(RegistrationRequest::Begin(
                enrollment.request().clone(),
            )))
            .await?;
        let ResponseMessage::Registration(RegistrationResponse::Prepared(prepared)) = reply else {
            return Err(Failure::Protocol);
        };
        let prepared = enrollment.finish(prepared).map_err(auth_input)?;
        let finish = prepared.finish_request();
        self.vault.unlock();
        let local = prepared
            .persist_device(&mut self.vault)
            .map_err(|_| Failure::Local)
            .and_then(|_| self.save_slot(&service, finish.account, finish.device_key));
        self.vault.lock();
        local?;
        let reply = exchange
            .send(RequestMessage::Registration(RegistrationRequest::Finish(
                finish.clone(),
            )))
            .await;
        let reply = match reply {
            Err(Failure::Offline) => {
                let (mut receipt, binding) = connect(&self.tor, &self.endpoint).await?;
                let request = prepared.receipt(binding).map_err(|_| Failure::Trust)?;
                receipt
                    .send(RequestMessage::Registration(RegistrationRequest::Receipt(
                        request,
                    )))
                    .await?
            }
            result => result?,
        };
        match reply {
            ResponseMessage::Registration(RegistrationResponse::Committed(account))
                if account == finish.account =>
            {
                self.registration = None;
                Ok(View::SignedOut(
                    "Account created. Sign in with your password.",
                ))
            }
            _ => Err(Failure::Protocol),
        }
    }

    async fn login_exchange(
        &mut self,
        name: &str,
        password: &str,
        for_password_change: bool,
    ) -> Result<SignedIn, Failure> {
        let signed = self
            .login_candidate(name, password, for_password_change, true)
            .await?;
        let account = signed.session.account();
        if self.pending_reset_key(&signed.service, account)? == Some(signed.device_key) {
            if signed.session.scope() == SessionScope::Device {
                self.confirm_reset_slot(&signed.service, account, signed.device_key)?;
            } else if self.slot_key(&signed.service, account)?.is_some() {
                return self
                    .login_candidate(name, password, for_password_change, false)
                    .await;
            }
        }
        Ok(signed)
    }

    async fn login_candidate(
        &mut self,
        name: &str,
        password: &str,
        for_password_change: bool,
        prefer_reset: bool,
    ) -> Result<SignedIn, Failure> {
        let (mut exchange, binding) = connect(&self.tor, &self.endpoint).await?;
        let service: [u8; 64] = binding
            .service_identity()
            .try_into()
            .map_err(|_| Failure::Trust)?;
        let (login, request) = ClientLoginExchange::start(binding, username(name)?, password)
            .map_err(|_| Failure::Login)?;
        let challenge = exchange.auth(request).await?;
        let AuthenticationResponse::Challenge { account, .. } = challenge else {
            return Err(Failure::Protocol);
        };
        let pending = if prefer_reset {
            self.pending_reset_key(&service, account)?
        } else {
            None
        };
        let existing = pending.or(self.slot_key(&service, account)?);
        let new_seed = if existing.is_none() {
            Some(Zeroizing::new(random()?))
        } else {
            None
        };
        let (request, completion) = if let Some(public_key) = existing {
            let slot = DeviceSlot::new(service, account, public_key);
            if for_password_change {
                login.finish_password_change_with_device(challenge, &mut self.vault, &slot)
            } else {
                login.finish_recovery_with_device(challenge, &mut self.vault, &slot)
            }
        } else if let Some(seed) = &new_seed {
            login.finish_for_recovery(challenge, seed)
        } else {
            return Err(Failure::Local);
        }
        .map_err(|error| match error {
            AuthError::DeviceStorage(_) => Failure::Local,
            AuthError::Channel => Failure::Trust,
            _ => Failure::Login,
        })?;
        let AuthenticationRequest::Finish { device_key, .. } = &request else {
            return Err(Failure::Protocol);
        };
        let device_key = *device_key;
        let session = completion
            .accept(exchange.auth(request).await?)
            .map_err(|_| Failure::Login)?;
        let slot = DeviceSlot::new(service, session.account(), device_key);
        if let Some(seed) = new_seed {
            self.vault
                .persist(&slot, &seed)
                .map_err(|_| Failure::Local)?;
            self.save_slot(&service, session.account(), device_key)?;
        }
        Ok(SignedIn {
            session,
            slot,
            service,
            device_key,
        })
    }

    async fn sign_in(&mut self, name: &str, password: &str) -> Result<View, Failure> {
        let signed = self.login_exchange(name, password, false).await?;
        let scope = signed.session.scope();
        self.session = Some(signed);
        if scope == SessionScope::Recovery {
            let reply = self
                .session_action(SessionAction::ReplacementBackup)
                .await?;
            let signed = self.session.as_mut().ok_or(Failure::Protocol)?;
            let session = &mut signed.session;
            let ownership = session.open_backup(reply).map_err(|_| Failure::Backup)?;
            let change = ownership
                .authorize_replacement(session, flow()?)
                .map_err(|_| Failure::Backup)?;
            let storage = self
                .vault
                .messaging_storage_key(&signed.slot)
                .map_err(|_| Failure::Local)?;
            let key = mestor_messaging::Messaging::handoff_encryption_key(&storage)
                .map_err(|_| Failure::Local)?;
            let expires_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Failure::Local)?
                .as_secs()
                + 24 * 60 * 60;
            let offer = ownership
                .authorize_handoff(session, change.operation, key, expires_at)
                .map_err(|_| Failure::Backup)?;
            self.replacement = Some(change);
            self.replacement_owner = Some(ownership);
            let staged = mestor_messaging::Messaging::staged_handoff(&self.chat_slot_path()?)
                .map_err(|_| Failure::Local)?
                .is_some();
            Ok(View::Replace {
                offer: hex(&offer.encode()),
                staged,
            })
        } else {
            match self.directory(DirectoryAction::Own).await? {
                View::Profile(profile) => {
                    #[cfg(target_os = "android")]
                    self.resume_existing_chat().await;
                    Ok(View::SignedIn(profile))
                }
                _ => Err(Failure::Protocol),
            }
        }
    }

    async fn replace(&mut self) -> Result<View, Failure> {
        if mestor_messaging::Messaging::staged_handoff(&self.chat_slot_path()?)
            .map_err(|_| Failure::Local)?
            .is_some()
        {
            return Err(Failure::Input(
                "Finish the saved conversation transfer on this device.",
            ));
        }
        let signed = self.session.as_ref().ok_or(Failure::Login)?;
        let change = self.replacement.as_ref().ok_or(Failure::Backup)?.clone();
        let (mut exchange, binding) = connect(&self.tor, &self.endpoint).await?;
        let request = signed
            .session
            .replacement_request_with_device(binding, change, &mut self.vault, &signed.slot)
            .map_err(|_| Failure::Backup)?;
        match exchange.auth(request).await? {
            AuthenticationResponse::DeviceReplaced(_) => {
                self.lock();
                Ok(View::SignedOut(
                    "Device replaced. Sign in again to open the account.",
                ))
            }
            _ => Err(Failure::Protocol),
        }
    }

    async fn password_owner(
        &mut self,
        current: &str,
    ) -> Result<(SignedIn, RecoveredOwnership), Failure> {
        let name = self
            .profile
            .as_ref()
            .ok_or(Failure::Login)?
            .entry
            .username
            .as_str()
            .to_owned();
        let mut signed = self.login_exchange(&name, current, true).await?;
        let active = self.session.as_ref().ok_or(Failure::Login)?;
        if signed.session.scope() != SessionScope::Device
            || signed.session.account() != active.session.account()
            || signed.device_key != active.device_key
        {
            return Err(Failure::Login);
        }
        let (mut backup, binding) = connect(&self.tor, &self.endpoint).await?;
        let request = signed
            .session
            .request_with_device(
                binding,
                SessionAction::PasswordBackup,
                &mut self.vault,
                &signed.slot,
            )
            .map_err(|_| Failure::Local)?;
        let owner = signed
            .session
            .open_backup(backup.auth(request).await?)
            .map_err(|_| Failure::Backup)?;
        Ok((signed, owner))
    }

    async fn change_password(&mut self, current: &str, next: &str) -> Result<View, Failure> {
        let (signed, owner) = self.password_owner(current).await?;
        let (mut exchange, binding) = connect(&self.tor, &self.endpoint).await?;
        let (change, request) = PasswordChange::start_with_device(
            binding,
            &signed.session,
            owner,
            flow()?,
            next,
            &mut self.vault,
            &signed.slot,
        )
        .map_err(auth_input)?;
        let reply = exchange.auth(request).await?;
        let (change, request) = change
            .finish_with_device(&signed.session, reply, &mut self.vault, &signed.slot)
            .map_err(auth_input)?;
        let reply = match exchange.auth(request).await {
            Err(Failure::Offline) => {
                let (mut retry, binding) = connect(&self.tor, &self.endpoint).await?;
                let request = signed
                    .session
                    .password_commit_request_with_device(
                        binding,
                        change,
                        &mut self.vault,
                        &signed.slot,
                    )
                    .map_err(auth_input)?;
                retry.auth(request).await?
            }
            result => result?,
        };
        match reply {
            AuthenticationResponse::PasswordChanged(_) => {
                self.lock();
                Ok(View::SignedOut(
                    "Password changed. Sign in with the new password.",
                ))
            }
            _ => Err(Failure::Protocol),
        }
    }

    async fn session_action(
        &mut self,
        action: SessionAction,
    ) -> Result<AuthenticationResponse, Failure> {
        let signed = self.session.as_ref().ok_or(Failure::Login)?;
        let (mut exchange, binding) = connect(&self.tor, &self.endpoint).await?;
        let request = signed
            .session
            .request_with_device(binding, action, &mut self.vault, &signed.slot)
            .map_err(|_| Failure::Local)?;
        exchange.auth(request).await
    }

    async fn directory(&mut self, action: DirectoryAction) -> Result<View, Failure> {
        let mailbox_write = matches!(action, DirectoryAction::SetMailbox { .. });
        let signed = self.session.as_ref().ok_or(Failure::Login)?;
        let (mut exchange, binding) = connect(&self.tor, &self.endpoint).await?;
        let request = signed
            .session
            .directory_request_with_device(binding, action, &mut self.vault, &signed.slot)
            .map_err(|_| Failure::Local)?;
        let AuthenticationResponse::Directory(reply) = exchange.auth(request).await? else {
            return Err(Failure::Protocol);
        };
        match reply {
            DirectoryResponse::Own {
                entry,
                revision,
                discoverable,
            } => {
                self.profile = Some(Profile {
                    entry: entry.clone(),
                    revision,
                    discoverable,
                });
                Ok(View::Profile(Profile {
                    entry,
                    revision,
                    discoverable,
                }))
            }
            DirectoryResponse::Found(entry) => {
                self.found = Some(entry.clone());
                Ok(View::Found(entry))
            }
            DirectoryResponse::Mailbox { provider, revision } => {
                if mailbox_write && let Some(profile) = &mut self.profile {
                    profile.revision = revision;
                }
                let (host, port) = match provider {
                    MailboxProvider::BuiltIn => (String::new(), String::new()),
                    MailboxProvider::Onion(mailbox) => {
                        (mailbox.hostname().to_owned(), mailbox.port().to_string())
                    }
                };
                Ok(View::Mailbox(host, port))
            }
            DirectoryResponse::MessagingIdentity(_)
            | DirectoryResponse::HandoffPrepared { .. }
            | DirectoryResponse::HandoffCancelled
            | DirectoryResponse::HandoffActive => Err(Failure::Protocol),
            DirectoryResponse::Deleted => {
                let slot = signed.slot.clone();
                let account = signed.session.account();
                let _ = self.vault.remove_retired(&slot);
                let _ = self.slots.execute(
                    "DELETE FROM slots WHERE service = ?1 AND account = ?2",
                    params![signed.service, account.as_bytes()],
                );
                let _ = self.slots.execute(
                    "DELETE FROM pending_resets WHERE service = ?1 AND account = ?2",
                    params![signed.service, account.as_bytes()],
                );
                self.lock();
                Ok(View::SignedOut("Account deleted."))
            }
        }
    }

    fn revision(&self) -> Result<u64, Failure> {
        self.profile
            .as_ref()
            .map(|profile| profile.revision)
            .ok_or(Failure::Login)
    }

    fn save_slot(&self, service: &[u8; 64], account: FlowId, key: [u8; 32]) -> Result<(), Failure> {
        Self::write_slot(&self.slots, service, account, key)
    }

    fn slot_key(&self, service: &[u8; 64], account: FlowId) -> Result<Option<[u8; 32]>, Failure> {
        self.slots
            .query_row(
                "SELECT public_key FROM slots WHERE service = ?1 AND account = ?2",
                params![service, account.as_bytes()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| Failure::Local)
    }

    fn write_slot(
        slots: &Connection,
        service: &[u8; 64],
        account: FlowId,
        key: [u8; 32],
    ) -> Result<(), Failure> {
        slots
            .execute(
                "INSERT INTO slots (service, account, public_key) VALUES (?1, ?2, ?3)
            ON CONFLICT(service, account) DO UPDATE SET public_key = excluded.public_key",
                params![service, account.as_bytes(), key],
            )
            .map_err(|_| Failure::Local)?;
        Ok(())
    }
}

fn username(value: &str) -> Result<Username, Failure> {
    Username::new(value)
        .map_err(|_| Failure::Input("Use 3–32 lowercase letters, digits or underscores."))
}

fn auth_input(error: AuthError) -> Failure {
    match error {
        AuthError::PasswordPolicy => {
            Failure::Input("Use at least 12 characters and at most 1,024 UTF-8 bytes.")
        }
        AuthError::DeviceStorage(_) => Failure::Local,
        AuthError::Channel => Failure::Trust,
        _ => Failure::Protocol,
    }
}

fn random<const N: usize>() -> Result<[u8; N], Failure> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Failure::Local)?;
    Ok(bytes)
}

fn flow() -> Result<FlowId, Failure> {
    FlowId::new(random()?).map_err(|_| Failure::Local)
}

pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0; N];
    for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(bytes)
}
