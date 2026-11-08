use super::{AuthError, QualificationSetup, Suite, identifiers, ksf, rng};
#[cfg(feature = "device-storage")]
use crate::device_storage::{DeviceProtector, DeviceSlot, DeviceVault};
use mestor_protocol::{
    account::{FlowId, OpaqueMessage, Username},
    authentication::{
        AuthenticationRequest, AuthenticationResponse, DeviceReplacement, SessionAction,
        SessionScope, SessionToken, login_proof_message, session_proof_message,
    },
    contact::{MESSAGING_KEY_BYTES, invitation_link_proof, messaging_key_proof},
    directory::{DirectoryAction, DirectoryRequest},
    mailbox::{Capability, MailboxRequest, ManageAction},
};
use mestor_service_channel::BoundContext;
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, ServerLogin, ServerLoginParameters, ServerRegistration,
};
use ring::{
    hmac,
    signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};
use zeroize::{Zeroize, Zeroizing};
mod password;
mod recovery;
pub use password::PasswordChange;
pub use recovery::{RecoveryKey, ResetPassword, ResetReceipt, ResetStart};

pub struct PendingLogin {
    state: ServerLogin<Suite>,
    binding: BoundContext,
    account: FlowId,
    real: bool,
}

impl QualificationSetup {
    pub fn login(
        &self,
        binding: BoundContext,
        name: &Username,
        request: &OpaqueMessage,
        credential: Option<(FlowId, &[u8])>,
    ) -> Result<(AuthenticationResponse, PendingLogin), AuthError> {
        binding
            .verify_server_key(&self.public_key())
            .map_err(|_| AuthError::Channel)?;
        let mut mac = hmac::Context::with_key(&self.1);
        mac.update(b"Mestor/dummy-account/v1\0");
        mac.update(name.as_str().as_bytes());
        let mut dummy_id = [0; 16];
        dummy_id.copy_from_slice(&mac.sign().as_ref()[..16]);
        if dummy_id == [0; 16] {
            dummy_id[0] = 1;
        }
        let dummy_id = FlowId::new(dummy_id).map_err(|_| AuthError::Opaque)?;
        let real = credential.is_some();
        let (account, record) = match credential {
            Some((id, record)) => (
                id,
                Some(ServerRegistration::deserialize(record).map_err(|_| AuthError::Opaque)?),
            ),
            None => (dummy_id, None),
        };
        let response = ServerLogin::start(
            &mut rng()?,
            &self.0,
            record,
            CredentialRequest::deserialize(request.as_bytes()).map_err(|_| AuthError::Opaque)?,
            account.as_bytes(),
            parameters(&binding, &account),
        )
        .map_err(|_| AuthError::Opaque)?;
        let opaque = OpaqueMessage::new(response.message.serialize().as_slice())
            .map_err(|_| AuthError::Opaque)?;
        Ok((
            AuthenticationResponse::Challenge { account, opaque },
            PendingLogin {
                state: response.state,
                binding,
                account,
                real,
            },
        ))
    }
}

fn parameters<'a>(binding: &'a BoundContext, account: &'a FlowId) -> ServerLoginParameters<'a, 'a> {
    ServerLoginParameters {
        context: Some(binding.as_bytes()),
        identifiers: identifiers(account),
    }
}

impl PendingLogin {
    pub fn finish(
        self,
        opaque: &OpaqueMessage,
        key: &[u8; 32],
        proof: &[u8; 64],
    ) -> Result<FlowId, AuthError> {
        let finalization = CredentialFinalization::deserialize(opaque.as_bytes())
            .map_err(|_| AuthError::Opaque)?;
        let mut result = self
            .state
            .finish(finalization, parameters(&self.binding, &self.account))
            .map_err(|_| AuthError::Opaque)?;
        result.session_key.zeroize();
        verify_device(
            key,
            &login_proof_message(self.binding.as_bytes(), opaque),
            proof,
        )?;
        if !self.real {
            return Err(AuthError::Opaque);
        }
        Ok(self.account)
    }
}

pub struct ClientLoginExchange {
    binding: BoundContext,
    password: Zeroizing<Vec<u8>>,
    state: ClientLogin<Suite>,
}

impl ClientLoginExchange {
    #[cfg(feature = "device-storage")]
    pub fn finish_with_device<P: DeviceProtector>(
        self,
        challenge: AuthenticationResponse,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<(AuthenticationRequest, LoginCompletion), AuthError> {
        self.finish_from_vault(challenge, vault, slot, None)
    }

    #[cfg(feature = "device-storage")]
    pub fn finish_recovery_with_device<P: DeviceProtector>(
        self,
        challenge: AuthenticationResponse,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<(AuthenticationRequest, LoginCompletion), AuthError> {
        self.finish_from_vault(challenge, vault, slot, Some(SessionScope::Recovery))
    }

    #[cfg(feature = "device-storage")]
    pub fn finish_password_change_with_device<P: DeviceProtector>(
        self,
        challenge: AuthenticationResponse,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<(AuthenticationRequest, LoginCompletion), AuthError> {
        self.finish_from_vault(challenge, vault, slot, Some(SessionScope::Device))
    }

    #[cfg(feature = "device-storage")]
    fn finish_from_vault<P: DeviceProtector>(
        self,
        challenge: AuthenticationResponse,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
        retain_export: Option<SessionScope>,
    ) -> Result<(AuthenticationRequest, LoginCompletion), AuthError> {
        let AuthenticationResponse::Challenge { account, .. } = &challenge else {
            return Err(AuthError::Opaque);
        };
        if !slot.matches(self.binding.service_identity(), *account) {
            return Err(AuthError::Identity);
        }
        self.finish_signing(challenge, retain_export, || {
            vault.load(slot).map_err(AuthError::DeviceStorage)
        })
    }

    pub fn start(
        binding: BoundContext,
        username: Username,
        password: &str,
    ) -> Result<(Self, AuthenticationRequest), AuthError> {
        if password.is_empty() || password.len() > super::MAX_PASSWORD_BYTES {
            return Err(AuthError::PasswordPolicy);
        }
        let password = Zeroizing::new(password.as_bytes().to_vec());
        let start = ClientLogin::start(&mut rng()?, &password).map_err(|_| AuthError::Opaque)?;
        let opaque = OpaqueMessage::new(start.message.serialize().as_slice())
            .map_err(|_| AuthError::Opaque)?;
        Ok((
            Self {
                binding,
                password,
                state: start.state,
            },
            AuthenticationRequest::Begin { username, opaque },
        ))
    }

    pub fn finish(
        self,
        challenge: AuthenticationResponse,
        device_seed: &[u8; 32],
    ) -> Result<(AuthenticationRequest, LoginCompletion), AuthError> {
        self.finish_signing(challenge, None, || Ok(device_seed))
    }

    /// Explicitly retain the export key for one recovery backup decryption.
    pub fn finish_for_recovery(
        self,
        challenge: AuthenticationResponse,
        device_seed: &[u8; 32],
    ) -> Result<(AuthenticationRequest, LoginCompletion), AuthError> {
        self.finish_signing(challenge, Some(SessionScope::Recovery), || Ok(device_seed))
    }

    pub fn finish_for_password_change(
        self,
        challenge: AuthenticationResponse,
        device_seed: &[u8; 32],
    ) -> Result<(AuthenticationRequest, LoginCompletion), AuthError> {
        self.finish_signing(challenge, Some(SessionScope::Device), || Ok(device_seed))
    }

    fn finish_signing<S: AsRef<[u8]>>(
        self,
        challenge: AuthenticationResponse,
        retain_export: Option<SessionScope>,
        seed: impl FnOnce() -> Result<S, AuthError>,
    ) -> Result<(AuthenticationRequest, LoginCompletion), AuthError> {
        let AuthenticationResponse::Challenge { account, opaque } = challenge else {
            return Err(AuthError::Opaque);
        };
        let response =
            CredentialResponse::deserialize(opaque.as_bytes()).map_err(|_| AuthError::Opaque)?;
        let mut result = self
            .state
            .finish(
                &mut rng()?,
                &self.password,
                response,
                ClientLoginFinishParameters::new(
                    Some(self.binding.as_bytes()),
                    identifiers(&account),
                    Some(&ksf()?),
                ),
            )
            .map_err(|_| AuthError::Opaque)?;
        let export = retain_export.map(|scope| {
            let mut key = Zeroizing::new([0; 64]);
            key.copy_from_slice(&result.export_key);
            (scope, key)
        });
        result.export_key.zeroize();
        result.session_key.zeroize();
        let pin: [u8; 32] = result.server_s_pk.serialize().into();
        self.binding
            .verify_server_key(&pin)
            .map_err(|_| AuthError::Channel)?;
        let opaque = OpaqueMessage::new(result.message.serialize().as_slice())
            .map_err(|_| AuthError::Opaque)?;
        let key = Ed25519KeyPair::from_seed_unchecked(seed()?.as_ref())
            .map_err(|_| AuthError::Identity)?;
        let device_key = key
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| AuthError::Identity)?;
        let proof = sign(&key, &login_proof_message(self.binding.as_bytes(), &opaque))?;
        let finish = AuthenticationRequest::Finish {
            opaque,
            device_key,
            proof,
        };
        let service = self
            .binding
            .service_identity()
            .try_into()
            .map_err(|_| AuthError::Channel)?;
        Ok((
            finish,
            LoginCompletion {
                service,
                pin,
                account,
                device_key,
                export,
            },
        ))
    }
}

pub struct LoginCompletion {
    service: [u8; 64],
    pin: [u8; 32],
    account: FlowId,
    device_key: [u8; 32],
    export: Option<(SessionScope, Zeroizing<[u8; 64]>)>,
}

impl LoginCompletion {
    /// Accept the correlated reply from the same verified TLS stream.
    pub fn accept(mut self, response: AuthenticationResponse) -> Result<ClientSession, AuthError> {
        let AuthenticationResponse::Accepted { scope, token } = response else {
            return Err(AuthError::Opaque);
        };
        if self
            .export
            .as_ref()
            .is_some_and(|(wanted, _)| *wanted != scope)
        {
            self.export = None;
        }
        Ok(ClientSession {
            issuer: self,
            scope,
            token,
        })
    }
}

pub struct ClientSession {
    issuer: LoginCompletion,
    scope: SessionScope,
    token: SessionToken,
}

pub struct RecoveredOwnership {
    seed: Zeroizing<[u8; 32]>,
    service: [u8; 64],
    account: FlowId,
    generation: u64,
    backup_revision: u64,
    credential_revision: u64,
}

impl RecoveredOwnership {
    pub fn device_generation(&self) -> u64 {
        self.generation
    }

    pub fn authorize_messaging_key(
        &self,
        key: &[u8; MESSAGING_KEY_BYTES],
    ) -> Result<[u8; 64], AuthError> {
        let owner = Ed25519KeyPair::from_seed_unchecked(self.seed.as_ref())
            .map_err(|_| AuthError::Identity)?;
        sign(
            &owner,
            &messaging_key_proof(&self.service, self.account, self.generation, key),
        )
    }

    pub fn authorize_invitation_link(
        &self,
        key: &[u8; MESSAGING_KEY_BYTES],
        route: FlowId,
        capability: &Capability,
        expires_at: u64,
    ) -> Result<[u8; 64], AuthError> {
        self.sign_invitation_at_generation(self.generation, key, route, capability, expires_at)
    }

    pub fn authorize_invitation_link_at_generation(
        &self,
        generation: u64,
        key: &[u8; MESSAGING_KEY_BYTES],
        route: FlowId,
        capability: &Capability,
        expires_at: u64,
    ) -> Result<[u8; 64], AuthError> {
        if generation == 0 || generation > self.generation {
            return Err(AuthError::Identity);
        }
        self.sign_invitation_at_generation(generation, key, route, capability, expires_at)
    }

    fn sign_invitation_at_generation(
        &self,
        generation: u64,
        key: &[u8; MESSAGING_KEY_BYTES],
        route: FlowId,
        capability: &Capability,
        expires_at: u64,
    ) -> Result<[u8; 64], AuthError> {
        let owner = Ed25519KeyPair::from_seed_unchecked(self.seed.as_ref())
            .map_err(|_| AuthError::Identity)?;
        sign(
            &owner,
            &invitation_link_proof(
                &self.service,
                self.account,
                generation,
                key,
                route,
                capability,
                expires_at,
            ),
        )
    }

    pub fn public_key(&self) -> Result<[u8; 32], AuthError> {
        let key = Ed25519KeyPair::from_seed_unchecked(self.seed.as_ref())
            .map_err(|_| AuthError::Identity)?;
        key.public_key()
            .as_ref()
            .try_into()
            .map_err(|_| AuthError::Identity)
    }

    pub fn authorize_handoff(
        &self,
        session: &ClientSession,
        operation: FlowId,
        encryption: [u8; 33],
        expires_at: u64,
    ) -> Result<mestor_protocol::handoff::HandoffOffer, AuthError> {
        let replacement = self.authorize_replacement(session, operation)?;
        let mut offer = mestor_protocol::handoff::HandoffOffer {
            account: replacement.account,
            operation,
            source_generation: replacement.expected_generation,
            destination_device: replacement.device_key,
            destination_encryption: encryption,
            expires_at,
            ownership_proof: [0; 64],
        };
        let owner = Ed25519KeyPair::from_seed_unchecked(self.seed.as_ref())
            .map_err(|_| AuthError::Identity)?;
        offer.ownership_proof = sign(&owner, &offer.ownership_message(&self.service))?;
        mestor_protocol::handoff::HandoffOffer::decode(&offer.encode())
            .map_err(|_| AuthError::Identity)
    }

    pub fn authorize_replacement(
        &self,
        session: &ClientSession,
        operation: FlowId,
    ) -> Result<DeviceReplacement, AuthError> {
        if session.scope != SessionScope::Recovery
            || self.generation == 0
            || self.account != session.account()
            || self.service != session.issuer.service
        {
            return Err(AuthError::Identity);
        }
        let mut change = DeviceReplacement {
            operation,
            account: self.account,
            expected_generation: self.generation,
            backup_revision: self.backup_revision,
            credential_revision: self.credential_revision,
            device_key: session.issuer.device_key,
            ownership_proof: [0; 64],
        };
        let owner = Ed25519KeyPair::from_seed_unchecked(self.seed.as_ref())
            .map_err(|_| AuthError::Identity)?;
        change.ownership_proof = sign(&owner, &change.ownership_message(&self.service))?;
        Ok(change)
    }
}

impl ClientSession {
    pub fn mailbox_request(
        &self,
        binding: BoundContext,
        action: ManageAction,
        device_seed: &[u8; 32],
    ) -> Result<MailboxRequest, AuthError> {
        self.verify_issuer(&binding)?;
        if self.scope != SessionScope::Device {
            return Err(AuthError::Identity);
        }
        let key = password::signing_device(device_seed, &self.issuer.device_key)?;
        let proof = sign(&key, &action.proof_message(binding.as_bytes(), &self.token))?;
        Ok(MailboxRequest::Manage {
            token: self.token.clone(),
            action,
            proof,
        })
    }

    #[cfg(feature = "device-storage")]
    pub fn mailbox_request_with_device<P: DeviceProtector>(
        &self,
        binding: BoundContext,
        action: ManageAction,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<MailboxRequest, AuthError> {
        self.verify_issuer(&binding)?;
        if self.scope != SessionScope::Device
            || !slot.matches(binding.service_identity(), self.account())
        {
            return Err(AuthError::Identity);
        }
        let seed = vault.load(slot).map_err(AuthError::DeviceStorage)?;
        self.mailbox_request(binding, action, &seed)
    }

    pub fn directory_request(
        &self,
        binding: BoundContext,
        action: DirectoryAction,
        seed: &[u8; 32],
    ) -> Result<AuthenticationRequest, AuthError> {
        self.verify_issuer(&binding)?;
        self.sign_directory(&binding, action, seed)
    }

    #[cfg(feature = "device-storage")]
    pub fn directory_request_with_device<P: DeviceProtector>(
        &self,
        binding: BoundContext,
        action: DirectoryAction,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<AuthenticationRequest, AuthError> {
        self.verify_issuer(&binding)?;
        if !slot.matches(binding.service_identity(), self.account()) {
            return Err(AuthError::Identity);
        }
        let seed = vault.load(slot).map_err(AuthError::DeviceStorage)?;
        self.sign_directory(&binding, action, &seed)
    }

    fn sign_directory(
        &self,
        binding: &BoundContext,
        action: DirectoryAction,
        seed: &[u8; 32],
    ) -> Result<AuthenticationRequest, AuthError> {
        if self.scope != SessionScope::Device
            && !matches!(action, DirectoryAction::CancelHandoff { .. })
        {
            return Err(AuthError::Identity);
        }
        let key = password::signing_device(seed, &self.issuer.device_key)?;
        let proof = sign(&key, &action.proof_message(binding.as_bytes(), &self.token))?;
        Ok(AuthenticationRequest::Directory(DirectoryRequest {
            token: self.token.clone(),
            action,
            proof,
        }))
    }

    /// Use the correlated backup response from the verified issuer. Consume the
    /// retained key even if this response fails validation.
    pub fn open_backup(
        &mut self,
        response: AuthenticationResponse,
    ) -> Result<RecoveredOwnership, AuthError> {
        let (scope, export) = self.issuer.export.take().ok_or(AuthError::Backup)?;
        let backup = match response {
            AuthenticationResponse::Backup(backup)
            | AuthenticationResponse::BackupForMutation(backup) => backup,
            _ => return Err(AuthError::Backup),
        };
        if self.scope != scope || backup.account != self.account() {
            return Err(AuthError::Backup);
        }
        let seed = crate::backup::decrypt(
            export.as_ref(),
            &self.issuer.service,
            backup.account,
            &backup.ownership_key,
            &backup.envelope,
            [backup.backup_revision, backup.credential_revision],
        )?;
        let ownership = RecoveredOwnership {
            seed,
            service: self.issuer.service,
            account: backup.account,
            generation: backup.device_generation,
            backup_revision: backup.backup_revision,
            credential_revision: backup.credential_revision,
        };
        if ownership.public_key()? != backup.ownership_key {
            return Err(AuthError::Backup);
        }
        Ok(ownership)
    }
    pub fn account(&self) -> FlowId {
        self.issuer.account
    }

    pub fn replacement_request(
        &self,
        binding: BoundContext,
        change: DeviceReplacement,
        device_seed: &[u8; 32],
    ) -> Result<AuthenticationRequest, AuthError> {
        self.verify_issuer(&binding)?;
        self.sign_replacement(&binding, change, None, device_seed)
    }

    #[cfg(feature = "device-storage")]
    pub fn replacement_request_with_device<P: DeviceProtector>(
        &self,
        binding: BoundContext,
        change: DeviceReplacement,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<AuthenticationRequest, AuthError> {
        self.verify_issuer(&binding)?;
        if !slot.matches(binding.service_identity(), self.account()) {
            return Err(AuthError::Identity);
        }
        let seed = vault.load(slot).map_err(AuthError::DeviceStorage)?;
        self.sign_replacement(&binding, change, None, &seed)
    }

    pub fn handoff_request(
        &self,
        binding: BoundContext,
        change: DeviceReplacement,
        archive: [u8; 32],
        device_seed: &[u8; 32],
    ) -> Result<AuthenticationRequest, AuthError> {
        self.verify_issuer(&binding)?;
        self.sign_replacement(&binding, change, Some(archive), device_seed)
    }

    #[cfg(feature = "device-storage")]
    pub fn handoff_request_with_device<P: DeviceProtector>(
        &self,
        binding: BoundContext,
        change: DeviceReplacement,
        archive: [u8; 32],
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<AuthenticationRequest, AuthError> {
        if !slot.matches(binding.service_identity(), self.account()) {
            return Err(AuthError::Identity);
        }
        let seed = vault.load(slot).map_err(AuthError::DeviceStorage)?;
        self.handoff_request(binding, change, archive, &seed)
    }

    fn sign_replacement(
        &self,
        binding: &BoundContext,
        change: DeviceReplacement,
        handoff: Option<[u8; 32]>,
        device_seed: &[u8; 32],
    ) -> Result<AuthenticationRequest, AuthError> {
        if self.scope != SessionScope::Recovery
            || self.account() != change.account
            || self.issuer.device_key != change.device_key
        {
            return Err(AuthError::Identity);
        }
        let key =
            Ed25519KeyPair::from_seed_unchecked(device_seed).map_err(|_| AuthError::Identity)?;
        if key.public_key().as_ref() != change.device_key {
            return Err(AuthError::Identity);
        }
        let proof = sign(
            &key,
            &change.device_message_for_commit(binding.as_bytes(), &self.token, handoff.as_ref()),
        )?;
        Ok(AuthenticationRequest::ReplaceDevice {
            token: self.token.clone(),
            change,
            handoff,
            proof,
        })
    }

    #[cfg(feature = "device-storage")]
    pub fn request_with_device<P: DeviceProtector>(
        &self,
        binding: BoundContext,
        action: SessionAction,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<AuthenticationRequest, AuthError> {
        self.verify_issuer(&binding)?;
        if !slot.matches(binding.service_identity(), self.account()) {
            return Err(AuthError::Identity);
        }
        let seed = vault.load(slot).map_err(AuthError::DeviceStorage)?;
        self.sign_request(&binding, action, &seed)
    }

    pub fn scope(&self) -> SessionScope {
        self.scope
    }

    pub fn token(&self) -> &SessionToken {
        &self.token
    }

    pub fn request(
        &self,
        binding: BoundContext,
        action: SessionAction,
        device_seed: &[u8; 32],
    ) -> Result<AuthenticationRequest, AuthError> {
        self.verify_issuer(&binding)?;
        self.sign_request(&binding, action, device_seed)
    }

    fn verify_issuer(&self, binding: &BoundContext) -> Result<(), AuthError> {
        if binding.service_identity() != self.issuer.service {
            return Err(AuthError::Channel);
        }
        binding
            .verify_server_key(&self.issuer.pin)
            .map_err(|_| AuthError::Channel)
    }

    fn sign_request(
        &self,
        binding: &BoundContext,
        action: SessionAction,
        device_seed: &[u8; 32],
    ) -> Result<AuthenticationRequest, AuthError> {
        let key =
            Ed25519KeyPair::from_seed_unchecked(device_seed).map_err(|_| AuthError::Identity)?;
        let proof = sign(
            &key,
            &session_proof_message(binding.as_bytes(), action, &self.token),
        )?;
        Ok(AuthenticationRequest::Session {
            action,
            token: self.token.clone(),
            proof,
        })
    }
}

fn sign(key: &Ed25519KeyPair, message: &[u8]) -> Result<[u8; 64], AuthError> {
    key.sign(message)
        .as_ref()
        .try_into()
        .map_err(|_| AuthError::Identity)
}

pub fn verify_device(key: &[u8; 32], message: &[u8], proof: &[u8; 64]) -> Result<(), AuthError> {
    UnparsedPublicKey::new(&ED25519, key)
        .verify(message, proof)
        .map_err(|_| AuthError::Identity)
}
