//! Prepare a password rotation without exposing the password, seed, or export key.
use super::{AuthError, ClientSession, RecoveredOwnership, SessionScope, sign};
#[cfg(feature = "device-storage")]
use crate::device_storage::{DeviceProtector, DeviceSlot, DeviceVault};
use crate::opaque::{Suite, identifiers, ksf, new_password_bytes, rng};
use mestor_protocol::{
    account::{FlowId, OpaqueMessage},
    authentication::{AuthenticationRequest, AuthenticationResponse},
    password_change::{PasswordBasis, PasswordBegin, PasswordCommit},
    recovery::reset_owner_message,
};
use mestor_service_channel::BoundContext;
use opaque_ke::{ClientRegistration, ClientRegistrationFinishParameters, RegistrationResponse};
use ring::signature::{Ed25519KeyPair, KeyPair};
use zeroize::Zeroizing;

pub struct PasswordChange {
    pub(super) binding: BoundContext,
    owner: RecoveredOwnership,
    password: Zeroizing<Vec<u8>>,
    state: ClientRegistration<Suite>,
    basis: PasswordBasis,
}

impl PasswordChange {
    pub fn start(
        binding: BoundContext,
        session: &ClientSession,
        owner: RecoveredOwnership,
        operation: FlowId,
        new_password: &str,
        device_seed: &[u8; 32],
    ) -> Result<(Self, AuthenticationRequest), AuthError> {
        session.verify_issuer(&binding)?;
        if session.scope != SessionScope::Device
            || owner.generation == 0
            || owner.account != session.account()
            || owner.service != session.issuer.service
        {
            return Err(AuthError::Identity);
        }
        let device = signing_device(device_seed, &session.issuer.device_key)?;
        let (state, begin) = Self::prepare(
            binding,
            owner,
            operation,
            session.issuer.device_key,
            new_password,
        )?;
        let proof = sign(
            &device,
            &begin.device_message(state.binding.as_bytes(), &session.token),
        )?;
        let request = AuthenticationRequest::BeginPassword {
            token: session.token.clone(),
            begin,
            proof,
        };
        Ok((state, request))
    }

    pub(super) fn prepare(
        binding: BoundContext,
        owner: RecoveredOwnership,
        operation: FlowId,
        device_key: [u8; 32],
        new_password: &str,
    ) -> Result<(Self, PasswordBegin), AuthError> {
        let password = new_password_bytes(new_password)?;
        let start = ClientRegistration::<Suite>::start(&mut rng()?, &password)
            .map_err(|_| AuthError::Opaque)?;
        let basis = PasswordBasis {
            operation,
            account: owner.account,
            device_key,
            generation: owner.generation,
            backup_revision: owner.backup_revision,
            credential_revision: owner.credential_revision,
        };
        let mut begin = PasswordBegin {
            basis: basis.clone(),
            opaque: OpaqueMessage::new(start.message.serialize().as_slice())
                .map_err(|_| AuthError::Opaque)?,
            ownership_proof: [0; 64],
        };
        let owner_key = Ed25519KeyPair::from_seed_unchecked(owner.seed.as_ref())
            .map_err(|_| AuthError::Identity)?;
        begin.ownership_proof = sign(&owner_key, &begin.ownership_message(&owner.service))?;
        Ok((
            Self {
                binding,
                owner,
                password,
                state: start.state,
                basis,
            },
            begin,
        ))
    }

    #[cfg(feature = "device-storage")]
    pub fn start_with_device<P: DeviceProtector>(
        binding: BoundContext,
        session: &ClientSession,
        owner: RecoveredOwnership,
        operation: FlowId,
        new_password: &str,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<(Self, AuthenticationRequest), AuthError> {
        session.verify_issuer(&binding)?;
        if !slot.matches(binding.service_identity(), session.account()) {
            return Err(AuthError::Identity);
        }
        let seed = vault.load(slot).map_err(AuthError::DeviceStorage)?;
        Self::start(binding, session, owner, operation, new_password, &seed)
    }

    pub fn finish(
        self,
        session: &ClientSession,
        reply: AuthenticationResponse,
        device_seed: &[u8; 32],
    ) -> Result<(PasswordCommit, AuthenticationRequest), AuthError> {
        self.finish_using(session, reply, || Ok(device_seed))
    }

    #[cfg(feature = "device-storage")]
    pub fn finish_with_device<P: DeviceProtector>(
        self,
        session: &ClientSession,
        reply: AuthenticationResponse,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<(PasswordCommit, AuthenticationRequest), AuthError> {
        if !slot.matches(self.binding.service_identity(), session.account()) {
            return Err(AuthError::Identity);
        }
        self.finish_using(session, reply, || {
            vault.load(slot).map_err(AuthError::DeviceStorage)
        })
    }

    fn finish_using<S: AsRef<[u8]>>(
        self,
        session: &ClientSession,
        reply: AuthenticationResponse,
        seed: impl FnOnce() -> Result<S, AuthError>,
    ) -> Result<(PasswordCommit, AuthenticationRequest), AuthError> {
        let (binding, change) = self.seal(reply, false)?;
        let request = session.password_commit(binding, change.clone(), seed()?.as_ref())?;
        Ok((change, request))
    }

    pub(super) fn seal(
        self,
        reply: AuthenticationResponse,
        reset: bool,
    ) -> Result<(BoundContext, PasswordCommit), AuthError> {
        let AuthenticationResponse::PasswordPrepared(opaque) = reply else {
            return Err(AuthError::Opaque);
        };
        let response =
            RegistrationResponse::deserialize(opaque.as_bytes()).map_err(|_| AuthError::Opaque)?;
        let mut result = self
            .state
            .finish(
                &mut rng()?,
                &self.password,
                response,
                ClientRegistrationFinishParameters::new(
                    identifiers(&self.basis.account),
                    Some(&ksf()?),
                ),
            )
            .map_err(|_| AuthError::Opaque)?;
        let export = Zeroizing::new(std::mem::take(&mut result.export_key));
        self.binding
            .verify_server_key(result.server_s_pk.serialize().as_slice())
            .map_err(|_| AuthError::Channel)?;
        let revisions = [
            self.basis
                .backup_revision
                .checked_add(1)
                .ok_or(AuthError::Backup)?,
            self.basis
                .credential_revision
                .checked_add(1)
                .ok_or(AuthError::Backup)?,
        ];
        let backup = crate::backup::encrypt(
            &export,
            &self.owner.service,
            self.owner.account,
            &self.owner.public_key()?,
            &self.owner.seed,
            revisions,
        )?;
        let mut change = PasswordCommit {
            basis: self.basis,
            upload: OpaqueMessage::new(result.message.serialize().as_slice())
                .map_err(|_| AuthError::Opaque)?,
            backup,
            ownership_proof: [0; 64],
        };
        let owner = Ed25519KeyPair::from_seed_unchecked(self.owner.seed.as_ref())
            .map_err(|_| AuthError::Identity)?;
        let message = if reset {
            reset_owner_message(&change, &self.owner.service)
        } else {
            change.ownership_message(&self.owner.service)
        };
        change.ownership_proof = sign(&owner, &message)?;
        Ok((self.binding, change))
    }
}

impl ClientSession {
    pub fn password_commit_request(
        &self,
        binding: BoundContext,
        change: PasswordCommit,
        device_seed: &[u8; 32],
    ) -> Result<AuthenticationRequest, AuthError> {
        self.password_commit(binding, change, device_seed)
    }

    #[cfg(feature = "device-storage")]
    pub fn password_commit_request_with_device<P: DeviceProtector>(
        &self,
        binding: BoundContext,
        change: PasswordCommit,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<AuthenticationRequest, AuthError> {
        self.verify_issuer(&binding)?;
        if !slot.matches(binding.service_identity(), self.account()) {
            return Err(AuthError::Identity);
        }
        let seed = vault.load(slot).map_err(AuthError::DeviceStorage)?;
        self.password_commit(binding, change, seed.as_ref())
    }

    fn password_commit(
        &self,
        binding: BoundContext,
        change: PasswordCommit,
        seed: &[u8],
    ) -> Result<AuthenticationRequest, AuthError> {
        self.verify_issuer(&binding)?;
        if self.scope != SessionScope::Device
            || self.account() != change.basis.account
            || self.issuer.device_key != change.basis.device_key
        {
            return Err(AuthError::Identity);
        }
        let key = signing_device(seed, &change.basis.device_key)?;
        let proof = sign(
            &key,
            &change.device_message(binding.as_bytes(), &self.token),
        )?;
        Ok(AuthenticationRequest::CommitPassword {
            token: self.token.clone(),
            change,
            proof,
        })
    }
}

pub(super) fn signing_device(
    seed: &[u8],
    expected: &[u8; 32],
) -> Result<Ed25519KeyPair, AuthError> {
    let key = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| AuthError::Identity)?;
    if key.public_key().as_ref() != expected {
        return Err(AuthError::Identity);
    }
    Ok(key)
}
