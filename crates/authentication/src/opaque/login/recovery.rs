use super::password::signing_device;
use super::{AuthError, ClientSession, PasswordChange, RecoveredOwnership, SessionScope, sign};
#[cfg(feature = "device-storage")]
use crate::device_storage::{DeviceProtector, DeviceSlot, DeviceVault};
use mestor_protocol::{
    account::FlowId,
    authentication::{AuthenticationRequest, AuthenticationResponse, SessionToken},
    password_change::PasswordCommit,
    recovery::{
        RECOVERY_BYTES, RECOVERY_FORMAT, RecoveryRecord, RecoveryRequest, RecoveryResponse,
        recovery_begin_message, recovery_locator, reset_device_message,
    },
};
use mestor_service_channel::{BoundContext, ServiceTrust};
use ring::{
    aead, hkdf,
    signature::{Ed25519KeyPair, KeyPair},
};
use zeroize::Zeroizing;

pub struct RecoveryKey {
    secret: Zeroizing<[u8; 32]>,
    account: FlowId,
    service: [u8; 64],
    pin: [u8; 32],
}

impl RecoveryKey {
    /// Import the exact 32-byte recovery code for an explicitly trusted service.
    pub fn from_code(
        trust: &ServiceTrust,
        account: FlowId,
        code: [u8; 32],
    ) -> Result<Self, AuthError> {
        let secret = Zeroizing::new(code);
        if *secret == [0; 32] {
            return Err(AuthError::Identity);
        }
        let mut service = [0; 64];
        service[..62].copy_from_slice(trust.hostname().as_bytes());
        service[62..].copy_from_slice(&trust.port().to_be_bytes());
        Ok(Self {
            secret,
            account,
            service,
            pin: *trust.opaque_server_key(),
        })
    }

    pub fn code(&self) -> &[u8; 32] {
        &self.secret
    }

    pub fn enroll(
        session: &ClientSession,
        owner: &RecoveredOwnership,
    ) -> Result<(Self, RecoveryRecord), AuthError> {
        if session.scope != SessionScope::Device
            || owner.account != session.account()
            || owner.service != session.issuer.service
        {
            return Err(AuthError::Identity);
        }
        let mut secret = Zeroizing::new([0; 32]);
        getrandom::fill(secret.as_mut()).map_err(|_| AuthError::Entropy)?;
        if *secret == [0; 32] {
            return Err(AuthError::Entropy);
        }
        let key = Self {
            secret,
            account: owner.account,
            service: owner.service,
            pin: session.issuer.pin,
        };
        let mut record = RecoveryRecord {
            account: owner.account,
            credential_revision: owner.credential_revision,
            verifier: key.verifier()?,
            envelope: key.wrap(owner)?,
            ownership_proof: [0; 64],
        };
        let owner_key = Ed25519KeyPair::from_seed_unchecked(owner.seed.as_ref())
            .map_err(|_| AuthError::Identity)?;
        record.ownership_proof = sign(&owner_key, &record.ownership_message(&key.service))?;
        Ok((key, record))
    }

    pub fn open_reset<'a>(
        &'a self,
        binding: BoundContext,
        candidate_seed: &[u8; 32],
    ) -> Result<(ResetStart<'a>, AuthenticationRequest), AuthError> {
        let candidate = public_key(
            &Ed25519KeyPair::from_seed_unchecked(candidate_seed)
                .map_err(|_| AuthError::Identity)?,
        )?;
        self.check_service(&binding)?;
        let request = RecoveryRequest::Open {
            account: self.account,
            locator: recovery_locator(&self.verifier()?),
            candidate,
        };
        Ok((
            ResetStart {
                key: self,
                binding,
                candidate,
            },
            AuthenticationRequest::Recovery(request),
        ))
    }

    #[cfg(feature = "device-storage")]
    pub fn open_reset_with_device<'a, P: DeviceProtector>(
        &'a self,
        binding: BoundContext,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<(ResetStart<'a>, AuthenticationRequest), AuthError> {
        self.check_service(&binding)?;
        if !slot.matches(binding.service_identity(), self.account) {
            return Err(AuthError::Identity);
        }
        let seed = vault.load(slot).map_err(AuthError::DeviceStorage)?;
        self.open_reset(binding, &seed)
    }

    fn check_service(&self, binding: &BoundContext) -> Result<(), AuthError> {
        if binding.service_identity() != self.service {
            return Err(AuthError::Channel);
        }
        binding
            .verify_server_key(&self.pin)
            .map_err(|_| AuthError::Channel)
    }

    fn derive(&self, purpose: &[u8]) -> Result<Zeroizing<[u8; 32]>, AuthError> {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"Mestor/recovery-key/v1\0");
        let prk = salt.extract(self.secret.as_ref());
        let info = [purpose, self.service.as_slice(), self.account.as_bytes()];
        let mut output = Zeroizing::new([0; 32]);
        prk.expand(&info, hkdf::HKDF_SHA256)
            .map_err(|_| AuthError::Backup)?
            .fill(output.as_mut())
            .map_err(|_| AuthError::Backup)?;
        Ok(output)
    }

    fn signer(&self) -> Result<Ed25519KeyPair, AuthError> {
        Ed25519KeyPair::from_seed_unchecked(self.derive(b"sign\0")?.as_ref())
            .map_err(|_| AuthError::Identity)
    }

    fn verifier(&self) -> Result<[u8; 32], AuthError> {
        public_key(&self.signer()?)
    }

    fn wrapping_key(&self) -> Result<aead::LessSafeKey, AuthError> {
        let seed = self.derive(b"wrap\0")?;
        let key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, seed.as_ref())
            .map_err(|_| AuthError::Backup)?;
        Ok(aead::LessSafeKey::new(key))
    }

    fn aad(&self, revision: u64, owner: &[u8; 32]) -> Vec<u8> {
        let mut bytes = b"Mestor/recovery-envelope/v1\0".to_vec();
        bytes.extend_from_slice(&self.service);
        bytes.extend_from_slice(self.account.as_bytes());
        bytes.extend_from_slice(&revision.to_be_bytes());
        bytes.extend_from_slice(owner);
        bytes
    }

    fn wrap(&self, owner: &RecoveredOwnership) -> Result<[u8; RECOVERY_BYTES], AuthError> {
        let mut nonce = [0; 12];
        getrandom::fill(&mut nonce).map_err(|_| AuthError::Entropy)?;
        let mut encrypted = Zeroizing::new(*owner.seed);
        let aad = self.aad(owner.credential_revision, &owner.public_key()?);
        let tag = self
            .wrapping_key()?
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                encrypted.as_mut(),
            )
            .map_err(|_| AuthError::Backup)?;
        let mut envelope = [0; RECOVERY_BYTES];
        envelope[0] = RECOVERY_FORMAT;
        envelope[1..13].copy_from_slice(&nonce);
        envelope[13..45].copy_from_slice(encrypted.as_ref());
        envelope[45..].copy_from_slice(tag.as_ref());
        Ok(envelope)
    }
}

impl ClientSession {
    #[cfg(feature = "device-storage")]
    pub fn install_recovery_request_with_device<P: DeviceProtector>(
        &self,
        binding: BoundContext,
        record: RecoveryRecord,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<AuthenticationRequest, AuthError> {
        self.verify_issuer(&binding)?;
        if !slot.matches(binding.service_identity(), self.account()) {
            return Err(AuthError::Identity);
        }
        let seed = vault.load(slot).map_err(AuthError::DeviceStorage)?;
        self.install_recovery_request(binding, record, &seed)
    }

    pub fn install_recovery_request(
        &self,
        binding: BoundContext,
        record: RecoveryRecord,
        seed: &[u8; 32],
    ) -> Result<AuthenticationRequest, AuthError> {
        self.verify_issuer(&binding)?;
        if self.scope != SessionScope::Device || record.account != self.account() {
            return Err(AuthError::Identity);
        }
        let signer = signing_device(seed, &self.issuer.device_key)?;
        let proof = sign(
            &signer,
            &record.device_message(binding.service_identity(), binding.as_bytes(), &self.token),
        )?;
        Ok(AuthenticationRequest::Recovery(RecoveryRequest::Install {
            token: self.token.clone(),
            record,
            proof,
        }))
    }
}

pub struct ResetStart<'a> {
    key: &'a RecoveryKey,
    binding: BoundContext,
    candidate: [u8; 32],
}

impl ResetStart<'_> {
    #[cfg(feature = "device-storage")]
    pub fn begin_with_device<P: DeviceProtector>(
        self,
        response: AuthenticationResponse,
        operation: FlowId,
        new_password: &str,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<(ResetPassword, AuthenticationRequest), AuthError> {
        if !slot.matches(self.binding.service_identity(), self.key.account) {
            return Err(AuthError::Identity);
        }
        let seed = vault.load(slot).map_err(AuthError::DeviceStorage)?;
        self.begin(response, operation, new_password, &seed)
    }

    pub fn begin(
        self,
        response: AuthenticationResponse,
        operation: FlowId,
        new_password: &str,
        seed: &[u8; 32],
    ) -> Result<(ResetPassword, AuthenticationRequest), AuthError> {
        let AuthenticationResponse::Recovery(RecoveryResponse::Challenge(challenge)) = response
        else {
            return Err(AuthError::Backup);
        };
        if challenge.envelope[0] != RECOVERY_FORMAT
            || challenge.credential_revision == 0
            || challenge.backup_revision == 0
            || challenge.generation == 0
        {
            return Err(AuthError::Backup);
        }
        let nonce = aead::Nonce::try_assume_unique_for_key(&challenge.envelope[1..13])
            .map_err(|_| AuthError::Backup)?;
        let aad = self
            .key
            .aad(challenge.credential_revision, &challenge.owner);
        let mut ciphertext = Zeroizing::new([0; 48]);
        ciphertext.copy_from_slice(&challenge.envelope[13..]);
        let plain = self
            .key
            .wrapping_key()?
            .open_in_place(nonce, aead::Aad::from(aad), ciphertext.as_mut())
            .map_err(|_| AuthError::Backup)?;
        let mut ownership_seed = Zeroizing::new([0; 32]);
        ownership_seed.copy_from_slice(plain);
        let owner = RecoveredOwnership {
            seed: ownership_seed,
            service: self.key.service,
            account: self.key.account,
            generation: challenge.generation,
            backup_revision: challenge.backup_revision,
            credential_revision: challenge.credential_revision,
        };
        if owner.public_key()? != challenge.owner {
            return Err(AuthError::Backup);
        }
        let (state, begin) =
            PasswordChange::prepare(self.binding, owner, operation, self.candidate, new_password)?;
        let device = signing_device(seed, &self.candidate)?;
        let token = challenge.token;
        let device_proof = sign(
            &device,
            &begin.device_message(state.binding.as_bytes(), &token),
        )?;
        let recovery_proof = sign(
            &self.key.signer()?,
            &recovery_begin_message(&begin, state.binding.as_bytes(), &token),
        )?;
        let receipt = ResetIssuer {
            service: self.key.service,
            pin: self.key.pin,
            token,
        };
        Ok((
            ResetPassword {
                state,
                issuer: receipt,
            },
            AuthenticationRequest::Recovery(RecoveryRequest::Begin {
                begin,
                device_proof,
                recovery_proof,
            }),
        ))
    }
}

struct ResetIssuer {
    service: [u8; 64],
    pin: [u8; 32],
    token: SessionToken,
}

pub struct ResetPassword {
    state: PasswordChange,
    issuer: ResetIssuer,
}

impl ResetPassword {
    pub fn finish(
        self,
        reply: AuthenticationResponse,
        seed: &[u8; 32],
    ) -> Result<(ResetReceipt, AuthenticationRequest), AuthError> {
        let (binding, receipt) = self.seal(reply)?;
        let request = receipt.request(binding, seed)?;
        Ok((receipt, request))
    }

    #[cfg(feature = "device-storage")]
    pub fn finish_with_device<P: DeviceProtector>(
        self,
        reply: AuthenticationResponse,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<(ResetReceipt, AuthenticationRequest), AuthError> {
        let (binding, receipt) = self.seal(reply)?;
        let request = receipt.request_with_device(binding, vault, slot)?;
        Ok((receipt, request))
    }

    fn seal(
        self,
        reply: AuthenticationResponse,
    ) -> Result<(BoundContext, ResetReceipt), AuthError> {
        let (binding, change) = self.state.seal(reply, true)?;
        Ok((
            binding,
            ResetReceipt {
                issuer: self.issuer,
                change,
            },
        ))
    }
}

pub struct ResetReceipt {
    issuer: ResetIssuer,
    change: PasswordCommit,
}

impl ResetReceipt {
    pub fn request(
        &self,
        binding: BoundContext,
        seed: &[u8; 32],
    ) -> Result<AuthenticationRequest, AuthError> {
        self.check_binding(&binding)?;
        self.sign_request(&binding, seed)
    }

    fn check_binding(&self, binding: &BoundContext) -> Result<(), AuthError> {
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
        seed: &[u8; 32],
    ) -> Result<AuthenticationRequest, AuthError> {
        let signer = signing_device(seed, &self.change.basis.device_key)?;
        let proof = sign(
            &signer,
            &reset_device_message(&self.change, binding.as_bytes(), &self.issuer.token),
        )?;
        Ok(AuthenticationRequest::Recovery(RecoveryRequest::Commit {
            token: self.issuer.token.clone(),
            change: self.change.clone(),
            proof,
        }))
    }

    #[cfg(feature = "device-storage")]
    pub fn request_with_device<P: DeviceProtector>(
        &self,
        binding: BoundContext,
        vault: &mut DeviceVault<P>,
        slot: &DeviceSlot,
    ) -> Result<AuthenticationRequest, AuthError> {
        self.check_binding(&binding)?;
        if !slot.matches(binding.service_identity(), self.change.basis.account) {
            return Err(AuthError::Identity);
        }
        let seed = vault.load(slot).map_err(AuthError::DeviceStorage)?;
        self.sign_request(&binding, &seed)
    }
}

fn public_key(key: &Ed25519KeyPair) -> Result<[u8; 32], AuthError> {
    key.public_key()
        .as_ref()
        .try_into()
        .map_err(|_| AuthError::Identity)
}
