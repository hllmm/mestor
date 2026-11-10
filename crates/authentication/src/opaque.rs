use crate::backup;
use mestor_protocol::{
    account::{FlowId, OpaqueMessage, Username},
    captcha::{GrantToken, RegistrationScope},
    registration::{
        BACKUP_FORMAT, ReceiptQuery, RegisterBegin, RegisterFinish, RegisterPrepared,
        channel_confirmation, initial_device_statement, request_digest,
    },
};
use mestor_service_channel::BoundContext;
use opaque_ke::{
    CipherSuite, ClientRegistration, ClientRegistrationFinishParameters, Identifiers,
    RegistrationRequest, RegistrationResponse, RegistrationUpload, ServerRegistration, ServerSetup,
    argon2::{Algorithm, Argon2, Params, Version},
};
use rand::{
    SeedableRng,
    rngs::{StdRng, SysRng},
};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use zeroize::Zeroizing;

mod login;
#[cfg(test)]
mod tests;
pub use login::PasswordChange;
pub use login::{
    ClientLoginExchange, ClientSession, LoginCompletion, PendingLogin, RecoveredOwnership,
    verify_device,
};
pub use login::{RecoveryKey, ResetPassword, ResetReceipt, ResetStart};

struct Suite;
impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = Argon2<'static>;
}

const MIN_REGISTRATION_SCALARS: usize = 12;
const MAX_PASSWORD_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthError {
    PasswordPolicy,
    Entropy,
    Channel,
    Opaque,
    Identity,
    Backup,
    #[cfg(feature = "device-storage")]
    DeviceStorage(crate::device_storage::StoreError),
}

fn rng() -> Result<StdRng, AuthError> {
    StdRng::try_from_rng(&mut SysRng).map_err(|_| AuthError::Entropy)
}

fn ksf() -> Result<Argon2<'static>, AuthError> {
    let params = Params::new(19 * 1024, 2, 1, None).map_err(|_| AuthError::Opaque)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn identifiers(account: &FlowId) -> Identifiers<'_> {
    Identifiers {
        client: Some(account.as_bytes()),
        server: None,
    }
}

pub struct QualificationSetup(ServerSetup<Suite>, ring::hmac::Key);

impl QualificationSetup {
    pub fn generate() -> Result<Self, AuthError> {
        let mut secret = Zeroizing::new([0u8; 32]);
        getrandom::fill(secret.as_mut()).map_err(|_| AuthError::Entropy)?;
        Ok(Self(
            ServerSetup::new(&mut rng()?),
            ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_ref()),
        ))
    }
    pub fn public_key(&self) -> [u8; 32] {
        self.0.keypair().public().serialize().into()
    }

    #[cfg(any(debug_assertions, feature = "release-server"))]
    pub fn generate_record() -> Result<([u8; 32], Zeroizing<Vec<u8>>), AuthError> {
        let setup = ServerSetup::<Suite>::new(&mut rng()?);
        let serialized = Zeroizing::new(setup.serialize());
        let mut record = Zeroizing::new(vec![0; 32 + serialized.len()]);
        getrandom::fill(&mut record[..32]).map_err(|_| AuthError::Entropy)?;
        record[32..].copy_from_slice(&serialized);
        Ok((setup.keypair().public().serialize().into(), record))
    }

    #[cfg(any(debug_assertions, feature = "release-server"))]
    fn from_record(record: &[u8]) -> Result<Self, AuthError> {
        let (secret, setup) = record.split_at_checked(32).ok_or(AuthError::Opaque)?;
        Ok(Self(
            ServerSetup::deserialize(setup).map_err(|_| AuthError::Opaque)?,
            ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret),
        ))
    }

    #[cfg(any(debug_assertions, feature = "release-server"))]
    pub fn read_record(mut input: impl std::io::Read) -> Result<Self, AuthError> {
        let mut record = Zeroizing::new([0; 257]);
        let mut len = 0;
        while len < record.len() {
            let count = input
                .read(&mut record[len..])
                .map_err(|_| AuthError::Opaque)?;
            if count == 0 {
                return Self::from_record(&record[..len]);
            }
            len += count;
        }
        Err(AuthError::Opaque)
    }
    pub fn prepare(
        &self,
        binding: &BoundContext,
        begin: &RegisterBegin,
    ) -> Result<RegisterPrepared, AuthError> {
        binding
            .verify_server_key(&self.public_key())
            .map_err(|_| AuthError::Channel)?;
        let channel = channel_confirmation(binding.as_bytes());
        if channel != begin.channel {
            return Err(AuthError::Channel);
        }
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| AuthError::Entropy)?;
        let account = FlowId::new(id).map_err(|_| AuthError::Entropy)?;
        Ok(RegisterPrepared {
            account,
            channel,
            opaque: self.registration_response(binding, account, &begin.opaque)?,
        })
    }

    /// The caller must authorize registration for this existing credential ID.
    pub fn registration_response(
        &self,
        binding: &BoundContext,
        account: FlowId,
        opaque: &OpaqueMessage,
    ) -> Result<OpaqueMessage, AuthError> {
        binding
            .verify_server_key(&self.public_key())
            .map_err(|_| AuthError::Channel)?;
        let request =
            RegistrationRequest::deserialize(opaque.as_bytes()).map_err(|_| AuthError::Opaque)?;
        let response = ServerRegistration::<Suite>::start(&self.0, request, account.as_bytes())
            .map_err(|_| AuthError::Opaque)?;
        OpaqueMessage::new(response.message.serialize().as_slice()).map_err(|_| AuthError::Opaque)
    }
}

/// Validate public enrollment material before the server enters its write transaction.
pub fn credential_record(finish: &RegisterFinish) -> Result<Vec<u8>, AuthError> {
    if finish.backup[0] != BACKUP_FORMAT || finish.device_key == [0; 32] {
        return Err(AuthError::Identity);
    }
    UnparsedPublicKey::new(&ED25519, finish.ownership_key)
        .verify(
            &initial_device_statement(finish.account, &finish.device_key),
            &finish.device_authorization,
        )
        .map_err(|_| AuthError::Identity)?;
    registration_record(&finish.upload)
}

pub fn registration_record(upload: &OpaqueMessage) -> Result<Vec<u8>, AuthError> {
    let upload = RegistrationUpload::<Suite>::deserialize(upload.as_bytes())
        .map_err(|_| AuthError::Opaque)?;
    Ok(ServerRegistration::finish(upload).serialize().to_vec())
}

fn new_password_bytes(password: &str) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    if password.len() > MAX_PASSWORD_BYTES
        || password.chars().take(MIN_REGISTRATION_SCALARS).count() < MIN_REGISTRATION_SCALARS
    {
        return Err(AuthError::PasswordPolicy);
    }
    Ok(Zeroizing::new(password.as_bytes().to_vec()))
}

pub struct ClientEnrollment {
    binding: BoundContext,
    password: Zeroizing<Vec<u8>>,
    state: ClientRegistration<Suite>,
    request: RegisterBegin,
}

impl ClientEnrollment {
    pub fn start(
        binding: BoundContext,
        scope: RegistrationScope,
        grant: GrantToken,
        username: Username,
        password: &str,
    ) -> Result<Self, AuthError> {
        let password = new_password_bytes(password)?;
        let start = ClientRegistration::<Suite>::start(&mut rng()?, &password)
            .map_err(|_| AuthError::Opaque)?;
        let request = RegisterBegin {
            scope,
            grant,
            username,
            channel: channel_confirmation(binding.as_bytes()),
            opaque: OpaqueMessage::new(start.message.serialize().as_slice())
                .map_err(|_| AuthError::Opaque)?,
        };
        Ok(Self {
            binding,
            password,
            state: start.state,
            request,
        })
    }

    pub fn request(&self) -> &RegisterBegin {
        &self.request
    }

    pub fn finish(self, response: RegisterPrepared) -> Result<PreparedEnrollment, AuthError> {
        if response.channel != self.request.channel {
            return Err(AuthError::Channel);
        }
        let opaque = RegistrationResponse::deserialize(response.opaque.as_bytes())
            .map_err(|_| AuthError::Opaque)?;
        let mut result = self
            .state
            .finish(
                &mut rng()?,
                &self.password,
                opaque,
                ClientRegistrationFinishParameters::new(
                    identifiers(&response.account),
                    Some(&ksf()?),
                ),
            )
            .map_err(|_| AuthError::Opaque)?;
        let export = Zeroizing::new(std::mem::take(&mut result.export_key));
        let server_key: [u8; 32] = result.server_s_pk.serialize().into();
        self.binding
            .verify_server_key(&server_key)
            .map_err(|_| AuthError::Channel)?;

        let ownership_seed = generate_seed()?;
        let device_seed = generate_seed()?;
        let owner = Ed25519KeyPair::from_seed_unchecked(ownership_seed.as_ref())
            .map_err(|_| AuthError::Identity)?;
        let device = Ed25519KeyPair::from_seed_unchecked(device_seed.as_ref())
            .map_err(|_| AuthError::Identity)?;
        let ownership_key = owner
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| AuthError::Identity)?;
        let device_key = device
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| AuthError::Identity)?;
        let authorization = owner.sign(&initial_device_statement(response.account, &device_key));
        let backup = backup::encrypt(
            &export,
            self.binding.service_identity(),
            response.account,
            &ownership_key,
            &ownership_seed,
            [1, 1],
        )?;
        let finish = RegisterFinish {
            account: response.account,
            upload: OpaqueMessage::new(result.message.serialize().as_slice())
                .map_err(|_| AuthError::Opaque)?,
            ownership_key,
            device_key,
            device_authorization: authorization
                .as_ref()
                .try_into()
                .map_err(|_| AuthError::Identity)?,
            backup,
        };
        let digest = request_digest(&self.request, &finish);
        let service = self
            .binding
            .service_identity()
            .try_into()
            .map_err(|_| AuthError::Channel)?;
        Ok(PreparedEnrollment {
            finish,
            digest,
            scope: self.request.scope,
            service,
            server_key,
            ownership_seed,
            device_seed,
        })
    }
}

fn generate_seed() -> Result<Zeroizing<[u8; 32]>, AuthError> {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).map_err(|_| AuthError::Entropy)?;
    Ok(seed)
}

pub struct PreparedEnrollment {
    finish: RegisterFinish,
    digest: [u8; 32],
    scope: RegistrationScope,
    service: [u8; 64],
    server_key: [u8; 32],
    ownership_seed: Zeroizing<[u8; 32]>,
    device_seed: Zeroizing<[u8; 32]>,
}

impl PreparedEnrollment {
    /// Persist the device before sending Finish, so loss of protection prevents activation.
    #[cfg(feature = "device-storage")]
    pub fn persist_device<P: crate::device_storage::DeviceProtector>(
        &self,
        vault: &mut crate::device_storage::DeviceVault<P>,
    ) -> Result<crate::device_storage::DeviceSlot, AuthError> {
        let slot = crate::device_storage::DeviceSlot::new(
            self.service,
            self.finish.account,
            self.finish.device_key,
        );
        vault
            .persist(&slot, &self.device_seed)
            .map_err(AuthError::DeviceStorage)?;
        Ok(slot)
    }

    pub fn finish_request(&self) -> &RegisterFinish {
        &self.finish
    }

    pub fn receipt(&self, binding: BoundContext) -> Result<ReceiptQuery, AuthError> {
        if binding.service_identity() != self.service {
            return Err(AuthError::Channel);
        }
        binding
            .verify_server_key(&self.server_key)
            .map_err(|_| AuthError::Channel)?;
        Ok(ReceiptQuery {
            scope: self.scope.clone(),
            channel: channel_confirmation(binding.as_bytes()),
            request_digest: self.digest,
        })
    }

    /// Local qualification material. Production callers need platform protection
    /// before sending the finish request. The device seed is absent from the backup.
    pub fn private_seeds(&self) -> (&[u8; 32], &[u8; 32]) {
        (&self.ownership_seed, &self.device_seed)
    }
}
