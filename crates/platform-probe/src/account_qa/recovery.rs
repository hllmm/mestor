use super::{
    AccountClient, Failure, SignedIn, View, auth_input, connect, flow, hex, random, unhex,
};
use mestor_authentication::{
    device_storage::{DeviceProtector, DeviceSlot},
    opaque::{AuthError, RecoveryKey},
};
use mestor_protocol::{
    account::FlowId,
    authentication::{AuthenticationRequest, AuthenticationResponse},
    error::ErrorCode,
    recovery::{RecoveryRecord, RecoveryRequest, RecoveryResponse},
};
use rusqlite::{OptionalExtension, params};
use zeroize::Zeroizing;

pub(super) struct RecoverySetup {
    signed: SignedIn,
    record: RecoveryRecord,
}

impl<P: DeviceProtector> AccountClient<P> {
    pub(super) async fn prepare_recovery(&mut self, password: &str) -> Result<View, Failure> {
        if self.recovery_setup.is_some() {
            return Err(Failure::Protocol);
        }
        let (signed, owner) = self.password_owner(password).await?;
        let (key, record) = RecoveryKey::enroll(&signed.session, &owner).map_err(auth_input)?;
        self.recovery_setup = Some(RecoverySetup { signed, record });
        Ok(View::RecoveryPrepared(Zeroizing::new(hex(key.code()))))
    }

    pub(super) async fn activate_recovery(&mut self) -> Result<View, Failure> {
        let setup = self.recovery_setup.as_ref().ok_or(Failure::Protocol)?;
        let (mut exchange, binding) = connect(&self.tor, &self.endpoint).await?;
        let request = setup
            .signed
            .session
            .install_recovery_request_with_device(
                binding,
                setup.record.clone(),
                &mut self.vault,
                &setup.signed.slot,
            )
            .map_err(auth_input)?;
        match exchange.auth(request).await {
            Ok(AuthenticationResponse::Recovery(RecoveryResponse::Installed)) => {
                self.recovery_setup = None;
                Ok(View::RecoverySetupClosed("Recovery code activated."))
            }
            Err(Failure::Server(ErrorCode::AuthenticationRejected)) => {
                self.recovery_setup = None;
                Ok(View::RecoverySetupClosed(
                    "Activation rejected. The account may already have an active code or need a fresh sign-in.",
                ))
            }
            Ok(_) => Err(Failure::Protocol),
            Err(error) => Err(error),
        }
    }

    pub(super) async fn reset_password(
        &mut self,
        account_text: &str,
        code_text: &str,
        password: &str,
    ) -> Result<View, Failure> {
        let account = FlowId::new(unhex(account_text.trim()).ok_or(Failure::Input(
            "Enter the 32-character account ID from your recovery details.",
        ))?)
        .map_err(|_| Failure::Input("Enter the account ID from your recovery details."))?;
        let code = unhex(code_text.trim())
            .ok_or(Failure::Input("Enter the 64-character recovery code."))?;
        let key = RecoveryKey::from_code(self.endpoint.trust(), account, code)
            .map_err(|_| Failure::Recovery)?;
        let (mut exchange, binding) = connect(&self.tor, &self.endpoint).await?;
        let service: [u8; 64] = binding
            .service_identity()
            .try_into()
            .map_err(|_| Failure::Trust)?;
        let pending = self
            .pending_reset_key(&service, account)?
            .map(|key| DeviceSlot::new(service, account, key));
        let seed = pending
            .is_none()
            .then(|| random().map(Zeroizing::new))
            .transpose()?;
        let (open, request) = if let Some(seed) = &seed {
            key.open_reset(binding, seed)
        } else {
            key.open_reset_with_device(
                binding,
                &mut self.vault,
                pending.as_ref().ok_or(Failure::Local)?,
            )
        }
        .map_err(recovery_input)?;
        let challenge = exchange.auth(request).await.map_err(recovery_rejection)?;
        let operation = flow()?;
        let (reset, request) = if let Some(seed) = &seed {
            open.begin(challenge, operation, password, seed)
        } else {
            open.begin_with_device(
                challenge,
                operation,
                password,
                &mut self.vault,
                pending.as_ref().ok_or(Failure::Local)?,
            )
        }
        .map_err(recovery_input)?;
        let AuthenticationRequest::Recovery(RecoveryRequest::Begin { begin, .. }) = &request else {
            return Err(Failure::Protocol);
        };
        let device_key = begin.basis.device_key;
        let slot = DeviceSlot::new(service, account, device_key);
        let reply = exchange.auth(request).await.map_err(recovery_rejection)?;
        // Preserve the candidate before sending Commit. Keep the current slot
        // until the receipt or a later device-scoped login confirms the reset.
        if let Some(seed) = &seed {
            self.vault
                .persist(&slot, seed)
                .map_err(|_| Failure::Local)?;
            self.slots
                .execute(
                    "INSERT INTO pending_resets (service, account, public_key) VALUES (?1, ?2, ?3)",
                    params![service, account.as_bytes(), device_key],
                )
                .map_err(|_| Failure::Local)?;
        }
        let (receipt, request) = reset
            .finish_with_device(reply, &mut self.vault, &slot)
            .map_err(auth_input)?;
        let reply = match exchange.auth(request).await {
            Err(Failure::Offline) => {
                let (mut retry, binding) = connect(&self.tor, &self.endpoint).await?;
                let request = receipt
                    .request_with_device(binding, &mut self.vault, &slot)
                    .map_err(auth_input)?;
                retry.auth(request).await
            }
            result => result,
        }
        .map_err(recovery_rejection)?;
        match reply {
            AuthenticationResponse::Recovery(RecoveryResponse::Reset { generation })
                if generation > 0 =>
            {
                self.confirm_reset_slot(&service, account, device_key)?;
                Ok(View::SignedOut(
                    "Password reset and this device activated. Sign in with your new password.",
                ))
            }
            _ => Err(Failure::Protocol),
        }
    }

    pub(super) fn pending_reset_key(
        &self,
        service: &[u8; 64],
        account: FlowId,
    ) -> Result<Option<[u8; 32]>, Failure> {
        self.slots
            .query_row(
                "SELECT public_key FROM pending_resets WHERE service = ?1 AND account = ?2",
                params![service, account.as_bytes()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| Failure::Local)
    }

    pub(super) fn confirm_reset_slot(
        &mut self,
        service: &[u8; 64],
        account: FlowId,
        key: [u8; 32],
    ) -> Result<(), Failure> {
        let transaction = self.slots.transaction().map_err(|_| Failure::Local)?;
        let pending = transaction
            .execute(
                "DELETE FROM pending_resets WHERE service = ?1 AND account = ?2 AND public_key = ?3",
                params![service, account.as_bytes(), key],
            )
            .map_err(|_| Failure::Local)?;
        if pending != 1 {
            return Err(Failure::Local);
        }
        Self::write_slot(&transaction, service, account, key)?;
        transaction.commit().map_err(|_| Failure::Local)
    }
}

fn recovery_input(error: AuthError) -> Failure {
    match error {
        AuthError::Backup | AuthError::Identity => Failure::Recovery,
        _ => auth_input(error),
    }
}

fn recovery_rejection(error: Failure) -> Failure {
    match error {
        Failure::Server(ErrorCode::AuthenticationRejected) => Failure::Recovery,
        _ => error,
    }
}
