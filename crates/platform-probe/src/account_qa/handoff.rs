use super::{AccountClient, Failure, View, connect, hex};
use mestor_authentication::device_storage::DeviceProtector;
use mestor_messaging::{Messaging, StagedHandoff};
use mestor_protocol::{
    authentication::{AuthenticationResponse, SessionScope},
    directory::{DirectoryAction, DirectoryResponse},
    handoff::{HandoffOffer, OFFER_BYTES},
};
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

fn unix_now() -> Result<u64, Failure> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Failure::Local)?
        .as_secs())
}

fn absolute_file(raw: &str) -> Result<&Path, Failure> {
    let path = Path::new(raw.trim());
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(Failure::Input("Enter the full path to the transfer file."));
    }
    Ok(path)
}

fn parse_offer(text: &str) -> Result<HandoffOffer, Failure> {
    let invalid = || Failure::Input("Paste the transfer code from the destination device.");
    let raw = text.trim().as_bytes();
    if raw.len() != 2 * OFFER_BYTES {
        return Err(invalid());
    }
    let mut bytes = [0; OFFER_BYTES];
    for (byte, hex) in bytes.iter_mut().zip(raw.as_chunks::<2>().0) {
        let hex = std::str::from_utf8(hex).map_err(|_| invalid())?;
        *byte = u8::from_str_radix(hex, 16).map_err(|_| invalid())?;
    }
    HandoffOffer::decode(&bytes).map_err(|_| invalid())
}

fn archive_path(database: &Path, offer: &HandoffOffer) -> PathBuf {
    database.with_extension(format!("{}.handoff", hex(offer.operation.as_bytes())))
}

fn local(error: mestor_messaging::Error) -> Failure {
    use mestor_messaging::Error;
    match error {
        Error::Capacity => Failure::Input("This chat store exceeds the 32 MiB transfer limit."),
        Error::Identity | Error::Protection => Failure::Trust,
        Error::Conflict => Failure::Input("A different transfer is already saved on this device."),
        _ => Failure::Local,
    }
}

impl<P: DeviceProtector> AccountClient<P> {
    pub(super) async fn handoff_directory(
        &mut self,
        action: DirectoryAction,
    ) -> Result<DirectoryResponse, Failure> {
        let signed = self.session.as_ref().ok_or(Failure::Login)?;
        let (mut exchange, binding) = connect(&self.tor, &self.endpoint).await?;
        let request = signed
            .session
            .directory_request_with_device(binding, action, &mut self.vault, &signed.slot)
            .map_err(|_| Failure::Local)?;
        match exchange.auth(request).await? {
            AuthenticationResponse::Directory(reply) => Ok(reply),
            _ => Err(Failure::Protocol),
        }
    }

    pub(super) fn handoff_view(&self, notice: &'static str) -> Result<View, Failure> {
        let path = self.chat_path()?;
        let frozen = Messaging::frozen_handoff(&path).map_err(local)?;
        Ok(View::Handoff {
            frozen: frozen.is_some(),
            notice,
        })
    }

    pub(super) async fn export_handoff(
        &mut self,
        code: &str,
        output: &str,
    ) -> Result<View, Failure> {
        let output = absolute_file(output)?;
        if output.exists() {
            return Err(Failure::Input("Choose a new transfer file."));
        }
        let path = self.chat_path()?;
        let frozen = Messaging::frozen_handoff(&path).map_err(local)?;
        let offer = match frozen {
            Some(offer) if code.trim().is_empty() => offer,
            _ => parse_offer(code)?,
        };
        let signed = self.session.as_ref().ok_or(Failure::Login)?;
        let service = signed.service;
        let account = signed.session.account();
        let storage = self
            .vault
            .messaging_storage_key(&signed.slot)
            .map_err(|_| Failure::Local)?;
        let identity = Messaging::saved_identity(&path, &service, account)
            .map_err(local)?
            .ok_or(Failure::Input(
                "Set up Conversations before exporting a transfer.",
            ))?;
        let lookup = DirectoryAction::LookupMessaging {
            account,
            ownership_key: *identity.owner_key(),
        };
        let DirectoryResponse::MessagingIdentity(active) = self.handoff_directory(lookup).await?
        else {
            return Err(Failure::Protocol);
        };
        if active.as_bytes() != &identity.certificate() {
            return Err(Failure::Trust);
        }
        self.chat = None;
        let archive = archive_path(&path, &offer);
        let digest = Messaging::export_handoff(
            &path,
            &service,
            &identity,
            &storage,
            &offer,
            &archive,
            unix_now()?,
        )
        .map_err(local)?;
        let action = DirectoryAction::PrepareHandoff {
            operation: offer.operation,
            expected_generation: offer.source_generation,
            destination_key: offer.destination_device,
            archive_digest: digest,
        };
        if !matches!(
            self.handoff_directory(action).await?,
            DirectoryResponse::HandoffPrepared { .. }
        ) {
            return Err(Failure::Protocol);
        }
        Messaging::copy_handoff(&archive, output).map_err(local)?;
        self.handoff_view("Transfer file saved. Open it on the destination device to finish.")
    }

    pub(super) async fn cancel_handoff(&mut self) -> Result<View, Failure> {
        let path = self.chat_path()?;
        if let Some(offer) = Messaging::frozen_handoff(&path).map_err(local)? {
            if self
                .handoff_directory(DirectoryAction::CancelHandoff {
                    operation: offer.operation,
                })
                .await?
                != DirectoryResponse::HandoffCancelled
            {
                return Err(Failure::Protocol);
            }
            Messaging::cancel_handoff(&path, &offer).map_err(local)?;
            let _ = std::fs::remove_file(archive_path(&path, &offer));
        }
        self.handoff_view("Transfer cancelled. Conversations can resume on this device.")
    }

    pub(super) async fn import_handoff(&mut self, input: &str) -> Result<View, Failure> {
        let path = self.chat_slot_path()?;
        let signed = self.session.as_ref().ok_or(Failure::Login)?;
        if signed.session.scope() != SessionScope::Recovery {
            return Err(Failure::Login);
        }
        let owner = self.replacement_owner.as_ref().ok_or(Failure::Backup)?;
        let staged = if input.trim().is_empty() {
            Messaging::staged_handoff(&path)
                .map_err(local)?
                .ok_or(Failure::Input(
                    "Choose the transfer file from the source device.",
                ))?
        } else {
            let storage = self
                .vault
                .messaging_storage_key(&signed.slot)
                .map_err(|_| Failure::Local)?;
            Messaging::install_handoff(
                absolute_file(input)?,
                &path,
                &signed.service,
                signed.session.account(),
                (
                    &owner.public_key().map_err(|_| Failure::Backup)?,
                    &signed.device_key,
                ),
                &storage,
                unix_now()?,
            )
            .map_err(local)?
        };
        let change = owner
            .authorize_replacement(&signed.session, staged.operation)
            .map_err(|_| Failure::Backup)?;
        let (mut exchange, binding) = connect(&self.tor, &self.endpoint).await?;
        let request = signed
            .session
            .handoff_request_with_device(
                binding,
                change.clone(),
                staged.archive_digest,
                &mut self.vault,
                &signed.slot,
            )
            .map_err(|_| Failure::Backup)?;
        match exchange.auth(request).await? {
            AuthenticationResponse::DeviceReplaced(generation)
                if generation == change.expected_generation + 1 =>
            {
                self.lock();
                Ok(View::SignedOut(
                    "Conversations transferred. Sign in again to open them.",
                ))
            }
            _ => Err(Failure::Protocol),
        }
    }

    pub(super) async fn discard_handoff(&mut self) -> Result<View, Failure> {
        let path = self.chat_slot_path()?;
        let signed = self.session.as_ref().ok_or(Failure::Login)?;
        if signed.session.scope() != SessionScope::Recovery {
            return Err(Failure::Login);
        }
        let staged = Messaging::staged_handoff(&path)
            .map_err(local)?
            .ok_or(Failure::Local)?;
        if self
            .handoff_directory(DirectoryAction::CancelHandoff {
                operation: staged.operation,
            })
            .await?
            != DirectoryResponse::HandoffCancelled
        {
            return Err(Failure::Protocol);
        }
        std::fs::remove_file(path).map_err(|_| Failure::Local)?;
        self.lock();
        Ok(View::SignedOut(
            "Saved transfer discarded. Sign in again to start another transfer.",
        ))
    }

    pub(super) async fn verify_installed_handoff(
        &mut self,
        staged: StagedHandoff,
    ) -> Result<(), Failure> {
        let action = DirectoryAction::VerifyHandoff {
            operation: staged.operation,
            archive_digest: staged.archive_digest,
        };
        if self.handoff_directory(action).await? == DirectoryResponse::HandoffActive {
            Ok(())
        } else {
            Err(Failure::Trust)
        }
    }
}
