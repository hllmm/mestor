use super::{
    PasswordState, ReceiptKey, live_session, replace_authorization, unix_seconds, wire_error,
    write_password,
};
use crate::db::{Database, DbError};
use mestor_authentication::opaque::{QualificationSetup, verify_device};
use mestor_protocol::{
    account::FlowId,
    authentication::{AuthenticationResponse, SessionScope, SessionToken},
    error::ErrorCode,
    password_change::{PasswordBasis, PasswordBegin, PasswordCommit},
    recovery::{
        RECOVERY_BYTES, RECOVERY_FORMAT, RecoveryRecord, RecoveryResponse, ResetChallenge,
        recovery_begin_message, recovery_locator, reset_device_message, reset_owner_message,
    },
    registration::{BACKUP_FORMAT, QUALIFICATION_SUITE},
};
use mestor_service_channel::BoundContext;
use rusqlite::{OptionalExtension, Transaction, params};

const RECOVERY_RESET: i64 = 4;

pub(crate) async fn install_recovery(
    database: &Database,
    binding: BoundContext,
    token: SessionToken,
    record: RecoveryRecord,
    proof: [u8; 64],
) -> Result<AuthenticationResponse, ErrorCode> {
    if record.envelope[0] != RECOVERY_FORMAT || record.verifier == [0; 32] {
        return Err(ErrorCode::AuthenticationRejected);
    }
    let owner_message = record.ownership_message(binding.service_identity());
    let device_message =
        record.device_message(binding.service_identity(), binding.as_bytes(), &token);
    database.transaction(move |tx| {
        let live = live_session(tx, &token.digest(), unix_seconds()?)?;
        if live.scope != SessionScope::Device || live.account != record.account
            || u64::try_from(live.credential_revision).ok() != Some(record.credential_revision)
        {
            return Err(DbError::AuthorizationRejected);
        }
        verify_device(&live.key, &device_message, &proof).map_err(|_| DbError::AuthorizationRejected)?;
        let owner: [u8; 32] = tx.query_row(
            "SELECT ownership_public_key FROM public_identities WHERE account_id = ?1 AND format = 1",
            [record.account.as_bytes()], |row| row.get(0),
        ).optional()?.ok_or(DbError::AuthorizationRejected)?;
        verify_device(&owner, &owner_message, &record.ownership_proof).map_err(|_| DbError::AuthorizationRejected)?;
        let locator = recovery_locator(&record.verifier);
        let changed = tx.execute(
            "INSERT INTO recovery_keys (account_id, credential_revision, locator, verifier, encrypted_envelope)
             VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(account_id) DO NOTHING",
            params![record.account.as_bytes(), live.credential_revision, locator, record.verifier, record.envelope],
        )?;
        if changed == 0 {
            let same: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM recovery_keys WHERE account_id = ?1 AND credential_revision = ?2
                    AND verifier = ?3 AND encrypted_envelope = ?4)",
                params![record.account.as_bytes(), live.credential_revision, record.verifier, record.envelope],
                |row| row.get(0),
            )?;
            if !same {
                return Err(DbError::AuthorizationRejected);
            }
        }
        Ok(AuthenticationResponse::Recovery(RecoveryResponse::Installed))
    }).await.map_err(wire_error)
}

struct ResetSnapshot {
    state: PasswordState,
    verifier: [u8; 32],
    envelope: [u8; RECOVERY_BYTES],
}

fn snapshot(
    tx: &Transaction<'_>,
    account: FlowId,
    locator: &[u8; 32],
) -> Result<ResetSnapshot, DbError> {
    tx.query_row(
        "SELECT i.ownership_public_key, a.revision,
                (SELECT max(generation) FROM device_authorizations WHERE account_id = a.account_id),
                b.revision, c.revision, r.verifier, r.encrypted_envelope
         FROM recovery_keys r JOIN accounts a USING (account_id)
         JOIN opaque_credentials c USING (account_id)
         JOIN identity_backups b USING (account_id)
         JOIN public_identities i USING (account_id)
         WHERE r.locator = ?1 AND r.account_id = ?2 AND a.deleted_at IS NULL
            AND r.credential_revision = c.revision AND b.credential_revision = c.revision
            AND i.format = 1 AND b.format = ?3 AND c.suite = ?4",
        params![
            locator,
            account.as_bytes(),
            BACKUP_FORMAT,
            QUALIFICATION_SUITE
        ],
        |row| {
            Ok(ResetSnapshot {
                state: PasswordState {
                    owner: row.get(0)?,
                    account_revision: row.get(1)?,
                    generation: row.get(2)?,
                    backup_revision: row.get(3)?,
                    credential_revision: row.get(4)?,
                },
                verifier: row.get(5)?,
                envelope: row.get(6)?,
            })
        },
    )
    .optional()?
    .ok_or(DbError::AuthorizationRejected)
}

pub(crate) struct OpenReset {
    binding: BoundContext,
    token: SessionToken,
    account: FlowId,
    candidate: [u8; 32],
    snapshot: ResetSnapshot,
}

impl OpenReset {
    pub(crate) async fn start(
        database: &Database,
        binding: BoundContext,
        account: FlowId,
        locator: [u8; 32],
        candidate: [u8; 32],
    ) -> Result<(AuthenticationResponse, Self), ErrorCode> {
        if candidate == [0; 32] {
            return Err(ErrorCode::AuthenticationRejected);
        }
        let snapshot = database
            .transaction(move |tx| snapshot(tx, account, &locator))
            .await
            .map_err(wire_error)?;
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| ErrorCode::Internal)?;
        let token = SessionToken::new(nonce).map_err(|_| ErrorCode::Internal)?;
        let reply = ResetChallenge {
            token: token.clone(),
            owner: snapshot.state.owner,
            envelope: snapshot.envelope,
            generation: snapshot
                .state
                .generation
                .try_into()
                .map_err(|_| ErrorCode::Internal)?,
            backup_revision: snapshot
                .state
                .backup_revision
                .try_into()
                .map_err(|_| ErrorCode::Internal)?,
            credential_revision: snapshot
                .state
                .credential_revision
                .try_into()
                .map_err(|_| ErrorCode::Internal)?,
        };
        Ok((
            AuthenticationResponse::Recovery(RecoveryResponse::Challenge(reply)),
            Self {
                binding,
                token,
                account,
                candidate,
                snapshot,
            },
        ))
    }

    pub(crate) async fn prepare(
        self,
        database: &Database,
        setup: &QualificationSetup,
        begin: PasswordBegin,
        device_proof: [u8; 64],
        recovery_proof: [u8; 64],
    ) -> Result<(AuthenticationResponse, PendingReset), ErrorCode> {
        if begin.basis.account != self.account
            || begin.basis.device_key != self.candidate
            || !matches_snapshot(&begin.basis, &self.snapshot.state)
        {
            return Err(ErrorCode::AuthenticationRejected);
        }
        let context = self.binding.as_bytes();
        let verify = |key, message: [u8; 32], proof| {
            verify_device(key, &message, proof).map_err(|_| ErrorCode::AuthenticationRejected)
        };
        verify(
            &self.candidate,
            begin.device_message(context, &self.token),
            &device_proof,
        )?;
        verify(
            &self.snapshot.verifier,
            recovery_begin_message(&begin, context, &self.token),
            &recovery_proof,
        )?;
        verify(
            &self.snapshot.state.owner,
            begin.ownership_message(self.binding.service_identity()),
            &begin.ownership_proof,
        )?;
        let account = self.account;
        let verifier = self.snapshot.verifier;
        let locator = recovery_locator(&verifier);
        let basis = begin.basis.clone();
        let owner = self.snapshot.state.owner;
        database
            .transaction(move |tx| {
                let current = snapshot(tx, account, &locator)?;
                if current.verifier != verifier
                    || current.state.owner != owner
                    || !matches_snapshot(&basis, &current.state)
                {
                    return Err(DbError::AuthorizationRejected);
                }
                Ok(())
            })
            .await
            .map_err(wire_error)?;
        let opaque = setup
            .registration_response(&self.binding, self.account, &begin.opaque)
            .map_err(|_| ErrorCode::AuthenticationRejected)?;
        Ok((
            AuthenticationResponse::PasswordPrepared(opaque),
            PendingReset {
                binding: self.binding,
                token: self.token,
                basis: begin.basis,
                verifier: self.snapshot.verifier,
            },
        ))
    }
}

pub(crate) struct PendingReset {
    binding: BoundContext,
    token: SessionToken,
    basis: PasswordBasis,
    verifier: [u8; 32],
}

impl PendingReset {
    pub(crate) async fn finish(
        self,
        database: &Database,
        token: SessionToken,
        change: PasswordCommit,
        proof: [u8; 64],
    ) -> Result<AuthenticationResponse, ErrorCode> {
        if self.token != token || self.basis != change.basis {
            return Err(ErrorCode::AuthenticationRejected);
        }
        commit(
            database,
            self.binding,
            token,
            change,
            proof,
            Some(self.verifier),
        )
        .await
    }
}

pub(crate) async fn reset_receipt(
    database: &Database,
    binding: BoundContext,
    token: SessionToken,
    change: PasswordCommit,
    proof: [u8; 64],
) -> Result<AuthenticationResponse, ErrorCode> {
    commit(database, binding, token, change, proof, None).await
}

async fn commit(
    database: &Database,
    binding: BoundContext,
    token: SessionToken,
    change: PasswordCommit,
    proof: [u8; 64],
    verifier: Option<[u8; 32]>,
) -> Result<AuthenticationResponse, ErrorCode> {
    verify_device(
        &change.basis.device_key,
        &reset_device_message(&change, binding.as_bytes(), &token),
        &proof,
    )
    .map_err(|_| ErrorCode::AuthenticationRejected)?;
    let owner_message = reset_owner_message(&change, binding.service_identity());
    let key = ReceiptKey {
        kind: RECOVERY_RESET,
        token_hash: token.digest(),
        operation: change.basis.operation,
        account: change.basis.account,
        digest: change.digest(),
    };
    let generation = database
        .transaction(move |tx| {
            let now = unix_seconds()?;
            if let Some(generation) = key.lookup(tx, now)? {
                return Ok(generation);
            }
            let verifier = verifier.ok_or(DbError::AuthorizationRejected)?;
            let current = snapshot(tx, key.account, &recovery_locator(&verifier))?;
            if current.verifier != verifier
                || !matches_snapshot(&change.basis, &current.state)
                || change.backup[0] != BACKUP_FORMAT
            {
                return Err(DbError::AuthorizationRejected);
            }
            verify_device(
                &current.state.owner,
                &owner_message,
                &change.ownership_proof,
            )
            .map_err(|_| DbError::AuthorizationRejected)?;
            let generation = current
                .state
                .generation
                .checked_add(1)
                .ok_or(DbError::Storage)?;
            replace_authorization(tx, key.account, change.basis.device_key, now, generation)?;
            write_password(tx, &key, &change, &current.state, now, generation)?;
            Ok(generation)
        })
        .await
        .map_err(wire_error)?;
    Ok(AuthenticationResponse::Recovery(RecoveryResponse::Reset {
        generation: generation.try_into().map_err(|_| ErrorCode::Internal)?,
    }))
}

fn matches_snapshot(basis: &PasswordBasis, state: &PasswordState) -> bool {
    u64::try_from(state.generation).ok() == Some(basis.generation)
        && u64::try_from(state.backup_revision).ok() == Some(basis.backup_revision)
        && u64::try_from(state.credential_revision).ok() == Some(basis.credential_revision)
}
