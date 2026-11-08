//! Authenticated mutations in the debug qualification service.
use crate::{
    captcha::unix_seconds,
    db::{Database, DbError},
    login::{live_session, revoke_account_sessions, wire_error},
};
use mestor_authentication::opaque::{QualificationSetup, registration_record, verify_device};
use mestor_protocol::{
    account::FlowId,
    authentication::{AuthenticationResponse, DeviceReplacement, SessionScope, SessionToken},
    error::ErrorCode,
    password_change::{PasswordBasis, PasswordBegin, PasswordCommit},
    registration::BACKUP_FORMAT,
};
use mestor_service_channel::BoundContext;
use rusqlite::{OptionalExtension, Transaction, params};

mod recovery;
pub(crate) use recovery::{OpenReset, PendingReset, install_recovery, reset_receipt};

const DEVICE_REPLACEMENT: i64 = 2;
const PASSWORD_ROTATION: i64 = 3;
const MAX_RECEIPTS_PER_KIND: i64 = 256;
const RECEIPT_TTL_SECONDS: i64 = 600;

struct ReceiptKey {
    kind: i64,
    token_hash: [u8; 32],
    operation: FlowId,
    account: FlowId,
    digest: [u8; 32],
}

impl ReceiptKey {
    fn lookup(&self, tx: &Transaction<'_>, now: i64) -> Result<Option<i64>, DbError> {
        let generation: Option<i64> = tx
            .query_row(
                "SELECT CASE WHEN kind = ?4 AND request_digest = ?5 AND account_id = ?6
                            THEN coalesce(device_generation, 0) ELSE 0 END
                 FROM operation_receipts
                 WHERE scope_hash = ?1 AND operation_id = ?2 AND created_at <= ?3 AND expires_at > ?3
                   AND result_code = 0 AND EXISTS (
                       SELECT 1 FROM accounts a WHERE a.account_id = operation_receipts.account_id AND a.deleted_at IS NULL
                   )",
                params![self.token_hash, self.operation.as_bytes(), now, self.kind, self.digest,
                    self.account.as_bytes()],
                |row| row.get(0),
            )
            .optional()?;
        if generation == Some(0) {
            return Err(DbError::AuthorizationRejected);
        }
        Ok(generation)
    }

    fn store(
        &self,
        tx: &Transaction<'_>,
        now: i64,
        revision: i64,
        generation: i64,
    ) -> Result<(), DbError> {
        tx.execute(
            "DELETE FROM operation_receipts WHERE (scope_hash, operation_id) IN (
                SELECT scope_hash, operation_id FROM operation_receipts
                WHERE kind = ?1 AND expires_at <= ?2 ORDER BY expires_at LIMIT 32
            )",
            params![self.kind, now],
        )?;
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM operation_receipts WHERE kind = ?1",
            [self.kind],
            |row| row.get(0),
        )?;
        if count >= MAX_RECEIPTS_PER_KIND {
            return Err(DbError::Busy);
        }
        let expires = now
            .checked_add(RECEIPT_TTL_SECONDS)
            .ok_or(DbError::Storage)?;
        tx.execute(
            "INSERT INTO operation_receipts
             (scope_hash, operation_id, kind, request_digest, account_id, account_revision,
              device_generation, result_code, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9)",
            params![
                self.token_hash,
                self.operation.as_bytes(),
                self.kind,
                self.digest,
                self.account.as_bytes(),
                revision,
                generation,
                now,
                expires
            ],
        )?;
        Ok(())
    }
}

pub(crate) async fn replace_device(
    database: &Database,
    binding: BoundContext,
    token: SessionToken,
    change: DeviceReplacement,
    handoff: Option<[u8; 32]>,
    proof: [u8; 64],
) -> Result<AuthenticationResponse, ErrorCode> {
    verify_device(
        &change.device_key,
        &change.device_message_for_commit(binding.as_bytes(), &token, handoff.as_ref()),
        &proof,
    )
    .map_err(|_| ErrorCode::AuthenticationRejected)?;
    let owner_message = change.ownership_message(binding.service_identity());
    let key = ReceiptKey {
        kind: DEVICE_REPLACEMENT,
        token_hash: token.digest(),
        operation: change.operation,
        account: change.account,
        digest: change.commit_digest(handoff.as_ref()),
    };
    let generation = database.transaction(move |tx| {
        let now = unix_seconds()?;
        if let Some(generation) = key.lookup(tx, now)? {
            return Ok(generation);
        }
        let live = live_session(tx, &key.token_hash, now)?;
        if live.scope != SessionScope::Recovery || live.account != change.account || live.key != change.device_key
            || u64::try_from(live.credential_revision).ok() != Some(change.credential_revision)
        {
            return Err(DbError::AuthorizationRejected);
        }
        let (revision, owner, backup_revision, current_generation): (i64, [u8; 32], i64, i64) = tx.query_row(
            "SELECT a.revision, i.ownership_public_key, b.revision,
                    (SELECT max(generation) FROM device_authorizations WHERE account_id = a.account_id)
             FROM accounts a JOIN public_identities i USING (account_id)
             JOIN identity_backups b USING (account_id)
             WHERE a.account_id = ?1 AND i.format = 1 AND b.format = ?2 AND b.credential_revision = ?3",
            params![change.account.as_bytes(), BACKUP_FORMAT, live.credential_revision],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).optional()?.ok_or(DbError::AuthorizationRejected)?;
        if u64::try_from(current_generation).ok() != Some(change.expected_generation)
            || u64::try_from(backup_revision).ok() != Some(change.backup_revision)
        {
            return Err(DbError::AuthorizationRejected);
        }
        verify_device(&owner, &owner_message, &change.ownership_proof).map_err(|_| DbError::AuthorizationRejected)?;
        let generation = current_generation.checked_add(1).ok_or(DbError::Storage)?;
        let revision = revision.checked_add(1).ok_or(DbError::Storage)?;
        if let Some(archive) = handoff {
            let prepared: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM device_handoffs WHERE account_id = ?1 AND source_generation = ?2
                  AND operation = ?3 AND destination_key = ?4 AND archive_digest = ?5 AND expires_at > ?6)
                 AND NOT EXISTS(SELECT 1 FROM mailbox_provider_preferences WHERE account_id = ?1)",
                params![change.account.as_bytes(), current_generation, change.operation.as_bytes(),
                    change.device_key, archive, now],
                |row| row.get(0),
            )?;
            if !prepared {
                return Err(DbError::AuthorizationRejected);
            }
            move_authorization(tx, &change, current_generation, generation, now, &archive)?;
        } else {
            replace_authorization(tx, change.account, change.device_key, now, generation)?;
        }
        tx.execute("DELETE FROM device_handoffs WHERE account_id = ?1", [change.account.as_bytes()])?;
        tx.execute("UPDATE accounts SET revision = ?1 WHERE account_id = ?2", params![revision, change.account.as_bytes()])?;
        revoke_account_sessions(tx, change.account, now)?;
        key.store(tx, now, revision, generation)?;
        Ok(generation)
    }).await.map_err(wire_error)?;
    Ok(AuthenticationResponse::DeviceReplaced(
        generation.try_into().map_err(|_| ErrorCode::Internal)?,
    ))
}

pub(crate) struct PendingPassword {
    binding: BoundContext,
    token: SessionToken,
    basis: PasswordBasis,
}

impl PendingPassword {
    pub(crate) async fn start(
        database: &Database,
        setup: &QualificationSetup,
        binding: BoundContext,
        token: SessionToken,
        begin: PasswordBegin,
        proof: [u8; 64],
    ) -> Result<(AuthenticationResponse, Self), ErrorCode> {
        verify_device(
            &begin.basis.device_key,
            &begin.device_message(binding.as_bytes(), &token),
            &proof,
        )
        .map_err(|_| ErrorCode::AuthenticationRejected)?;
        let hash = token.digest();
        let basis = begin.basis.clone();
        let owner_message = begin.ownership_message(binding.service_identity());
        database
            .transaction(move |tx| {
                let state = password_state(tx, &hash, &basis, unix_seconds()?)?;
                verify_device(&state.owner, &owner_message, &begin.ownership_proof)
                    .map_err(|_| DbError::AuthorizationRejected)
            })
            .await
            .map_err(wire_error)?;
        let opaque = setup
            .registration_response(&binding, begin.basis.account, &begin.opaque)
            .map_err(|_| ErrorCode::AuthenticationRejected)?;
        Ok((
            AuthenticationResponse::PasswordPrepared(opaque),
            Self {
                binding,
                token,
                basis: begin.basis,
            },
        ))
    }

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
        commit_password(database, self.binding, token, change, proof, true).await
    }
}

pub(crate) async fn password_receipt(
    database: &Database,
    binding: BoundContext,
    token: SessionToken,
    change: PasswordCommit,
    proof: [u8; 64],
) -> Result<AuthenticationResponse, ErrorCode> {
    commit_password(database, binding, token, change, proof, false).await
}

async fn commit_password(
    database: &Database,
    binding: BoundContext,
    token: SessionToken,
    change: PasswordCommit,
    proof: [u8; 64],
    prepared: bool,
) -> Result<AuthenticationResponse, ErrorCode> {
    verify_device(
        &change.basis.device_key,
        &change.device_message(binding.as_bytes(), &token),
        &proof,
    )
    .map_err(|_| ErrorCode::AuthenticationRejected)?;
    let owner_message = change.ownership_message(binding.service_identity());
    let key = ReceiptKey {
        kind: PASSWORD_ROTATION,
        token_hash: token.digest(),
        operation: change.basis.operation,
        account: change.basis.account,
        digest: change.digest(),
    };
    let revision = database
        .transaction(move |tx| {
            let now = unix_seconds()?;
            if key.lookup(tx, now)?.is_some() {
                return change
                    .basis
                    .credential_revision
                    .checked_add(1)
                    .ok_or(DbError::Sqlite);
            }
            if !prepared || change.backup[0] != BACKUP_FORMAT {
                return Err(DbError::AuthorizationRejected);
            }
            let state = password_state(tx, &key.token_hash, &change.basis, now)?;
            verify_device(&state.owner, &owner_message, &change.ownership_proof)
                .map_err(|_| DbError::AuthorizationRejected)?;
            write_password(tx, &key, &change, &state, now, state.generation)
        })
        .await
        .map_err(wire_error)?;
    Ok(AuthenticationResponse::PasswordChanged(revision))
}

struct PasswordState {
    owner: [u8; 32],
    account_revision: i64,
    generation: i64,
    backup_revision: i64,
    credential_revision: i64,
}

fn replace_authorization(
    tx: &Transaction<'_>,
    account: FlowId,
    key: [u8; 32],
    now: i64,
    generation: i64,
) -> Result<(), DbError> {
    tx.execute(
        "UPDATE device_authorizations SET revoked_at = max(?1, authorized_at)
         WHERE account_id = ?2 AND revoked_at IS NULL",
        params![now, account.as_bytes()],
    )?;
    tx.execute(
        "INSERT INTO device_authorizations (account_id, generation, device_public_key, authorized_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![account.as_bytes(), generation, key, now],
    )?;
    Ok(())
}

fn move_authorization(
    tx: &Transaction<'_>,
    change: &DeviceReplacement,
    source: i64,
    generation: i64,
    now: i64,
    archive: &[u8; 32],
) -> Result<(), DbError> {
    let account = change.account.as_bytes();
    // Stage the destination row as inactive until the source has been
    // revoked. The generation FK can then be updated before revocation
    // triggers remove the source's remaining generation-owned rows.
    tx.execute(
        "INSERT INTO device_authorizations
          (account_id, generation, device_public_key, authorized_at, revoked_at, handoff_operation, handoff_digest)
         VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6)",
        params![account, generation, change.device_key, now, change.operation.as_bytes(), archive],
    )?;
    let moved = tx.execute(
        "UPDATE messaging_certificates SET generation = ?3 WHERE account_id = ?1 AND generation = ?2",
        params![account, source, generation],
    )?;
    if moved != 1 {
        return Err(DbError::AuthorizationRejected);
    }
    for sql in [
        "UPDATE mailbox_capabilities SET generation = ?3 WHERE owner = ?1 AND generation = ?2
            AND scope IN (1, 2) AND revoked = 0",
        "INSERT INTO prekey_heads SELECT owner, ?3, last_id FROM prekey_heads WHERE owner = ?1 AND generation = ?2",
        "UPDATE prekey_bundles SET generation = ?3 WHERE owner = ?1 AND generation = ?2",
    ] {
        tx.execute(sql, params![account, source, generation])?;
    }
    let retired = tx.execute(
        "UPDATE device_authorizations SET revoked_at = max(?3, authorized_at)
         WHERE account_id = ?1 AND generation = ?2 AND revoked_at IS NULL",
        params![account, source, now],
    )?;
    if retired != 1 {
        return Err(DbError::AuthorizationRejected);
    }
    tx.execute(
        "UPDATE device_authorizations SET revoked_at = NULL WHERE account_id = ?1 AND generation = ?2",
        params![account, generation],
    )?;
    Ok(())
}

fn write_password(
    tx: &Transaction<'_>,
    key: &ReceiptKey,
    change: &PasswordCommit,
    state: &PasswordState,
    now: i64,
    generation: i64,
) -> Result<u64, DbError> {
    let credential =
        registration_record(&change.upload).map_err(|_| DbError::AuthorizationRejected)?;
    let new_credential = state
        .credential_revision
        .checked_add(1)
        .ok_or(DbError::Storage)?;
    let new_backup = state
        .backup_revision
        .checked_add(1)
        .ok_or(DbError::Storage)?;
    let new_account = state
        .account_revision
        .checked_add(1)
        .ok_or(DbError::Storage)?;
    tx.execute(
        "UPDATE opaque_credentials SET revision = ?1, record = ?2 WHERE account_id = ?3",
        params![new_credential, credential, key.account.as_bytes()],
    )?;
    tx.execute(
        "UPDATE identity_backups SET revision = ?1, credential_revision = ?2, encrypted_envelope = ?3
         WHERE account_id = ?4",
        params![new_backup, new_credential, change.backup.as_slice(), key.account.as_bytes()],
    )?;
    tx.execute(
        "UPDATE accounts SET revision = ?1 WHERE account_id = ?2",
        params![new_account, key.account.as_bytes()],
    )?;
    tx.execute(
        "DELETE FROM recovery_keys WHERE account_id = ?1",
        [key.account.as_bytes()],
    )?;
    revoke_account_sessions(tx, key.account, now)?;
    key.store(tx, now, new_account, generation)?;
    u64::try_from(new_credential).map_err(|_| DbError::Sqlite)
}

fn password_state(
    tx: &Transaction<'_>,
    token_hash: &[u8; 32],
    basis: &PasswordBasis,
    now: i64,
) -> Result<PasswordState, DbError> {
    let live = live_session(tx, token_hash, now)?;
    if live.scope != SessionScope::Device
        || live.account != basis.account
        || live.key != basis.device_key
        || u64::try_from(live.credential_revision).ok() != Some(basis.credential_revision)
    {
        return Err(DbError::AuthorizationRejected);
    }
    let state = tx
        .query_row(
            "SELECT i.ownership_public_key, a.revision, d.generation, b.revision
         FROM accounts a JOIN public_identities i USING (account_id)
         JOIN identity_backups b USING (account_id)
         JOIN device_authorizations d USING (account_id)
         WHERE a.account_id = ?1 AND i.format = 1 AND b.format = ?2 AND b.credential_revision = ?3
           AND d.revoked_at IS NULL AND d.device_public_key = ?4",
            params![
                basis.account.as_bytes(),
                BACKUP_FORMAT,
                live.credential_revision,
                basis.device_key
            ],
            |row| {
                Ok(PasswordState {
                    owner: row.get(0)?,
                    account_revision: row.get(1)?,
                    generation: row.get(2)?,
                    backup_revision: row.get(3)?,
                    credential_revision: live.credential_revision,
                })
            },
        )
        .optional()?
        .ok_or(DbError::AuthorizationRejected)?;
    if u64::try_from(state.generation).ok() != Some(basis.generation)
        || u64::try_from(state.backup_revision).ok() != Some(basis.backup_revision)
    {
        return Err(DbError::AuthorizationRejected);
    }
    Ok(state)
}
