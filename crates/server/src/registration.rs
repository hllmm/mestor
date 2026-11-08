//! Synthetic account enrollment exercised by the private TLS test harness.
use crate::{
    account_changes::{
        OpenReset, PendingPassword, PendingReset, install_recovery, password_receipt,
        replace_device, reset_receipt,
    },
    captcha::{CaptchaService, check_grant, consume_grant, unix_seconds},
    db::{Database, DbError},
    directory::{DirectoryBudget, directory_action},
    login::{LoginAttempt, LoginBudget, session_action},
    mailbox::{self, Limits},
};
use mestor_authentication::opaque::{QualificationSetup, credential_record};
use mestor_protocol::{
    account::FlowId,
    authentication::{AuthenticationRequest, AuthenticationResponse},
    error::ErrorCode,
    mailbox::{MailboxRequest, MailboxResponse},
    recovery::RecoveryRequest,
    registration::{
        BACKUP_FORMAT, QUALIFICATION_SUITE, ReceiptQuery, RegisterBegin, RegisterFinish,
        RegistrationRequest, RegistrationResponse, channel_confirmation, request_digest,
    },
};
use mestor_service_channel::BoundContext;
use rusqlite::{OptionalExtension, params};
use std::sync::Arc;
use tokio::time::{Duration, Instant};

const RECEIPT_TTL_SECONDS: i64 = 600;
const MAX_RECEIPTS: i64 = 256;
const FINISH_DEADLINE: Duration = Duration::from_secs(30);

pub struct RegistrationService {
    database: Arc<Database>,
    setup: QualificationSetup,
    login_budget: LoginBudget,
    directory_budget: Arc<DirectoryBudget>,
}

impl RegistrationService {
    pub fn new(database: Arc<Database>, setup: QualificationSetup) -> Self {
        Self {
            database,
            setup,
            login_budget: LoginBudget::default(),
            directory_budget: Arc::new(DirectoryBudget::default()),
        }
    }

    pub(crate) fn public_key(&self) -> [u8; 32] {
        self.setup.public_key()
    }

    pub(crate) fn captcha(&self) -> CaptchaService {
        CaptchaService::new(Arc::clone(&self.database))
    }

    pub(crate) async fn cleanup_until(
        &self,
        shutdown: impl std::future::Future<Output = ()>,
        limits: Limits,
    ) {
        let cleanup = async {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                match self.database.purge_deleted_batch().await {
                    Ok(_) | Err(DbError::Busy) => {}
                    Err(_) => tracing::warn!("account cleanup batch failed"),
                }
                match mailbox::expire(&self.database, limits).await {
                    Ok(()) | Err(DbError::Busy) => {}
                    Err(_) => tracing::warn!("mailbox expiry batch failed"),
                }
            }
        };
        tokio::select! {
            biased;
            _ = shutdown => {}
            _ = cleanup => {}
        }
    }

    pub(crate) fn session(self: &Arc<Self>, binding: BoundContext) -> QualificationSession {
        QualificationSession {
            service: Arc::clone(self),
            state: State::Fresh(channel_confirmation(binding.as_bytes()), binding),
        }
    }

    async fn commit(
        &self,
        begin: RegisterBegin,
        finish: RegisterFinish,
    ) -> Result<FlowId, DbError> {
        let record = credential_record(&finish).map_err(|_| DbError::AuthorizationRejected)?;
        let digest = request_digest(&begin, &finish);
        self.database.transaction(move |tx| {
            let now = unix_seconds()?;
            let expires = now.checked_add(RECEIPT_TTL_SECONDS).ok_or(DbError::Storage)?;
            let scope = begin.scope.commitment();
            let operation = begin.scope.operation();
            let account = finish.account.as_bytes();
            tx.execute(
                "DELETE FROM operation_receipts WHERE (scope_hash, operation_id) IN (
                    SELECT scope_hash, operation_id FROM operation_receipts
                    WHERE kind = 1 AND expires_at <= ?1 ORDER BY expires_at LIMIT 32
                )", [now],
            )?;
            let count: i64 = tx.query_row(
                "SELECT count(*) FROM operation_receipts WHERE kind = 1", [], |row| row.get(0),
            )?;
            if count >= MAX_RECEIPTS {
                return Err(DbError::Busy);
            }
            consume_grant(tx, &begin.scope, &begin.grant)?;
            tx.execute("INSERT INTO accounts (account_id, created_at) VALUES (?1, ?2)", params![account, now])?;
            tx.execute(
                "INSERT INTO usernames (canonical, account_id) VALUES (?1, ?2)",
                params![begin.username.as_str(), account],
            )?;
            tx.execute(
                "INSERT INTO opaque_credentials (account_id, suite, record) VALUES (?1, ?2, ?3)",
                params![account, QUALIFICATION_SUITE, record],
            )?;
            tx.execute(
                "INSERT INTO public_identities (account_id, format, ownership_public_key, record)
                 VALUES (?1, 1, ?2, ?3)",
                params![account, finish.ownership_key, finish.device_authorization],
            )?;
            tx.execute(
                "INSERT INTO identity_backups (account_id, credential_revision, format, encrypted_envelope)
                 VALUES (?1, 1, ?2, ?3)",
                params![account, BACKUP_FORMAT, finish.backup.as_slice()],
            )?;
            tx.execute(
                "INSERT INTO device_authorizations (account_id, generation, device_public_key, authorized_at)
                 VALUES (?1, 1, ?2, ?3)",
                params![account, finish.device_key, now],
            )?;
            tx.execute(
                "INSERT INTO operation_receipts
                 (scope_hash, operation_id, kind, request_digest, account_id, account_revision,
                  device_generation, result_code, created_at, expires_at)
                 VALUES (?1, ?2, 1, ?3, ?4, 1, 1, 0, ?5, ?6)",
                params![scope, operation.as_bytes(), digest, account, now, expires],
            )?;
            Ok(finish.account)
        }).await
    }

    async fn receipt(&self, query: ReceiptQuery) -> Result<FlowId, DbError> {
        self.database
            .transaction(move |connection| {
                let id: Option<[u8; 16]> = connection
                    .query_row(
                        "SELECT account_id FROM operation_receipts
                 WHERE scope_hash = ?1 AND operation_id = ?2 AND kind = 1 AND request_digest = ?3
                   AND result_code = 0 AND EXISTS (
                       SELECT 1 FROM accounts a WHERE a.account_id = operation_receipts.account_id AND a.deleted_at IS NULL
                   )
                   AND created_at <= ?4 AND expires_at > ?4",
                        params![
                            query.scope.commitment(),
                            query.scope.operation().as_bytes(),
                            query.request_digest,
                            unix_seconds()?
                        ],
                        |row| row.get(0),
                    )
                    .optional()?;
                let id = id.ok_or(DbError::AuthorizationRejected)?;
                FlowId::new(id).map_err(|_| DbError::Sqlite)
            })
            .await
    }
}

pub(crate) struct QualificationSession {
    service: Arc<RegistrationService>,
    state: State,
}

enum State {
    Fresh([u8; 32], BoundContext),
    Prepared {
        begin: RegisterBegin,
        account: FlowId,
        deadline: Instant,
    },
    Authenticating(Box<LoginAttempt>, Instant),
    ChangingPassword(Box<PendingPassword>, Instant),
    RecoveryChallenge(Box<OpenReset>, Instant),
    ResettingPassword(Box<PendingReset>, Instant),
    Mailbox,
    Done,
}

impl QualificationSession {
    pub(crate) async fn mailbox(
        &mut self,
        limits: Limits,
        request: MailboxRequest,
    ) -> Result<MailboxResponse, ErrorCode> {
        let signed = matches!(request, MailboxRequest::Manage { .. });
        let binding = match std::mem::replace(&mut self.state, State::Done) {
            State::Fresh(_, binding) if signed => Some(binding),
            State::Fresh(..) | State::Mailbox if !signed => {
                self.state = State::Mailbox;
                None
            }
            _ => return Err(ErrorCode::UnexpectedMessage),
        };
        mailbox::handle(&self.service.database, limits, binding, request).await
    }

    pub(crate) fn mailbox_only(&self) -> bool {
        matches!(self.state, State::Mailbox)
    }
    pub(crate) fn awaiting_finish(&self) -> bool {
        matches!(
            self.state,
            State::Prepared { .. }
                | State::Authenticating(..)
                | State::ChangingPassword(..)
                | State::RecoveryChallenge(..)
                | State::ResettingPassword(..)
        )
    }

    pub(crate) async fn authenticate(
        &mut self,
        request: AuthenticationRequest,
    ) -> Result<AuthenticationResponse, ErrorCode> {
        let state = std::mem::replace(&mut self.state, State::Done);
        match (state, request) {
            (State::Fresh(_, binding), AuthenticationRequest::Directory(request)) => {
                directory_action(
                    &self.service.database,
                    Arc::clone(&self.service.directory_budget),
                    binding,
                    request,
                )
                .await
            }
            (
                State::Fresh(_, binding),
                AuthenticationRequest::Recovery(RecoveryRequest::Install {
                    token,
                    record,
                    proof,
                }),
            ) => install_recovery(&self.service.database, binding, token, record, proof).await,
            (
                State::Fresh(_, binding),
                AuthenticationRequest::Recovery(RecoveryRequest::Open {
                    account,
                    locator,
                    candidate,
                }),
            ) => {
                let (reply, pending) =
                    OpenReset::start(&self.service.database, binding, account, locator, candidate)
                        .await?;
                self.state =
                    State::RecoveryChallenge(Box::new(pending), Instant::now() + FINISH_DEADLINE);
                Ok(reply)
            }
            (
                State::RecoveryChallenge(pending, deadline),
                AuthenticationRequest::Recovery(RecoveryRequest::Begin {
                    begin,
                    device_proof,
                    recovery_proof,
                }),
            ) if Instant::now() < deadline => {
                let (reply, pending) = pending
                    .prepare(
                        &self.service.database,
                        &self.service.setup,
                        begin,
                        device_proof,
                        recovery_proof,
                    )
                    .await?;
                self.state = State::ResettingPassword(Box::new(pending), deadline);
                Ok(reply)
            }
            (
                State::ResettingPassword(pending, deadline),
                AuthenticationRequest::Recovery(RecoveryRequest::Commit {
                    token,
                    change,
                    proof,
                }),
            ) if Instant::now() < deadline => {
                pending
                    .finish(&self.service.database, token, change, proof)
                    .await
            }
            (
                State::Fresh(_, binding),
                AuthenticationRequest::Recovery(RecoveryRequest::Commit {
                    token,
                    change,
                    proof,
                }),
            ) => reset_receipt(&self.service.database, binding, token, change, proof).await,
            (State::Fresh(_, binding), AuthenticationRequest::Begin { username, opaque }) => {
                let (response, pending) = LoginAttempt::start(
                    &self.service.database,
                    &self.service.setup,
                    &self.service.login_budget,
                    binding,
                    username,
                    opaque,
                )
                .await?;
                self.state =
                    State::Authenticating(Box::new(pending), Instant::now() + FINISH_DEADLINE);
                Ok(response)
            }
            (
                State::Authenticating(pending, deadline),
                AuthenticationRequest::Finish {
                    opaque,
                    device_key,
                    proof,
                },
            ) if Instant::now() < deadline => {
                pending
                    .finish(&self.service.database, opaque, device_key, proof)
                    .await
            }
            (
                State::Fresh(_, binding),
                AuthenticationRequest::Session {
                    action,
                    token,
                    proof,
                },
            ) => session_action(&self.service.database, binding, action, token, proof).await,
            (
                State::Fresh(_, binding),
                AuthenticationRequest::ReplaceDevice {
                    token,
                    change,
                    handoff,
                    proof,
                },
            ) => {
                replace_device(
                    &self.service.database,
                    binding,
                    token,
                    change,
                    handoff,
                    proof,
                )
                .await
            }
            (
                State::Fresh(_, binding),
                AuthenticationRequest::BeginPassword {
                    token,
                    begin,
                    proof,
                },
            ) => {
                let (reply, pending) = PendingPassword::start(
                    &self.service.database,
                    &self.service.setup,
                    binding,
                    token,
                    begin,
                    proof,
                )
                .await?;
                self.state =
                    State::ChangingPassword(Box::new(pending), Instant::now() + FINISH_DEADLINE);
                Ok(reply)
            }
            (
                State::ChangingPassword(pending, deadline),
                AuthenticationRequest::CommitPassword {
                    token,
                    change,
                    proof,
                },
            ) if Instant::now() < deadline => {
                pending
                    .finish(&self.service.database, token, change, proof)
                    .await
            }
            (
                State::Fresh(_, binding),
                AuthenticationRequest::CommitPassword {
                    token,
                    change,
                    proof,
                },
            ) => password_receipt(&self.service.database, binding, token, change, proof).await,
            _ => Err(ErrorCode::AuthenticationRejected),
        }
    }

    pub(crate) async fn handle(
        &mut self,
        request: RegistrationRequest,
    ) -> Result<RegistrationResponse, ErrorCode> {
        let state = std::mem::replace(&mut self.state, State::Done);
        match (state, request) {
            (State::Fresh(channel, binding), RegistrationRequest::Begin(begin))
                if channel == begin.channel && !begin.username.is_reserved() =>
            {
                check_grant(
                    &self.service.database,
                    begin.scope.clone(),
                    begin.grant.clone(),
                )
                .await
                .map_err(wire_error)?;
                let response = self
                    .service
                    .setup
                    .prepare(&binding, &begin)
                    .map_err(|_| ErrorCode::RegistrationRejected)?;
                self.state = State::Prepared {
                    begin,
                    account: response.account,
                    deadline: Instant::now() + FINISH_DEADLINE,
                };
                Ok(RegistrationResponse::Prepared(response))
            }
            (
                State::Prepared {
                    begin,
                    account,
                    deadline,
                },
                RegistrationRequest::Finish(finish),
            ) if account == finish.account && Instant::now() < deadline => self
                .service
                .commit(begin, finish)
                .await
                .map(RegistrationResponse::Committed)
                .map_err(wire_error),
            (State::Fresh(channel, _), RegistrationRequest::Receipt(query))
                if channel == query.channel =>
            {
                self.service
                    .receipt(query)
                    .await
                    .map(RegistrationResponse::Committed)
                    .map_err(wire_error)
            }
            _ => Err(ErrorCode::RegistrationRejected),
        }
    }
}

fn wire_error(error: DbError) -> ErrorCode {
    match error {
        DbError::AuthorizationRejected | DbError::Constraint => ErrorCode::RegistrationRejected,
        DbError::Busy => ErrorCode::Busy,
        _ => ErrorCode::Internal,
    }
}
