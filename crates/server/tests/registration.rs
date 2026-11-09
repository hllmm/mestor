#![cfg(feature = "registration-qualification")]

#[path = "support/account_changes.rs"]
mod account_changes;
#[path = "support/capture.rs"]
mod capture;
#[path = "support/directory.rs"]
mod directory;
#[path = "support/load.rs"]
mod load;
#[path = "support/mailbox.rs"]
mod mailbox;
#[path = "support/recovery_key.rs"]
mod recovery_key;
#[allow(dead_code)]
mod support;
#[path = "../../service-channel/tests/support/mod.rs"]
mod tls_fixture;

use capture::Capture;
use mestor_authentication::opaque::{
    AuthError, ClientEnrollment, ClientLoginExchange, ClientSession, PasswordChange,
    PreparedEnrollment, QualificationSetup,
};
use mestor_protocol::{
    account::{FlowId, OpaqueMessage, Username},
    authentication::{
        AuthenticationRequest, AuthenticationResponse, DeviceReplacement, SessionAction,
        SessionScope,
    },
    captcha::{CaptchaRequest, CaptchaResponse, GrantToken, RegistrationScope, Turn},
    error::ErrorCode,
    frame::*,
    password_change::PasswordCommit,
    registration::{RegistrationRequest, RegistrationResponse, request_digest},
};
use mestor_server::{
    captcha::issue_operator_grant, config::Config, db::Database, registration::RegistrationService,
    serve_tls_with_registration,
};
use mestor_service_channel::{ClientEndpoint, ServerEndpoint, VerifiedChannel};
use std::{
    io,
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use support::{hello, request, response, send};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{sleep, timeout},
};
use tracing::instrument::WithSubscriber;

const PASSWORD: &str = "A5 synthetic password canary \u{2603} 5395";
type Channel = VerifiedChannel<Wire>;

struct Running {
    directory: tempfile::TempDir,
    database: Arc<Database>,
    address: SocketAddr,
    client: ClientEndpoint,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<io::Result<mestor_server::ServerReport>>,
}

impl Running {
    async fn start() -> Self {
        Self::start_with(
            QualificationSetup::generate().unwrap(),
            tempfile::tempdir().unwrap(),
            Config::default(),
        )
        .await
    }

    async fn start_with(
        setup: QualificationSetup,
        directory: tempfile::TempDir,
        config: Config,
    ) -> Self {
        let trust = tls_fixture::parse(&tls_fixture::record(&setup.public_key()));
        let server =
            ServerEndpoint::new(trust.clone(), tls_fixture::CERT, tls_fixture::KEY).unwrap();
        let client = ClientEndpoint::new(trust).unwrap();
        let database = Arc::new(Database::open(directory.path().join("accounts.db"), 32).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let service = RegistrationService::new(Arc::clone(&database), setup);
        let (stop, signal) = oneshot::channel();
        let task = tokio::spawn(
            serve_tls_with_registration(listener, config, server, service, async {
                let _ = signal.await;
            })
            .with_current_subscriber(),
        );
        Self {
            directory,
            database,
            address,
            client,
            stop,
            task,
        }
    }

    async fn connect(&self) -> Channel {
        self.connect_with(&self.client, None).await
    }

    async fn connect_with(&self, client: &ClientEndpoint, captured: Option<Captured>) -> Channel {
        let tcp = TcpStream::connect(self.address).await.unwrap();
        let mut channel = client.connect(Wire { tcp, captured }).await.unwrap();
        hello(&mut channel).await;
        channel
    }

    async fn grant(&self, scope: &RegistrationScope) -> GrantToken {
        issue_operator_grant(&self.database, scope.operation(), scope.commitment())
            .await
            .unwrap()
    }

    async fn captcha_grant(&self, scope: &RegistrationScope) -> GrantToken {
        let mut channel = self.connect().await;
        let message = RequestMessage::Captcha(CaptchaRequest::Start(scope.clone()));
        send(&mut channel, &request(2, message)).await;
        let ResponseMessage::Captcha(CaptchaResponse::Challenge(challenge)) =
            response(&mut channel).await.message
        else {
            panic!("expected CAPTCHA challenge")
        };
        let challenge_id = challenge.id;
        let turn: u8 = self
            .database
            .transaction(move |tx| {
                let parameters: Vec<u8> = tx.query_row(
                    "SELECT parameters FROM captcha_challenges WHERE challenge_id = ?1",
                    [challenge_id.as_bytes()],
                    |row| row.get(0),
                )?;
                Ok(parameters[1])
            })
            .await
            .unwrap();
        send(
            &mut channel,
            &request(
                3,
                RequestMessage::Captcha(CaptchaRequest::Solve {
                    scope: scope.clone(),
                    challenge: challenge_id,
                    turn: Turn::new(turn).unwrap(),
                }),
            ),
        )
        .await;
        let ResponseMessage::Captcha(CaptchaResponse::Granted(grant)) =
            response(&mut channel).await.message
        else {
            panic!("expected CAPTCHA grant")
        };
        grant
    }

    async fn counts(&self) -> [i64; 8] {
        self.database.transaction(|tx| {
            tx.query_row(
                "SELECT
                    (SELECT count(*) FROM accounts),
                    (SELECT count(*) FROM usernames),
                    (SELECT count(*) FROM opaque_credentials),
                    (SELECT count(*) FROM public_identities),
                    (SELECT count(*) FROM identity_backups),
                    (SELECT count(*) FROM device_authorizations),
                    (SELECT count(*) FROM operation_receipts),
                    (SELECT count(*) FROM registration_authorizations WHERE consumed_at IS NOT NULL)",
                [], |row| Ok([
                    row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?,
                    row.get(4)?, row.get(5)?, row.get(6)?, row.get(7)?,
                ]),
            ).map_err(Into::into)
        }).await.unwrap()
    }

    async fn sql(&self, sql: String) {
        self.database
            .transaction(move |tx| {
                tx.execute_batch(&sql)?;
                Ok(())
            })
            .await
            .unwrap();
    }

    fn db_file(&self, suffix: &str) -> PathBuf {
        self.directory.path().join(format!("accounts.db{suffix}"))
    }

    async fn finish(self) {
        drop(self.stop().await);
    }

    async fn stop(self) -> tempfile::TempDir {
        let (directory, report) = self.stop_with_report().await;
        assert_eq!(report.task_failures, 0);
        directory
    }

    async fn stop_with_report(self) -> (tempfile::TempDir, mestor_server::ServerReport) {
        self.stop.send(()).unwrap();
        let report = timeout(Duration::from_secs(2), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        Arc::try_unwrap(self.database)
            .ok()
            .unwrap()
            .close()
            .unwrap();
        (self.directory, report)
    }
}

fn scope(n: u8) -> RegistrationScope {
    RegistrationScope::new(FlowId::new([n; 16]).unwrap(), [n + 1; 32]).unwrap()
}

fn begin(
    channel: &mut Channel,
    scope: &RegistrationScope,
    grant: &GrantToken,
    name: &str,
) -> ClientEnrollment {
    ClientEnrollment::start(
        channel.take_context().unwrap(),
        scope.clone(),
        grant.clone(),
        Username::new(&name.to_ascii_lowercase()).unwrap(),
        PASSWORD,
    )
    .unwrap()
}

fn begin_request(enrollment: &ClientEnrollment) -> Request {
    request(
        2,
        RequestMessage::Registration(RegistrationRequest::Begin(enrollment.request().clone())),
    )
}

async fn prepare(channel: &mut Channel, enrollment: ClientEnrollment) -> PreparedEnrollment {
    send(channel, &begin_request(&enrollment)).await;
    let reply = response(channel).await;
    let ResponseMessage::Registration(RegistrationResponse::Prepared(value)) = reply.message else {
        panic!("unexpected prepare response: {:?}", reply.message);
    };
    enrollment.finish(value).unwrap()
}

fn finish_request(prepared: &PreparedEnrollment, id: u64) -> Request {
    request(
        id,
        RequestMessage::Registration(RegistrationRequest::Finish(
            prepared.finish_request().clone(),
        )),
    )
}

async fn commit(channel: &mut Channel, prepared: &PreparedEnrollment) -> ResponseMessage {
    send(channel, &finish_request(prepared, 3)).await;
    response(channel).await.message
}

fn committed(prepared: &PreparedEnrollment) -> ResponseMessage {
    ResponseMessage::Registration(RegistrationResponse::Committed(
        prepared.finish_request().account,
    ))
}

async fn receipt(
    server: &Running,
    prepared: &PreparedEnrollment,
    digest: Option<[u8; 32]>,
) -> ResponseMessage {
    let mut channel = server.connect().await;
    let mut query = prepared.receipt(channel.take_context().unwrap()).unwrap();
    if let Some(digest) = digest {
        query.request_digest = digest;
    }
    send(
        &mut channel,
        &request(
            2,
            RequestMessage::Registration(RegistrationRequest::Receipt(query)),
        ),
    )
    .await;
    response(&mut channel).await.message
}

#[tokio::test]
async fn missing_wrong_expired_grants_and_reserved_invalid_names_are_rejected() {
    let server = Running::start().await;
    let allowed_scope = scope(1);
    let grant = server.grant(&allowed_scope).await;
    let other_scope = scope(2);
    let random = GrantToken::new([99; 32]).unwrap();
    for (scope, grant, name) in [
        (&allowed_scope, &random, "alice"),
        (&other_scope, &grant, "alice"),
        (&allowed_scope, &grant, "root"),
    ] {
        let mut channel = server.connect().await;
        let enrollment = begin(&mut channel, scope, grant, name);
        send(&mut channel, &begin_request(&enrollment)).await;
        assert_eq!(
            response(&mut channel).await.message,
            ResponseMessage::Error(ErrorCode::RegistrationRejected)
        );
    }

    const TOKEN_OFFSET: usize = 4 + HEADER_BYTES + 16 + 32;
    const USERNAME_OFFSET: usize = TOKEN_OFFSET + 32 + 1;
    for (index, error) in [
        (TOKEN_OFFSET, ErrorCode::MalformedPayload),
        (USERNAME_OFFSET, ErrorCode::InvalidUsername),
    ] {
        let mut channel = server.connect().await;
        let enrollment = begin(&mut channel, &allowed_scope, &grant, "alice");
        let mut bytes = encode_request(&begin_request(&enrollment)).unwrap();
        if index == TOKEN_OFFSET {
            bytes[index..index + 32].fill(0);
        } else {
            bytes[index] = b'A';
        }
        channel.write_all(&bytes).await.unwrap();
        assert_eq!(
            response(&mut channel).await.message,
            ResponseMessage::Error(error)
        );
    }
    server
        .sql("UPDATE registration_authorizations SET created_at = 0, expires_at = 1".into())
        .await;
    let mut channel = server.connect().await;
    let enrollment = begin(&mut channel, &allowed_scope, &grant, "alice");
    send(&mut channel, &begin_request(&enrollment)).await;
    assert_eq!(
        response(&mut channel).await.message,
        ResponseMessage::Error(ErrorCode::RegistrationRejected)
    );
    assert_eq!(server.counts().await, [0; 8]);
    server.finish().await;
}

#[tokio::test]
async fn racing_canonical_names_reserve_once_and_preserve_the_losing_grant() {
    let server = Running::start().await;
    let first_scope = scope(1);
    let second_scope = scope(2);
    let first_grant = server.grant(&first_scope).await;
    let second_grant = server.grant(&second_scope).await;
    let (mut a, mut b) = tokio::join!(server.connect(), server.connect());
    let first = begin(&mut a, &first_scope, &first_grant, "Alice");
    let second = begin(&mut b, &second_scope, &second_grant, "aLiCe");
    let (first, second) = tokio::join!(prepare(&mut a, first), prepare(&mut b, second));
    let (a, b) = tokio::join!(commit(&mut a, &first), commit(&mut b, &second));
    let rejected = ResponseMessage::Error(ErrorCode::RegistrationRejected);
    let (loser_scope, loser_grant) = if a == committed(&first) {
        assert_eq!(b, rejected);
        (second_scope, second_grant)
    } else {
        assert_eq!(a, rejected);
        assert_eq!(b, committed(&second));
        (first_scope, first_grant)
    };
    assert_eq!(server.counts().await, [1; 8]);
    let mut channel = server.connect().await;
    let enrollment = begin(&mut channel, &loser_scope, &loser_grant, "bob");
    let prepared = prepare(&mut channel, enrollment).await;
    assert_eq!(commit(&mut channel, &prepared).await, committed(&prepared));
    assert_eq!(server.counts().await, [2; 8]);
    server.finish().await;
}

#[tokio::test]
async fn a_grant_prepared_on_two_connections_commits_once() {
    let server = Running::start().await;
    let scope = scope(1);
    let grant = server.grant(&scope).await;
    let (mut a, mut b) = tokio::join!(server.connect(), server.connect());
    let first = begin(&mut a, &scope, &grant, "alice");
    let second = begin(&mut b, &scope, &grant, "bob");
    let (first, second) = tokio::join!(prepare(&mut a, first), prepare(&mut b, second));
    let (a, b) = tokio::join!(commit(&mut a, &first), commit(&mut b, &second));
    let rejected = ResponseMessage::Error(ErrorCode::RegistrationRejected);
    assert!(
        (a == committed(&first) && b == rejected) || (a == rejected && b == committed(&second))
    );
    assert_eq!(server.counts().await, [1; 8]);
    server.finish().await;
}

#[tokio::test]
async fn each_enrollment_write_rolls_back_the_grant_and_all_rows() {
    let server = Running::start().await;
    let scope = scope(1);
    let grant = server.grant(&scope).await;
    for (table, action) in [
        ("registration_authorizations", "UPDATE"),
        ("accounts", "INSERT"),
        ("usernames", "INSERT"),
        ("opaque_credentials", "INSERT"),
        ("public_identities", "INSERT"),
        ("identity_backups", "INSERT"),
        ("device_authorizations", "INSERT"),
        ("operation_receipts", "INSERT"),
    ] {
        server
            .sql(format!(
                "CREATE TRIGGER fixture BEFORE {action} ON {table}
            BEGIN SELECT RAISE(ABORT, 'synthetic write fault'); END;"
            ))
            .await;
        let mut channel = server.connect().await;
        let enrollment = begin(&mut channel, &scope, &grant, "alice");
        let prepared = prepare(&mut channel, enrollment).await;
        assert_eq!(
            commit(&mut channel, &prepared).await,
            ResponseMessage::Error(ErrorCode::RegistrationRejected),
            "{table}"
        );
        assert_eq!(server.counts().await, [0; 8], "{table}");
        server.sql("DROP TRIGGER fixture".into()).await;
    }
    server
        .sql(
            "CREATE TRIGGER fixture AFTER INSERT ON identity_backups
         BEGIN UPDATE identity_backups SET credential_revision = 2
               WHERE account_id = NEW.account_id; END;"
                .into(),
        )
        .await;
    let mut channel = server.connect().await;
    let enrollment = begin(&mut channel, &scope, &grant, "alice");
    let prepared = prepare(&mut channel, enrollment).await;
    assert_eq!(
        commit(&mut channel, &prepared).await,
        ResponseMessage::Error(ErrorCode::RegistrationRejected)
    );
    assert_eq!(
        server.counts().await,
        [0; 8],
        "deferred foreign key at commit"
    );
    server.sql("DROP TRIGGER fixture".into()).await;
    let mut channel = server.connect().await;
    let enrollment = begin(&mut channel, &scope, &grant, "alice");
    let prepared = prepare(&mut channel, enrollment).await;
    assert_eq!(commit(&mut channel, &prepared).await, committed(&prepared));
    assert_eq!(server.counts().await, [1; 8]);
    server.finish().await;
}

#[tokio::test]
async fn finishes_are_connection_scoped_and_verify_initial_device_authorization() {
    let server = Running::start().await;
    let scope = scope(1);
    let grant = server.grant(&scope).await;
    let (mut a, mut b) = tokio::join!(server.connect(), server.connect());
    let enrollment = begin(&mut a, &scope, &grant, "alice");
    send(&mut b, &begin_request(&enrollment)).await;
    let rejected = ResponseMessage::Error(ErrorCode::RegistrationRejected);
    assert_eq!(response(&mut b).await.message, rejected);
    let prepared = prepare(&mut a, enrollment).await;
    let mut b = server.connect().await;
    send(&mut b, &finish_request(&prepared, 2)).await;
    assert_eq!(response(&mut b).await.message, rejected);
    let mut invalid = prepared.finish_request().clone();
    invalid.device_authorization[0] ^= 1;
    send(
        &mut a,
        &request(
            3,
            RequestMessage::Registration(RegistrationRequest::Finish(invalid)),
        ),
    )
    .await;
    assert_eq!(response(&mut a).await.message, rejected);
    let mut channel = server.connect().await;
    let enrollment = begin(&mut channel, &scope, &grant, "alice");
    send(&mut channel, &begin_request(&enrollment)).await;
    assert!(matches!(
        response(&mut channel).await.message,
        ResponseMessage::Registration(RegistrationResponse::Prepared(_))
    ));
    send(&mut channel, &request(3, RequestMessage::Ping { nonce: 9 })).await;
    assert_eq!(
        response(&mut channel).await.message,
        ResponseMessage::Error(ErrorCode::UnexpectedMessage)
    );
    let mut end = [0];
    let read = timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read(&mut channel, &mut end),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(read, 0);
    assert_eq!(server.counts().await, [0; 8]);
    server.finish().await;
}

#[test]
fn lost_reply_uses_a_bounded_receipt_and_canary_stays_out_of_artifacts() {
    const ISOLATED: &str = "MESTOR_REGISTRATION_CANARY_CHILD";
    if std::env::var_os(ISOLATED).is_none() {
        // Keep tracing's process-wide subscriber and callsite cache isolated.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "lost_reply_uses_a_bounded_receipt_and_canary_stays_out_of_artifacts",
            ])
            .env(ISOLATED, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(check_registration_artifacts());
}

async fn check_registration_artifacts() {
    let capture = Capture::default();
    tracing::subscriber::set_global_default(capture.clone()).unwrap();
    let server = Running::start().await;
    let scope = scope(1);
    let grant = server.captcha_grant(&scope).await;
    let wire = Captured::default();
    let mut channel = server
        .connect_with(&server.client, Some(wire.clone()))
        .await;
    let enrollment = begin(&mut channel, &scope, &grant, "canary_user");
    let original_begin = enrollment.request().clone();
    let start_bytes = encode_request(&begin_request(&enrollment)).unwrap();
    send(&mut channel, &begin_request(&enrollment)).await;
    let reply = response(&mut channel).await;
    let prepared_bytes = encode_response(&reply).unwrap();
    let ResponseMessage::Registration(RegistrationResponse::Prepared(value)) = reply.message else {
        panic!("expected prepared registration");
    };
    let prepared = enrollment.finish(value).unwrap();
    let finish = finish_request(&prepared, 3);
    let finish_bytes = encode_request(&finish).unwrap();
    send(&mut channel, &finish).await;
    channel.close().await.unwrap(); // Discard the reply before reading it.
    let grant_rejected = ResponseMessage::Error(ErrorCode::RegistrationRejected);
    timeout(Duration::from_secs(2), async {
        loop {
            let reply = receipt(&server, &prepared, None).await;
            if reply == committed(&prepared) {
                break;
            }
            assert_eq!(reply, grant_rejected);
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let mut changed = prepared.finish_request().clone();
    changed.backup[1] ^= 1;
    assert_eq!(
        receipt(
            &server,
            &prepared,
            Some(request_digest(&original_begin, &changed))
        )
        .await,
        grant_rejected
    );
    assert_eq!(
        receipt(&server, &prepared, None).await,
        committed(&prepared)
    );
    let mut channel = server.connect().await;
    let replay = begin(&mut channel, &scope, &grant, "another_user");
    send(&mut channel, &begin_request(&replay)).await;
    assert_eq!(response(&mut channel).await.message, grant_rejected);
    assert_eq!(server.counts().await, [1; 8]);

    let (owner, device) = prepared.private_seeds();
    let wal = std::fs::read(server.db_file("-wal")).unwrap();
    assert!(wal.len() > 32);
    let database = std::fs::read(server.db_file("")).unwrap();
    let wire = wire.lock().unwrap().clone();
    assert!(wire.len() > start_bytes.len() + finish_bytes.len());
    for artifact in [
        &start_bytes,
        &prepared_bytes,
        &finish_bytes,
        &wire,
        &database,
        &wal,
    ] {
        for secret in [PASSWORD.as_bytes(), owner, device] {
            assert!(
                !contains(artifact, secret),
                "registration secret found in an artifact"
            );
        }
    }
    for artifact in [&wire, &database, &wal] {
        assert!(!contains(artifact, grant.as_bytes()));
        assert!(!contains(artifact, scope.nonce()));
    }
    server
        .sql("UPDATE operation_receipts SET created_at = 0, expires_at = 1".into())
        .await;
    assert_eq!(receipt(&server, &prepared, None).await, grant_rejected);
    server.finish().await;
    let logs = capture.0.lock().unwrap().clone();
    assert!(logs.contains("server shell started") && logs.contains("server shell stopped"));
    assert!(!logs.contains(PASSWORD) && !logs.contains("canary_user"));
}

fn contains(bytes: &[u8], value: &[u8]) -> bool {
    bytes.windows(value.len()).any(|window| window == value)
}

async fn enroll(server: &Running) -> PreparedEnrollment {
    enroll_as(server, 1, "alice").await
}

async fn enroll_as(server: &Running, operation: u8, name: &str) -> PreparedEnrollment {
    let scope = scope(operation);
    let grant = server.grant(&scope).await;
    let mut channel = server.connect().await;
    let enrollment = begin(&mut channel, &scope, &grant, name);
    let prepared = prepare(&mut channel, enrollment).await;
    assert_eq!(commit(&mut channel, &prepared).await, committed(&prepared));
    channel.close().await.unwrap();
    prepared
}

async fn auth(channel: &mut Channel, id: u64, message: AuthenticationRequest) -> Response {
    send(
        channel,
        &request(id, RequestMessage::Authentication(message)),
    )
    .await;
    response(channel).await
}

async fn login_begin(
    channel: &mut Channel,
    name: &str,
    password: &str,
) -> (ClientLoginExchange, Response) {
    let (exchange, begin) = ClientLoginExchange::start(
        channel.take_context().unwrap(),
        Username::new(name).unwrap(),
        password,
    )
    .unwrap();
    (exchange, auth(channel, 2, begin).await)
}

async fn assert_password_rejected(server: &Running, name: &str, password: &str, seed: &[u8; 32]) {
    let mut channel = server.connect().await;
    let (exchange, challenge) = login_begin(&mut channel, name, password).await;
    let ResponseMessage::Authentication(challenge) = challenge.message else {
        panic!("expected OPAQUE challenge");
    };
    assert!(matches!(
        exchange.finish(challenge, seed),
        Err(AuthError::Opaque)
    ));
    channel.close().await.unwrap();
}

async fn login(server: &Running, seed: &[u8; 32], expected: SessionScope) -> ClientSession {
    login_as(server, "alice", seed, expected).await
}

async fn login_as(
    server: &Running,
    name: &str,
    seed: &[u8; 32],
    expected: SessionScope,
) -> ClientSession {
    let mut channel = server.connect().await;
    let (exchange, challenge) = login_begin(&mut channel, name, PASSWORD).await;
    let ResponseMessage::Authentication(challenge) = challenge.message else {
        panic!("expected OPAQUE challenge");
    };
    let (finish, completion) = exchange.finish(challenge, seed).unwrap();
    let ResponseMessage::Authentication(accepted) = auth(&mut channel, 3, finish).await.message
    else {
        panic!("expected session");
    };
    let session = completion.accept(accepted).unwrap();
    assert_eq!(session.scope(), expected);
    channel.close().await.unwrap();
    session
}

async fn recovery_login(server: &Running, seed: &[u8; 32]) -> ClientSession {
    recovery_login_with_password(server, seed, PASSWORD).await
}

async fn recovery_login_with_password(
    server: &Running,
    seed: &[u8; 32],
    password: &str,
) -> ClientSession {
    let mut channel = server.connect().await;
    let (exchange, challenge) = login_begin(&mut channel, "alice", password).await;
    let ResponseMessage::Authentication(challenge) = challenge.message else {
        panic!("expected OPAQUE challenge");
    };
    let (finish, completion) = exchange.finish_for_recovery(challenge, seed).unwrap();
    let ResponseMessage::Authentication(accepted) = auth(&mut channel, 3, finish).await.message
    else {
        panic!("expected recovery session");
    };
    let session = completion.accept(accepted).unwrap();
    assert_eq!(session.scope(), SessionScope::Recovery);
    session
}

#[tokio::test]
async fn recovery_proof_fetches_the_backup_without_replacing_the_active_device() {
    let server = Running::start().await;
    let enrolled = enroll(&server).await;
    let (_, original) = enrolled.private_seeds();
    let new_device = &[101; 32];
    let device_session = login(&server, original, SessionScope::Device).await;
    let mut recovery = recovery_login(&server, new_device).await;
    assert_eq!(
        session(
            &server,
            SessionAction::FetchBackup,
            &device_session,
            original
        )
        .await,
        AUTH_REJECTED
    );
    assert_eq!(
        session(&server, SessionAction::FetchBackup, &recovery, original).await,
        AUTH_REJECTED
    );
    let mut channel = server.connect().await;
    let AuthenticationRequest::Session { token, proof, .. } = recovery
        .request(
            channel.take_context().unwrap(),
            SessionAction::Resume,
            new_device,
        )
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(
        auth(
            &mut channel,
            2,
            AuthenticationRequest::Session {
                action: SessionAction::FetchBackup,
                token,
                proof,
            }
        )
        .await
        .message,
        AUTH_REJECTED
    );

    let ResponseMessage::Authentication(AuthenticationResponse::Backup(backup)) =
        session(&server, SessionAction::FetchBackup, &recovery, new_device).await
    else {
        panic!("expected encrypted ownership backup")
    };
    assert_eq!(backup.envelope, enrolled.finish_request().backup);
    let ownership = recovery
        .open_backup(AuthenticationResponse::Backup(backup.clone()))
        .unwrap();
    assert_eq!(
        ownership.public_key().unwrap(),
        enrolled.finish_request().ownership_key
    );
    let mut proof_channel = server.connect().await;
    let proof_context = proof_channel.take_context().unwrap();
    let service = proof_context.service_identity().try_into().unwrap();
    let key = [42; mestor_protocol::contact::MESSAGING_KEY_BYTES];
    let public = ownership.public_key().unwrap();
    let expected = mestor_protocol::contact::messaging_key_proof(
        service,
        recovery.account(),
        backup.device_generation,
        &key,
    );
    let signed = ownership.authorize_messaging_key(&key).unwrap();
    mestor_authentication::opaque::verify_device(&public, &expected, &signed).unwrap();
    let route = FlowId::new([17; 16]).unwrap();
    let cap = mestor_protocol::mailbox::Capability::new([18; 32]).unwrap();
    let expected = mestor_protocol::contact::invitation_link_proof(
        service,
        recovery.account(),
        backup.device_generation,
        &key,
        route,
        &cap,
        42,
    );
    let signed = ownership
        .authorize_invitation_link(&key, route, &cap, 42)
        .unwrap();
    mestor_authentication::opaque::verify_device(&public, &expected, &signed).unwrap();
    proof_channel.close().await.unwrap();
    assert!(matches!(
        recovery.open_backup(AuthenticationResponse::Backup(backup)),
        Err(AuthError::Backup)
    ));
    assert_eq!(
        session(&server, SessionAction::Resume, &device_session, original).await,
        ResponseMessage::Authentication(AuthenticationResponse::Resumed(SessionScope::Device))
    );
    server.finish().await;
}

#[tokio::test]
async fn recovery_rejects_wrong_account_revision_and_corrupt_envelope() {
    let server = Running::start().await;
    enroll(&server).await;
    let new_device = &[102; 32];
    for edit in 0..4 {
        let mut recovery = recovery_login(&server, new_device).await;
        let ResponseMessage::Authentication(AuthenticationResponse::Backup(mut backup)) =
            session(&server, SessionAction::FetchBackup, &recovery, new_device).await
        else {
            panic!("expected encrypted ownership backup")
        };
        match edit {
            0 => backup.account = FlowId::new([0x77; 16]).unwrap(),
            1 => backup.credential_revision += 1,
            2 => backup.backup_revision += 1,
            _ => backup.envelope[120] ^= 1,
        }
        assert!(matches!(
            recovery.open_backup(AuthenticationResponse::Backup(backup)),
            Err(AuthError::Backup)
        ));
    }
    server.finish().await;
}

async fn session(
    server: &Running,
    action: SessionAction,
    session: &ClientSession,
    seed: &[u8; 32],
) -> ResponseMessage {
    let mut channel = server.connect().await;
    let request = session
        .request(channel.take_context().unwrap(), action, seed)
        .unwrap();
    auth(&mut channel, 2, request).await.message
}

const AUTH_REJECTED: ResponseMessage = ResponseMessage::Error(ErrorCode::AuthenticationRejected);

#[tokio::test]
async fn device_and_recovery_sessions_require_channel_bound_proofs() {
    let server = Running::start().await;
    let prepared = enroll(&server).await;
    let (_, authorized) = prepared.private_seeds();
    let candidate = &[33; 32];
    let device = login(&server, authorized, SessionScope::Device).await;
    let recovery = login(&server, candidate, SessionScope::Recovery).await;
    assert_eq!(
        session(&server, SessionAction::Resume, &recovery, candidate).await,
        ResponseMessage::Authentication(AuthenticationResponse::Resumed(SessionScope::Recovery))
    );
    assert_eq!(
        session(&server, SessionAction::Resume, &device, candidate).await,
        AUTH_REJECTED
    );

    let mut original = server.connect().await;
    let proof = device
        .request(
            original.take_context().unwrap(),
            SessionAction::Resume,
            authorized,
        )
        .unwrap();
    let mut other = server.connect().await;
    assert_eq!(
        auth(&mut other, 2, proof.clone()).await.message,
        AUTH_REJECTED
    );
    assert_eq!(
        auth(&mut original, 2, proof).await.message,
        ResponseMessage::Authentication(AuthenticationResponse::Resumed(SessionScope::Device))
    );

    let mut channel = server.connect().await;
    let AuthenticationRequest::Session { token, proof, .. } = device
        .request(
            channel.take_context().unwrap(),
            SessionAction::Resume,
            authorized,
        )
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(
        auth(
            &mut channel,
            2,
            AuthenticationRequest::Session {
                action: SessionAction::Logout,
                token,
                proof,
            }
        )
        .await
        .message,
        AUTH_REJECTED
    );
    assert_eq!(
        session(&server, SessionAction::Logout, &device, authorized).await,
        ResponseMessage::Authentication(AuthenticationResponse::LoggedOut)
    );
    assert_eq!(
        session(&server, SessionAction::Resume, &device, authorized).await,
        AUTH_REJECTED
    );
    assert_eq!(
        session(&server, SessionAction::Resume, &recovery, candidate).await,
        ResponseMessage::Authentication(AuthenticationResponse::Resumed(SessionScope::Recovery))
    );
    let wal = std::fs::read(server.db_file("-wal")).unwrap();
    assert!(contains(&wal, &recovery.token().digest()));
    assert!(!contains(&wal, recovery.token().as_bytes()));
    assert_eq!(
        format!("{:?}", recovery.token()),
        "SessionToken([REDACTED])"
    );

    let wrong_pin = ClientEndpoint::new(tls_fixture::trust()).unwrap();
    let mut wrong_service = server.connect_with(&wrong_pin, None).await;
    assert!(matches!(
        recovery.request(
            wrong_service.take_context().unwrap(),
            SessionAction::Resume,
            candidate
        ),
        Err(AuthError::Channel)
    ));
    server.finish().await;
}

#[tokio::test]
async fn expired_or_revoked_device_and_changed_credential_sessions_fail() {
    let server = Running::start().await;
    let prepared = enroll(&server).await;
    let (_, device_seed) = prepared.private_seeds();
    let recovery_seed = &[77; 32];
    let expired = login(&server, device_seed, SessionScope::Device).await;
    server
        .sql("UPDATE sessions SET created_at = 0, expires_at = 1".into())
        .await;
    assert_eq!(
        session(&server, SessionAction::Resume, &expired, device_seed).await,
        AUTH_REJECTED
    );
    let device = login(&server, device_seed, SessionScope::Device).await;
    let recovery = login(&server, recovery_seed, SessionScope::Recovery).await;
    server
        .sql("UPDATE device_authorizations SET revoked_at = authorized_at".into())
        .await;
    assert_eq!(
        session(&server, SessionAction::Resume, &device, device_seed).await,
        AUTH_REJECTED
    );
    server
        .sql(
            "UPDATE identity_backups SET credential_revision = 2;
        UPDATE opaque_credentials SET revision = 2;"
                .into(),
        )
        .await;
    assert_eq!(
        session(&server, SessionAction::Resume, &recovery, recovery_seed).await,
        AUTH_REJECTED
    );
    server.finish().await;
}

#[tokio::test]
async fn enrollment_and_login_preserve_exact_utf8_at_the_byte_ceiling() {
    let server = Running::start().await;
    let prefix = "  a\u{0308}";
    let suffix = "🦀  ";
    let password = format!(
        "{prefix}{}{suffix}",
        "x".repeat(1024 - prefix.len() - suffix.len())
    );
    assert_eq!(password.len(), 1024);

    let scope = scope(5);
    let grant = server.grant(&scope).await;
    let mut channel = server.connect().await;
    let enrollment = ClientEnrollment::start(
        channel.take_context().unwrap(),
        scope,
        grant,
        Username::new("alice").unwrap(),
        &password,
    )
    .unwrap();
    let enrolled = prepare(&mut channel, enrollment).await;
    assert_eq!(commit(&mut channel, &enrolled).await, committed(&enrolled));
    channel.close().await.unwrap();
    let (_, device) = enrolled.private_seeds();

    for altered in [
        password.trim().to_owned(),
        password.replace("a\u{0308}", "ä"),
        format!("{}!", password.strip_suffix(' ').unwrap()),
    ] {
        assert_password_rejected(&server, "alice", &altered, device).await;
    }
    let mut channel = server.connect().await;
    let (exchange, challenge) = login_begin(&mut channel, "alice", &password).await;
    let ResponseMessage::Authentication(challenge) = challenge.message else {
        panic!("expected OPAQUE challenge");
    };
    let (finish, completion) = exchange.finish(challenge, device).unwrap();
    let ResponseMessage::Authentication(accepted) = auth(&mut channel, 3, finish).await.message
    else {
        panic!("expected active device session");
    };
    assert_eq!(
        completion.accept(accepted).unwrap().scope(),
        SessionScope::Device
    );
    channel.close().await.unwrap();
    server.finish().await;
}

#[tokio::test]
async fn missing_and_wrong_password_challenges_have_the_same_shape_and_rejection() {
    let server = Running::start().await;
    let prepared = enroll(&server).await;
    let (_, device_seed) = prepared.private_seeds();
    let mut shape = None;
    let mut dummy = None;
    for (name, password) in [
        ("alice", "wrong synthetic password"),
        ("missing", PASSWORD),
        ("missing", PASSWORD),
    ] {
        let mut channel = server.connect().await;
        let (exchange, challenge) = login_begin(&mut channel, name, password).await;
        let len = encode_response(&challenge).unwrap().len();
        assert_eq!(*shape.get_or_insert(len), len);
        let ResponseMessage::Authentication(challenge) = challenge.message else {
            panic!("expected OPAQUE challenge");
        };
        if let AuthenticationResponse::Challenge { account, .. } = &challenge
            && name == "missing"
        {
            assert_eq!(*dummy.get_or_insert(*account), *account);
        }
        assert!(matches!(
            exchange.finish(challenge, device_seed),
            Err(AuthError::Opaque)
        ));
        let invalid = AuthenticationRequest::Finish {
            opaque: OpaqueMessage::new(&[0; 64]).unwrap(),
            device_key: [0; 32],
            proof: [0; 64],
        };
        assert_eq!(auth(&mut channel, 3, invalid).await.message, AUTH_REJECTED);
    }
    let mut changed_trust = tls_fixture::record(server.client.trust().opaque_server_key());
    changed_trust["revision"] = 2.into();
    let different_revision = ClientEndpoint::new(tls_fixture::parse(&changed_trust)).unwrap();
    let mut channel = server.connect_with(&different_revision, None).await;
    let (exchange, challenge) = login_begin(&mut channel, "alice", PASSWORD).await;
    let ResponseMessage::Authentication(challenge) = challenge.message else {
        panic!("expected challenge")
    };
    assert!(matches!(
        exchange.finish(challenge, device_seed),
        Err(AuthError::Opaque)
    ));
    let count: i64 = server
        .database
        .transaction(|tx| {
            tx.query_row("SELECT count(*) FROM sessions", [], |row| row.get(0))
                .map_err(Into::into)
        })
        .await
        .unwrap();
    assert_eq!(count, 0);
    server.finish().await;
}

#[tokio::test]
async fn login_budget_applies_to_unknown_names() {
    let server = Running::start().await;
    for attempt in 0..9 {
        let mut channel = server.connect().await;
        let (_, response) = login_begin(&mut channel, "missing", PASSWORD).await;
        if attempt < 8 {
            assert!(matches!(
                response.message,
                ResponseMessage::Authentication(AuthenticationResponse::Challenge { .. })
            ));
        } else {
            assert_eq!(response.message, AUTH_REJECTED);
        }
    }
    server.finish().await;
}

type Captured = Arc<Mutex<Vec<u8>>>;
struct Wire {
    tcp: TcpStream,
    captured: Option<Captured>,
}

impl Wire {
    fn record(&self, bytes: &[u8]) {
        if let Some(captured) = &self.captured {
            let mut captured = captured.lock().unwrap();
            assert!(captured.len() + bytes.len() <= 65_536);
            captured.extend_from_slice(bytes);
        }
    }
}

impl AsyncRead for Wire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        let result = Pin::new(&mut self.tcp).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            self.record(&buf.filled()[start..]);
        }
        result
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.tcp).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &result {
            self.record(&buf[..*written]);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}
