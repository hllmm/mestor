#[allow(dead_code)]
mod support;
use mestor_protocol::{
    account::FlowId,
    captcha::{
        CaptchaRequest, CaptchaResponse, ChallengeImages, GrantToken, RegistrationScope,
        TURN_STEPS, Turn,
    },
    error::ErrorCode,
    frame::{RequestMessage, ResponseMessage},
};
use mestor_server::{
    captcha::{CaptchaService, consume_grant, issue_operator_grant},
    config::Config,
    db::{Database, DbError},
    serve_tls_with_captcha,
};
use mestor_service_channel::{ClientEndpoint, ServerEndpoint, ServiceTrust};
use std::{process::Command, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

fn scope(op: u8, nonce: u8) -> RegistrationScope {
    RegistrationScope::new(FlowId::new([op; 16]).unwrap(), [nonce; 32]).unwrap()
}

fn close_shared(database: Arc<Database>) {
    Arc::try_unwrap(database).ok().unwrap().close().unwrap();
}

async fn start(service: &CaptchaService, scope: RegistrationScope) -> ChallengeImages {
    let CaptchaResponse::Challenge(images) =
        service.handle(CaptchaRequest::Start(scope)).await.unwrap()
    else {
        panic!("expected challenge");
    };
    assert_ne!(images.reference, images.scrambled);
    images
}

async fn answer(database: &Database, id: FlowId) -> Turn {
    database.transaction(move |tx| {
        let (parameters, lifetime): (Vec<u8>, i64) = tx.query_row(
            "SELECT parameters, expires_at - created_at FROM captcha_challenges WHERE challenge_id = ?1",
            [id.as_bytes()], |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(lifetime, 120);
        assert_eq!(parameters[0], 1);
        Ok(Turn::new(parameters[1]).unwrap())
    }).await.unwrap()
}

fn solve(scope: RegistrationScope, challenge: FlowId, turn: Turn) -> CaptchaRequest {
    CaptchaRequest::Solve {
        scope,
        challenge,
        turn,
    }
}

#[tokio::test]
async fn attempts_and_expiry_are_persistent_and_scope_mismatch_does_not_spend_a_try() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("captcha.sqlite");
    let database = Arc::new(Database::open(path.clone(), 8).unwrap());
    let service = CaptchaService::new(database.clone());
    let bound = scope(1, 2);
    let images = start(&service, bound.clone()).await;
    let expected = answer(&database, images.id).await;
    let wrong = Turn::new((expected.steps() + 2) % TURN_STEPS).unwrap();
    assert_eq!(
        service
            .handle(solve(scope(1, 3), images.id, expected))
            .await,
        Err(ErrorCode::CaptchaRejected)
    );
    assert_eq!(
        service.handle(solve(bound.clone(), images.id, wrong)).await,
        Err(ErrorCode::CaptchaRejected)
    );
    drop(service);
    close_shared(database);
    let database = Arc::new(Database::open(path, 8).unwrap());
    let service = CaptchaService::new(database.clone());
    let id = images.id;
    let remaining: i64 = database
        .transaction(move |tx| {
            Ok(tx.query_row(
                "SELECT attempts_remaining FROM captcha_challenges WHERE challenge_id = ?1",
                [id.as_bytes()],
                |row| row.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(remaining, 2);
    for _ in 0..2 {
        assert_eq!(
            service.handle(solve(bound.clone(), id, wrong)).await,
            Err(ErrorCode::CaptchaRejected)
        );
    }
    assert_eq!(
        service.handle(solve(bound, id, expected)).await,
        Err(ErrorCode::CaptchaRejected)
    );
    let bound = scope(4, 5);
    let expired = start(&service, bound.clone()).await.id;
    let expected = answer(&database, expired).await;
    database.transaction(move |tx| {
        tx.execute("UPDATE captcha_challenges SET created_at = 0, expires_at = 1 WHERE challenge_id = ?1", [expired.as_bytes()])?;
        Ok(())
    }).await.unwrap();
    assert_eq!(
        service.handle(solve(bound, expired, expected)).await,
        Err(ErrorCode::CaptchaRejected)
    );
    drop(service);
    close_shared(database);
}

#[tokio::test]
async fn concurrent_solution_and_redemption_each_commit_once() {
    let directory = tempfile::tempdir().unwrap();
    let database = Arc::new(Database::open(directory.path().join("once.sqlite"), 8).unwrap());
    let service = CaptchaService::new(database.clone());
    let bound = scope(1, 2);
    let challenge = start(&service, bound.clone()).await.id;
    let expected = answer(&database, challenge).await;
    let accepted_turn = Turn::new((expected.steps() + 1) % TURN_STEPS).unwrap();
    let request = solve(bound.clone(), challenge, accepted_turn);
    let (first, second) = tokio::join!(service.handle(request.clone()), service.handle(request));
    let token = match (first, second) {
        (Ok(CaptchaResponse::Granted(token)), Err(ErrorCode::CaptchaRejected))
        | (Err(ErrorCode::CaptchaRejected), Ok(CaptchaResponse::Granted(token))) => token,
        other => panic!("unexpected solve outcomes: {other:?}"),
    };
    let redeem = |bound, token| database.transaction(move |tx| consume_grant(tx, &bound, &token));
    assert_eq!(
        redeem(scope(2, 2), token.clone()).await,
        Err(DbError::AuthorizationRejected)
    );
    assert_eq!(
        redeem(scope(1, 3), token.clone()).await,
        Err(DbError::AuthorizationRejected)
    );
    let (first, second) = tokio::join!(redeem(bound.clone(), token.clone()), redeem(bound, token));
    assert!(matches!(
        (first, second),
        (Ok(()), Err(DbError::AuthorizationRejected))
            | (Err(DbError::AuthorizationRejected), Ok(()))
    ));
    drop(service);
    close_shared(database);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[tokio::test]
async fn local_operator_issues_a_hash_only_grant_and_account_failure_restores_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("operator.sqlite");
    let database = Database::open(path.clone(), 8).unwrap();
    let bound = scope(1, 2);
    let output = Command::new(env!("CARGO_BIN_EXE_mestor-server"))
        .arg("grant-registration")
        .arg(&path)
        .arg(hex(bound.operation().as_bytes()))
        .arg(hex(&bound.commitment()))
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let raw = std::str::from_utf8(&output.stdout).unwrap().trim();
    assert_eq!(raw.len(), 64);
    let token = GrantToken::new(std::array::from_fn(|i| {
        u8::from_str_radix(&raw[2 * i..2 * i + 2], 16).unwrap()
    }))
    .unwrap();
    let rollback_token = token.clone();
    let rollback_scope = bound.clone();
    let rejected = database
        .transaction(move |tx| {
            let (digest, source, lifetime): (Vec<u8>, String, i64) = tx.query_row(
            "SELECT token_hash, source, expires_at - created_at FROM registration_authorizations",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
            assert_ne!(digest, rollback_token.as_bytes());
            assert_eq!((source.as_str(), lifetime), ("operator", 120));
            consume_grant(tx, &rollback_scope, &rollback_token)?;
            tx.execute(
                "INSERT INTO accounts(account_id, created_at) VALUES (x'01', 10)",
                [],
            )?;
            Ok(())
        })
        .await;
    assert_eq!(rejected, Err(DbError::Constraint));
    database
        .transaction(move |tx| consume_grant(tx, &bound, &token))
        .await
        .unwrap();
    let another = scope(3, 4);
    let expired = issue_operator_grant(&database, another.operation(), another.commitment())
        .await
        .unwrap();
    database.transaction(|tx| {
        tx.execute("UPDATE registration_authorizations SET created_at = 0, expires_at = 1 WHERE consumed_at IS NULL", [])?;
        Ok(())
    }).await.unwrap();
    assert_eq!(
        database
            .transaction(move |tx| consume_grant(tx, &another, &expired))
            .await,
        Err(DbError::AuthorizationRejected)
    );
    database.close().unwrap();
}

#[tokio::test]
async fn allocation_ceiling_releases_expired_rows_in_bounded_batches() {
    let directory = tempfile::tempdir().unwrap();
    let database = Arc::new(Database::open(directory.path().join("cap.sqlite"), 8).unwrap());
    let service = CaptchaService::new(database.clone());
    database
        .transaction(|tx| {
            tx.execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<256)
             INSERT INTO captcha_challenges
                (challenge_id, operation_id, context_hash, parameters, created_at, expires_at)
             SELECT CAST(printf('%016d', i) AS BLOB), zeroblob(16), zeroblob(32), x'0102',
                unixepoch(), unixepoch()+120 FROM n",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        service.handle(CaptchaRequest::Start(scope(1, 2))).await,
        Err(ErrorCode::Busy)
    );
    database
        .transaction(|tx| {
            tx.execute(
                "UPDATE captcha_challenges SET created_at = 0, expires_at = 1",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let _ = start(&service, scope(1, 2)).await;
    let count: i64 = database
        .transaction(|tx| {
            Ok(
                tx.query_row("SELECT count(*) FROM captcha_challenges", [], |row| {
                    row.get(0)
                })?,
            )
        })
        .await
        .unwrap();
    assert_eq!(count, 225);
    database
        .transaction(|tx| {
            tx.execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<256)
             INSERT INTO registration_authorizations
                (token_hash, operation_id, context_hash, source, created_at, expires_at)
             SELECT CAST(printf('%032d', i) AS BLOB), zeroblob(16), zeroblob(32), 'operator',
                unixepoch(), unixepoch()+120 FROM n",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let bound = scope(1, 2);
    assert_eq!(
        issue_operator_grant(&database, bound.operation(), bound.commitment()).await,
        Err(DbError::Busy)
    );
    drop(service);
    close_shared(database);
}

#[tokio::test]
async fn tls_shell_routes_captcha_and_keeps_registration_dispatch_gated() {
    let directory = tempfile::tempdir().unwrap();
    let database = Arc::new(Database::open(directory.path().join("tls.sqlite"), 8).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let trust = ServiceTrust::from_json(include_bytes!(
        "../../service-channel/tests/fixtures/trust.json"
    ))
    .unwrap();
    let endpoint = ServerEndpoint::new(
        trust.clone(),
        include_bytes!("../../service-channel/tests/fixtures/leaf.der"),
        include_bytes!("../../service-channel/tests/fixtures/TEST-ONLY-leaf-key.der"),
    )
    .unwrap();
    let (stop, signal) = oneshot::channel();
    let server = tokio::spawn(serve_tls_with_captcha(
        listener,
        Config::default(),
        endpoint,
        CaptchaService::new(database.clone()),
        async {
            let _ = signal.await;
        },
    ));
    let mut channel = ClientEndpoint::new(trust)
        .unwrap()
        .connect(TcpStream::connect(address).await.unwrap())
        .await
        .unwrap();
    support::send(
        &mut channel,
        &support::request(
            1,
            RequestMessage::Hello {
                min_minor: 0,
                max_minor: 0,
            },
        ),
    )
    .await;
    assert!(matches!(
        support::response(&mut channel).await.message,
        ResponseMessage::Hello { .. }
    ));
    let bound = scope(1, 2);
    support::send(
        &mut channel,
        &support::request(
            2,
            RequestMessage::Captcha(CaptchaRequest::Start(bound.clone())),
        ),
    )
    .await;
    let ResponseMessage::Captcha(CaptchaResponse::Challenge(images)) =
        support::response(&mut channel).await.message
    else {
        panic!("expected TLS challenge");
    };
    let expected = answer(&database, images.id).await;
    support::send(
        &mut channel,
        &support::request(
            3,
            RequestMessage::Captcha(solve(bound.clone(), images.id, expected)),
        ),
    )
    .await;
    assert!(matches!(
        support::response(&mut channel).await.message,
        ResponseMessage::Captcha(CaptchaResponse::Granted(_))
    ));
    use mestor_protocol::account::{AccountRequest, OpaqueMessage, Username};
    support::send(
        &mut channel,
        &support::request(
            4,
            RequestMessage::Account(AccountRequest::RegisterStart {
                operation: bound.operation(),
                username: Username::new("alice").unwrap(),
                opaque: OpaqueMessage::new(&[1]).unwrap(),
            }),
        ),
    )
    .await;
    assert_eq!(
        support::response(&mut channel).await.message,
        ResponseMessage::Error(ErrorCode::OperationUnavailable)
    );
    drop(channel);
    stop.send(()).unwrap();
    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    close_shared(database);
}
