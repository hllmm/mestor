use super::*;
use mestor_authentication::opaque::{RecoveryKey, ResetReceipt};
use mestor_protocol::recovery::{RecoveryRequest, RecoveryResponse};

const NEW_PASSWORD: &str = "  Synthetic lost-password a\u{0308} replacement 2026  ";
const CANDIDATE: &[u8; 32] = &[95; 32];

pub(super) async fn installed_key(
    server: &Running,
    seed: &[u8; 32],
) -> (RecoveryKey, ClientSession) {
    let mut channel = server.connect().await;
    let (exchange, reply) = login_begin(&mut channel, "alice", PASSWORD).await;
    let ResponseMessage::Authentication(reply) = reply.message else {
        panic!("expected challenge")
    };
    let (finish, completion) = exchange.finish_for_password_change(reply, seed).unwrap();
    let ResponseMessage::Authentication(reply) = auth(&mut channel, 3, finish).await.message else {
        panic!("expected device session")
    };
    let mut active = completion.accept(reply).unwrap();
    let ResponseMessage::Authentication(backup) =
        session(server, SessionAction::PasswordBackup, &active, seed).await
    else {
        panic!("expected backup")
    };
    let owner = active.open_backup(backup).unwrap();
    let (key, record) = RecoveryKey::enroll(&active, &owner).unwrap();
    for _ in 0..2 {
        let mut channel = server.connect().await;
        let request = active
            .install_recovery_request(channel.take_context().unwrap(), record.clone(), seed)
            .unwrap();
        assert_eq!(
            auth(&mut channel, 2, request).await.message,
            ResponseMessage::Authentication(AuthenticationResponse::Recovery(
                RecoveryResponse::Installed
            ))
        );
    }
    let (_, conflict) = RecoveryKey::enroll(&active, &owner).unwrap();
    let mut channel = server.connect().await;
    let request = active
        .install_recovery_request(channel.take_context().unwrap(), conflict, seed)
        .unwrap();
    assert_eq!(auth(&mut channel, 2, request).await.message, AUTH_REJECTED);
    let wal = std::fs::read(server.db_file("-wal")).unwrap();
    assert!(contains(&wal, &record.envelope));
    assert!(!contains(&wal, key.code()));
    (key, active)
}

async fn ready(
    server: &Running,
    key: &RecoveryKey,
    seed: &[u8; 32],
    operation: u8,
) -> (Channel, ResetReceipt, AuthenticationRequest) {
    let mut channel = server.connect().await;
    let (start, open) = key
        .open_reset(channel.take_context().unwrap(), seed)
        .unwrap();
    let ResponseMessage::Authentication(challenge) = auth(&mut channel, 2, open).await.message
    else {
        panic!("expected recovery challenge")
    };
    let (reset, begin) = start
        .begin(
            challenge,
            FlowId::new([operation; 16]).unwrap(),
            NEW_PASSWORD,
            seed,
        )
        .unwrap();
    let ResponseMessage::Authentication(prepared) = auth(&mut channel, 3, begin).await.message
    else {
        panic!("expected recovery preparation")
    };
    let (receipt, finish) = reset.finish(prepared, seed).unwrap();
    (channel, receipt, finish)
}

async fn retry(server: &Running, receipt: &ResetReceipt, seed: &[u8; 32]) -> ResponseMessage {
    let mut channel = server.connect().await;
    let request = receipt
        .request(channel.take_context().unwrap(), seed)
        .unwrap();
    auth(&mut channel, 2, request).await.message
}

#[tokio::test]
async fn a_missing_or_wrong_code_and_a_tampered_proof_fail_before_oprf() {
    let server = Running::start().await;
    let enrolled = enroll(&server).await;
    let account = enrolled.finish_request().account;
    let wrong = RecoveryKey::from_code(server.client.trust(), account, [87; 32]).unwrap();
    let reject_open = async |key: &RecoveryKey| {
        let mut channel = server.connect().await;
        let (_, open) = key
            .open_reset(channel.take_context().unwrap(), CANDIDATE)
            .unwrap();
        assert_eq!(auth(&mut channel, 2, open).await.message, AUTH_REJECTED);
    };
    reject_open(&wrong).await;
    let (_, original) = enrolled.private_seeds();
    let (key, _) = installed_key(&server, original).await;
    reject_open(&wrong).await;
    let mut channel = server.connect().await;
    let (start, open) = key
        .open_reset(channel.take_context().unwrap(), CANDIDATE)
        .unwrap();
    let ResponseMessage::Authentication(challenge) = auth(&mut channel, 2, open).await.message
    else {
        panic!("expected challenge")
    };
    let (_, mut begin) = start
        .begin(
            challenge,
            FlowId::new([92; 16]).unwrap(),
            NEW_PASSWORD,
            CANDIDATE,
        )
        .unwrap();
    let mut other = server.connect().await;
    let (_, open) = key
        .open_reset(other.take_context().unwrap(), CANDIDATE)
        .unwrap();
    assert!(matches!(
        auth(&mut other, 2, open).await.message,
        ResponseMessage::Authentication(AuthenticationResponse::Recovery(
            RecoveryResponse::Challenge(_)
        ))
    ));
    assert_eq!(
        auth(&mut other, 3, begin.clone()).await.message,
        AUTH_REJECTED
    );
    let AuthenticationRequest::Recovery(RecoveryRequest::Begin { recovery_proof, .. }) = &mut begin
    else {
        panic!("expected begin")
    };
    recovery_proof[0] ^= 1;
    assert_eq!(auth(&mut channel, 3, begin).await.message, AUTH_REJECTED);
    server.finish().await;
}

#[tokio::test]
async fn reset_is_atomic_single_use_and_retryable_after_the_response_is_lost() {
    let server = Running::start().await;
    let enrolled = enroll(&server).await;
    let (owner, original) = enrolled.private_seeds();
    let (created, active) = installed_key(&server, original).await;
    let key = RecoveryKey::from_code(
        server.client.trust(),
        enrolled.finish_request().account,
        *created.code(),
    )
    .unwrap();
    let (mut channel, receipt, finish) = ready(&server, &key, CANDIDATE, 93).await;
    assert_eq!(retry(&server, &receipt, CANDIDATE).await, AUTH_REJECTED);
    server
        .sql(
            "CREATE TRIGGER reset_fails BEFORE INSERT ON operation_receipts
         WHEN NEW.kind = 4 BEGIN SELECT RAISE(ABORT, 'fixture'); END"
                .into(),
        )
        .await;
    assert_eq!(
        auth(&mut channel, 4, finish).await.message,
        ResponseMessage::Error(ErrorCode::Internal)
    );
    assert_eq!(
        session(&server, SessionAction::Resume, &active, original).await,
        ResponseMessage::Authentication(AuthenticationResponse::Resumed(SessionScope::Device))
    );
    server.sql("DROP TRIGGER reset_fails".into()).await;

    let (mut channel, receipt, finish) = ready(&server, &key, CANDIDATE, 94).await;
    send(
        &mut channel,
        &request(4, RequestMessage::Authentication(finish.clone())),
    )
    .await;
    channel.close().await.unwrap();
    let reset = ResponseMessage::Authentication(AuthenticationResponse::Recovery(
        RecoveryResponse::Reset { generation: 2 },
    ));
    timeout(Duration::from_secs(2), async {
        loop {
            let reply = retry(&server, &receipt, CANDIDATE).await;
            if reply == reset {
                break;
            }
            assert_eq!(reply, AUTH_REJECTED);
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let mut channel = server.connect().await;
    assert_eq!(auth(&mut channel, 2, finish).await.message, AUTH_REJECTED);
    let mut channel = server.connect().await;
    let (_, open) = key
        .open_reset(channel.take_context().unwrap(), CANDIDATE)
        .unwrap();
    assert_eq!(auth(&mut channel, 2, open).await.message, AUTH_REJECTED);
    assert_eq!(
        session(&server, SessionAction::Resume, &active, original).await,
        AUTH_REJECTED
    );

    let mut channel = server.connect().await;
    let (exchange, old) = login_begin(&mut channel, "alice", PASSWORD).await;
    let ResponseMessage::Authentication(old) = old.message else {
        panic!("expected challenge")
    };
    assert!(matches!(
        exchange.finish(old, original),
        Err(AuthError::Opaque)
    ));
    let normalized = NEW_PASSWORD.replace("a\u{0308}", "ä");
    assert_password_rejected(&server, "alice", &normalized, CANDIDATE).await;
    let mut channel = server.connect().await;
    let (exchange, new) = login_begin(&mut channel, "alice", NEW_PASSWORD).await;
    let ResponseMessage::Authentication(new) = new.message else {
        panic!("expected challenge")
    };
    let (finish, completion) = exchange.finish_for_password_change(new, CANDIDATE).unwrap();
    let ResponseMessage::Authentication(reply) = auth(&mut channel, 3, finish).await.message else {
        panic!("expected active device")
    };
    let mut active = completion.accept(reply).unwrap();
    assert_eq!(active.scope(), SessionScope::Device);
    let ResponseMessage::Authentication(backup) =
        session(&server, SessionAction::PasswordBackup, &active, CANDIDATE).await
    else {
        panic!("expected backup")
    };
    let AuthenticationResponse::BackupForMutation(ref rotated) = backup else {
        panic!("expected a rotated ownership backup");
    };
    let database = std::fs::read(server.db_file("")).unwrap();
    let wal = std::fs::read(server.db_file("-wal")).unwrap();
    assert!(contains(&wal, rotated.envelope.as_ref()));
    for bytes in [&database, &wal] {
        for canary in [
            PASSWORD.as_bytes(),
            NEW_PASSWORD.as_bytes(),
            key.code(),
            owner,
            original,
            CANDIDATE,
        ] {
            assert!(
                !contains(bytes, canary),
                "recovery canary in a server artifact"
            );
        }
    }
    assert_eq!(
        active.open_backup(backup).unwrap().public_key().unwrap(),
        enrolled.finish_request().ownership_key
    );
    server.finish().await;
}

#[tokio::test]
async fn competing_reset_commits_can_consume_the_code_only_once() {
    let server = Running::start().await;
    let enrolled = enroll(&server).await;
    let (_, original) = enrolled.private_seeds();
    let (key, _) = installed_key(&server, original).await;
    let other = &[96; 32];
    let (a, b) = tokio::join!(
        ready(&server, &key, CANDIDATE, 97),
        ready(&server, &key, other, 98)
    );
    let (mut a, _, finish_a) = a;
    let (mut b, _, finish_b) = b;
    let (a, b) = tokio::join!(auth(&mut a, 4, finish_a), auth(&mut b, 4, finish_b));
    let reset = ResponseMessage::Authentication(AuthenticationResponse::Recovery(
        RecoveryResponse::Reset { generation: 2 },
    ));
    assert!(
        (a.message == reset && b.message == AUTH_REJECTED)
            || (b.message == reset && a.message == AUTH_REJECTED)
    );
    server.finish().await;
}
