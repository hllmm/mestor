use super::*;

pub(super) async fn recovery_authorization(
    server: &Running,
    seed: &[u8; 32],
    operation: u8,
) -> (ClientSession, DeviceReplacement) {
    let mut recovery = recovery_login(server, seed).await;
    let ResponseMessage::Authentication(reply) =
        session(server, SessionAction::ReplacementBackup, &recovery, seed).await
    else {
        panic!("expected backup")
    };
    let owner = recovery.open_backup(reply).unwrap();
    let change = owner
        .authorize_replacement(&recovery, FlowId::new([operation; 16]).unwrap())
        .unwrap();
    (recovery, change)
}

pub(super) async fn replacement(
    server: &Running,
    recovery: &ClientSession,
    seed: &[u8; 32],
    change: DeviceReplacement,
) -> ResponseMessage {
    let mut channel = server.connect().await;
    let request = recovery
        .replacement_request(channel.take_context().unwrap(), change, seed)
        .unwrap();
    auth(&mut channel, 2, request).await.message
}

#[tokio::test]
async fn replacement_rolls_back_then_resolves_a_lost_reply_with_a_fresh_proof() {
    let server = Running::start().await;
    let enrolled = enroll(&server).await;
    let (_, original) = enrolled.private_seeds();
    let old = login(&server, original, SessionScope::Device).await;
    let candidate = &[71; 32];
    let (recovery, change) = recovery_authorization(&server, candidate, 31).await;
    let mut bad_owner = change.clone();
    bad_owner.ownership_proof[0] ^= 1;
    assert_eq!(
        replacement(&server, &recovery, candidate, bad_owner).await,
        AUTH_REJECTED
    );
    server
        .sql(
            "CREATE TRIGGER reject_receipt BEFORE INSERT ON operation_receipts
         WHEN NEW.kind = 2 BEGIN SELECT RAISE(ABORT, 'fixture'); END"
                .into(),
        )
        .await;
    assert_eq!(
        replacement(&server, &recovery, candidate, change.clone()).await,
        ResponseMessage::Error(ErrorCode::Internal)
    );
    assert_eq!(
        session(&server, SessionAction::Resume, &old, original).await,
        ResponseMessage::Authentication(AuthenticationResponse::Resumed(SessionScope::Device))
    );
    server.sql("DROP TRIGGER reject_receipt".into()).await;
    let mut channel = server.connect().await;
    let request = recovery
        .replacement_request(channel.take_context().unwrap(), change.clone(), candidate)
        .unwrap();
    send(
        &mut channel,
        &support::request(2, RequestMessage::Authentication(request.clone())),
    )
    .await;
    channel.close().await.unwrap();
    let replaced = ResponseMessage::Authentication(AuthenticationResponse::DeviceReplaced(2));
    timeout(Duration::from_secs(2), async {
        loop {
            let answer = replacement(&server, &recovery, candidate, change.clone()).await;
            if answer == replaced {
                break;
            }
            assert_eq!(answer, AUTH_REJECTED);
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let mut another = server.connect().await;
    assert_eq!(auth(&mut another, 2, request).await.message, AUTH_REJECTED);
    let mut changed = change.clone();
    changed.expected_generation += 1;
    assert_eq!(
        replacement(&server, &recovery, candidate, changed).await,
        AUTH_REJECTED
    );
    assert_eq!(
        session(&server, SessionAction::Resume, &old, original).await,
        AUTH_REJECTED
    );
    assert_eq!(
        session(&server, SessionAction::Resume, &recovery, candidate).await,
        AUTH_REJECTED
    );
    login(&server, candidate, SessionScope::Device).await;
    server
        .sql("UPDATE operation_receipts SET created_at = 0, expires_at = 1 WHERE kind = 2".into())
        .await;
    assert_eq!(
        replacement(&server, &recovery, candidate, change).await,
        AUTH_REJECTED
    );
    server.finish().await;
}

#[tokio::test]
async fn simultaneous_replacements_authorize_one_candidate() {
    let server = Running::start().await;
    enroll(&server).await;
    let first = &[73; 32];
    let second = &[74; 32];
    let (a, change_a) = recovery_authorization(&server, first, 32).await;
    let (b, change_b) = recovery_authorization(&server, second, 33).await;
    let (a, b) = tokio::join!(
        replacement(&server, &a, first, change_a),
        replacement(&server, &b, second, change_b),
    );
    let replaced = ResponseMessage::Authentication(AuthenticationResponse::DeviceReplaced(2));
    assert!((a == replaced && b == AUTH_REJECTED) || (b == replaced && a == AUTH_REJECTED));
    let count: i64 = server.database.transaction(|tx| {
        tx.query_row("SELECT count(*) FROM device_authorizations WHERE revoked_at IS NULL AND generation = 2",
            [], |row| row.get(0)).map_err(Into::into)
    }).await.unwrap();
    assert_eq!(count, 1);
    server.finish().await;
}

async fn prepare_password_change(
    server: &Running,
    seed: &[u8; 32],
    operation: u8,
    new_password: &str,
) -> (
    Channel,
    ClientSession,
    PasswordCommit,
    AuthenticationRequest,
) {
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
    assert_eq!(active.scope(), SessionScope::Device);
    let ResponseMessage::Authentication(backup) =
        session(server, SessionAction::PasswordBackup, &active, seed).await
    else {
        panic!("expected backup")
    };
    let owner = active.open_backup(backup).unwrap();
    let mut channel = server.connect().await;
    let (state, begin) = PasswordChange::start(
        channel.take_context().unwrap(),
        &active,
        owner,
        FlowId::new([operation; 16]).unwrap(),
        new_password,
        seed,
    )
    .unwrap();
    let ResponseMessage::Authentication(reply) = auth(&mut channel, 2, begin).await.message else {
        panic!("expected password preparation")
    };
    let (change, finish) = state.finish(&active, reply, seed).unwrap();
    (channel, active, change, finish)
}

async fn retry_password(
    server: &Running,
    active: &ClientSession,
    seed: &[u8; 32],
    change: PasswordCommit,
) -> ResponseMessage {
    let mut channel = server.connect().await;
    let request = active
        .password_commit_request(channel.take_context().unwrap(), change, seed)
        .unwrap();
    auth(&mut channel, 2, request).await.message
}

#[tokio::test]
async fn password_rotation_rolls_back_then_updates_the_password_and_same_identity() {
    const NEW_PASSWORD: &str = "  New synthetic a\u{0308} passphrase \0 2768  ";
    let server = Running::start().await;
    let enrolled = enroll(&server).await;
    let (_, device) = enrolled.private_seeds();
    let (recovery_key, _) = super::recovery_key::installed_key(&server, device).await;
    let mut candidate = recovery_login(&server, &[44; 32]).await;
    assert_eq!(
        session(
            &server,
            SessionAction::PasswordBackup,
            &candidate,
            &[44; 32]
        )
        .await,
        AUTH_REJECTED
    );
    let (mut first, active, change, finish) =
        prepare_password_change(&server, device, 45, NEW_PASSWORD).await;
    assert_eq!(
        retry_password(&server, &active, device, change).await,
        AUTH_REJECTED
    );
    server
        .sql(
            "CREATE TRIGGER reject_backup BEFORE UPDATE ON identity_backups
        BEGIN SELECT RAISE(ABORT, 'fixture'); END"
                .into(),
        )
        .await;
    assert_eq!(
        auth(&mut first, 3, finish).await.message,
        ResponseMessage::Error(ErrorCode::Internal)
    );
    assert_eq!(
        session(&server, SessionAction::Resume, &active, device).await,
        ResponseMessage::Authentication(AuthenticationResponse::Resumed(SessionScope::Device))
    );
    let ResponseMessage::Authentication(backup) =
        session(&server, SessionAction::FetchBackup, &candidate, &[44; 32]).await
    else {
        panic!("expected pre-rotation backup")
    };
    assert_eq!(
        candidate.open_backup(backup).unwrap().public_key().unwrap(),
        enrolled.finish_request().ownership_key
    );
    server.sql("DROP TRIGGER reject_backup".into()).await;

    let (mut changed, active, change, finish) =
        prepare_password_change(&server, device, 46, NEW_PASSWORD).await;
    send(
        &mut changed,
        &request(3, RequestMessage::Authentication(finish)),
    )
    .await;
    changed.close().await.unwrap();
    let expected = ResponseMessage::Authentication(AuthenticationResponse::PasswordChanged(2));
    timeout(Duration::from_secs(2), async {
        loop {
            let reply = retry_password(&server, &active, device, change.clone()).await;
            if reply == expected {
                break;
            }
            assert_eq!(reply, AUTH_REJECTED);
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let mut conflict = change;
    conflict.backup[120] ^= 1;
    assert_eq!(
        retry_password(&server, &active, device, conflict).await,
        AUTH_REJECTED
    );
    assert_eq!(
        session(&server, SessionAction::Resume, &active, device).await,
        AUTH_REJECTED
    );
    assert_eq!(
        session(&server, SessionAction::Resume, &candidate, &[44; 32]).await,
        AUTH_REJECTED
    );
    let mut channel = server.connect().await;
    let (_, open) = recovery_key
        .open_reset(channel.take_context().unwrap(), &[44; 32])
        .unwrap();
    assert_eq!(auth(&mut channel, 2, open).await.message, AUTH_REJECTED);
    let mut channel = server.connect().await;
    let (old_exchange, old_challenge) = login_begin(&mut channel, "alice", PASSWORD).await;
    let ResponseMessage::Authentication(old_challenge) = old_challenge.message else {
        panic!("expected challenge")
    };
    assert!(matches!(
        old_exchange.finish(old_challenge, device),
        Err(AuthError::Opaque)
    ));

    assert_password_rejected(&server, "alice", NEW_PASSWORD.trim(), device).await;
    let mut channel = server.connect().await;
    let (exchange, reply) = login_begin(&mut channel, "alice", NEW_PASSWORD).await;
    let ResponseMessage::Authentication(reply) = reply.message else {
        panic!("expected challenge")
    };
    let (finish, completion) = exchange.finish(reply, device).unwrap();
    let ResponseMessage::Authentication(reply) = auth(&mut channel, 3, finish).await.message else {
        panic!("expected current device session")
    };
    assert_eq!(
        completion.accept(reply).unwrap().scope(),
        SessionScope::Device
    );
    let mut recovery = recovery_login_with_password(&server, &[44; 32], NEW_PASSWORD).await;
    let ResponseMessage::Authentication(AuthenticationResponse::BackupForMutation(backup)) =
        session(
            &server,
            SessionAction::ReplacementBackup,
            &recovery,
            &[44; 32],
        )
        .await
    else {
        panic!("expected updated backup")
    };
    assert_eq!(
        (
            backup.credential_revision,
            backup.backup_revision,
            backup.device_generation
        ),
        (2, 2, 1)
    );
    assert_eq!(
        recovery
            .open_backup(AuthenticationResponse::BackupForMutation(backup))
            .unwrap()
            .public_key()
            .unwrap(),
        enrolled.finish_request().ownership_key
    );
    server.finish().await;
}

#[tokio::test]
async fn concurrent_password_preparations_share_one_revision_fence() {
    let server = Running::start().await;
    let enrolled = enroll(&server).await;
    let (_, device) = enrolled.private_seeds();
    let (mut a, _, _, first) =
        prepare_password_change(&server, device, 51, "first replacement password").await;
    let (mut b, _, _, second) =
        prepare_password_change(&server, device, 52, "second replacement password").await;
    let (a, b) = tokio::join!(auth(&mut a, 3, first), auth(&mut b, 3, second));
    let changed = ResponseMessage::Authentication(AuthenticationResponse::PasswordChanged(2));
    assert!(
        (a.message == changed && b.message == AUTH_REJECTED)
            || (b.message == changed && a.message == AUTH_REJECTED)
    );
    server.finish().await;
}

#[tokio::test]
async fn replacement_revokes_the_session_of_an_open_password_exchange() {
    let server = Running::start().await;
    let enrolled = enroll(&server).await;
    let (_, device) = enrolled.private_seeds();
    let (mut old_channel, _, _, finish) =
        prepare_password_change(&server, device, 53, "unused next synthetic password").await;
    let candidate = &[75; 32];
    let (recovery, change) = recovery_authorization(&server, candidate, 54).await;
    assert_eq!(
        replacement(&server, &recovery, candidate, change).await,
        ResponseMessage::Authentication(AuthenticationResponse::DeviceReplaced(2))
    );
    assert_eq!(
        auth(&mut old_channel, 3, finish).await.message,
        AUTH_REJECTED
    );
    login(&server, candidate, SessionScope::Device).await;
    server.finish().await;
}
