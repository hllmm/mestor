use super::*;
use mestor_protocol::directory::{
    DirectoryAction, DirectoryRequest, DirectoryResponse, DisplayName, MailboxProvider,
    OnionMailbox,
};

async fn call(
    server: &Running,
    session: &ClientSession,
    seed: &[u8; 32],
    action: DirectoryAction,
) -> ResponseMessage {
    let mut channel = server.connect().await;
    let request = session
        .directory_request(channel.take_context().unwrap(), action, seed)
        .unwrap();
    auth(&mut channel, 2, request).await.message
}

fn lookup(name: &str) -> DirectoryAction {
    DirectoryAction::Lookup(Username::new(name).unwrap())
}

fn update(revision: u64, name: &str, discoverable: bool) -> DirectoryAction {
    DirectoryAction::Update {
        expected_revision: revision,
        display_name: DisplayName::new(name).unwrap(),
        discoverable,
    }
}

fn rename(revision: u64, name: &str) -> DirectoryAction {
    DirectoryAction::Rename {
        expected_revision: revision,
        username: Username::new(name).unwrap(),
    }
}

#[tokio::test]
async fn rename_race_reserves_one_handle_and_preserves_the_opaque_identity() {
    let server = Running::start().await;
    let alice = enroll(&server).await;
    let bob = enroll_as(&server, 2, "bob").await;
    let (_, alice_seed) = alice.private_seeds();
    let (_, bob_seed) = bob.private_seeds();
    let a = login(&server, alice_seed, SessionScope::Device).await;
    let b = login_as(&server, "bob", bob_seed, SessionScope::Device).await;
    for (device, seed) in [(&a, alice_seed), (&b, bob_seed)] {
        assert!(matches!(
            call(&server, device, seed, update(1, "Visible", true)).await,
            ResponseMessage::Authentication(AuthenticationResponse::Directory(
                DirectoryResponse::Own { revision: 2, .. }
            ))
        ));
    }
    let unavailable = ResponseMessage::Error(ErrorCode::UsernameUnavailable);
    assert_eq!(
        call(&server, &a, alice_seed, rename(2, "admin")).await,
        unavailable
    );
    let (a_reply, b_reply) = tokio::join!(
        call(&server, &a, alice_seed, rename(2, "shared")),
        call(&server, &b, bob_seed, rename(2, "shared")),
    );
    let (winner, winner_seed, owner, old, loser, loser_seed, loser_name, result) =
        if a_reply == unavailable {
            (
                &b,
                bob_seed,
                bob.finish_request(),
                "bob",
                &a,
                alice_seed,
                "alice",
                b_reply,
            )
        } else {
            assert_eq!(b_reply, unavailable);
            (
                &a,
                alice_seed,
                alice.finish_request(),
                "alice",
                &b,
                bob_seed,
                "bob",
                a_reply,
            )
        };
    let ResponseMessage::Authentication(AuthenticationResponse::Directory(
        DirectoryResponse::Own {
            entry,
            revision: 3,
            discoverable: true,
        },
    )) = result
    else {
        panic!("expected one renamed account")
    };
    assert_eq!(entry.account, owner.account);
    assert_eq!(entry.ownership_key, owner.ownership_key);
    assert_eq!(entry.username.as_str(), "shared");
    assert_eq!(
        call(&server, winner, winner_seed, rename(2, "different")).await,
        ResponseMessage::Error(ErrorCode::RevisionConflict)
    );
    assert_eq!(
        call(&server, loser, loser_seed, rename(2, old)).await,
        unavailable
    );
    let ResponseMessage::Authentication(AuthenticationResponse::Directory(
        DirectoryResponse::Own {
            entry, revision: 2, ..
        },
    )) = call(&server, loser, loser_seed, DirectoryAction::Own).await
    else {
        panic!("expected unchanged losing account")
    };
    assert_eq!(entry.username.as_str(), loser_name);
    assert_eq!(
        call(&server, loser, loser_seed, lookup(old)).await,
        ResponseMessage::Error(ErrorCode::DirectoryUnavailable)
    );
    let ResponseMessage::Authentication(AuthenticationResponse::Directory(
        DirectoryResponse::Found(entry),
    )) = call(&server, loser, loser_seed, lookup("shared")).await
    else {
        panic!("expected new directory entry")
    };
    assert_eq!(entry.account, owner.account);
    let renamed = login_as(&server, "shared", winner_seed, SessionScope::Device).await;
    assert_eq!(renamed.account(), owner.account);
    let mut channel = server.connect().await;
    let (exchange, reply) = login_begin(&mut channel, old, PASSWORD).await;
    let ResponseMessage::Authentication(reply) = reply.message else {
        panic!("expected dummy login challenge")
    };
    assert!(matches!(
        exchange.finish(reply, winner_seed),
        Err(AuthError::Opaque)
    ));
    server.finish().await;
}

#[tokio::test]
async fn mailbox_preference_is_revision_checked_and_can_return_to_builtin() {
    let server = Running::start().await;
    let account = enroll(&server).await;
    let (_, seed) = account.private_seeds();
    let device = login(&server, seed, SessionScope::Device).await;
    let reply = |revision, provider| {
        ResponseMessage::Authentication(AuthenticationResponse::Directory(
            DirectoryResponse::Mailbox { revision, provider },
        ))
    };
    assert_eq!(
        call(&server, &device, seed, DirectoryAction::Mailbox).await,
        reply(1, MailboxProvider::BuiltIn)
    );
    let host = server.client.trust().hostname();
    let mailbox = OnionMailbox::new(host, 19745).unwrap();
    let external = MailboxProvider::Onion(mailbox);
    assert_eq!(
        call(
            &server,
            &device,
            seed,
            DirectoryAction::SetMailbox {
                expected_revision: 1,
                provider: external.clone(),
            }
        )
        .await,
        reply(2, external.clone())
    );
    assert_eq!(
        call(
            &server,
            &device,
            seed,
            DirectoryAction::SetMailbox {
                expected_revision: 1,
                provider: MailboxProvider::BuiltIn,
            }
        )
        .await,
        ResponseMessage::Error(ErrorCode::RevisionConflict)
    );
    let reauthenticated = login(&server, seed, SessionScope::Device).await;
    assert_eq!(
        call(&server, &reauthenticated, seed, DirectoryAction::Mailbox).await,
        reply(2, external)
    );
    assert_eq!(
        call(
            &server,
            &reauthenticated,
            seed,
            DirectoryAction::SetMailbox {
                expected_revision: 2,
                provider: MailboxProvider::BuiltIn,
            }
        )
        .await,
        reply(3, MailboxProvider::BuiltIn)
    );
    for (host, port) in [
        (host, 0),
        ("example.org", 80),
        ("127.0.0.1", 9847),
        (&host.to_uppercase(), 80),
    ] {
        assert!(OnionMailbox::new(host, port).is_err());
    }
    server.finish().await;
}

#[tokio::test]
async fn deletion_revokes_access_before_cleanup_and_preserves_the_retired_handle() {
    let server = Running::start().await;
    let alice = enroll(&server).await;
    let bob = enroll_as(&server, 2, "bob").await;
    let (_, alice_seed) = alice.private_seeds();
    let (_, bob_seed) = bob.private_seeds();
    let (code, active) = super::recovery_key::installed_key(&server, alice_seed).await;
    let observer = login_as(&server, "bob", bob_seed, SessionScope::Device).await;
    let candidate = login(&server, &[46; 32], SessionScope::Recovery).await;
    assert!(matches!(
        call(&server, &active, alice_seed, update(1, "Erase me", true)).await,
        ResponseMessage::Authentication(AuthenticationResponse::Directory(
            DirectoryResponse::Own { revision: 2, .. }
        ))
    ));
    assert!(matches!(
        call(&server, &observer, bob_seed, lookup("alice")).await,
        ResponseMessage::Authentication(AuthenticationResponse::Directory(
            DirectoryResponse::Found(_)
        ))
    ));
    let delete = |expected_revision| DirectoryAction::Delete { expected_revision };
    assert_eq!(
        call(&server, &active, alice_seed, delete(1)).await,
        ResponseMessage::Error(ErrorCode::RevisionConflict)
    );
    server
        .sql(
            "CREATE TRIGGER deletion_fault BEFORE UPDATE OF retired_at ON usernames
        BEGIN SELECT RAISE(ABORT, 'fixture'); END"
                .into(),
        )
        .await;
    assert_eq!(
        call(&server, &active, alice_seed, delete(2)).await,
        ResponseMessage::Error(ErrorCode::Internal)
    );
    assert!(matches!(
        call(&server, &active, alice_seed, DirectoryAction::Own).await,
        ResponseMessage::Authentication(AuthenticationResponse::Directory(
            DirectoryResponse::Own {
                revision: 2,
                discoverable: true,
                ..
            }
        ))
    ));
    server.sql("DROP TRIGGER deletion_fault;
        CREATE TRIGGER cleanup_fault BEFORE DELETE ON opaque_credentials BEGIN SELECT RAISE(ABORT, 'fixture'); END".into()).await;
    let mut pending = server.connect().await;
    let (exchange, reply) = login_begin(&mut pending, "alice", PASSWORD).await;
    let ResponseMessage::Authentication(reply) = reply.message else {
        panic!("expected active login")
    };
    let (finish, _) = exchange.finish(reply, alice_seed).unwrap();
    assert_eq!(
        call(&server, &active, alice_seed, delete(2)).await,
        ResponseMessage::Authentication(AuthenticationResponse::Directory(
            DirectoryResponse::Deleted
        ))
    );
    assert_eq!(auth(&mut pending, 3, finish).await.message, AUTH_REJECTED);
    assert_eq!(
        call(&server, &active, alice_seed, DirectoryAction::Own).await,
        AUTH_REJECTED
    );
    assert_eq!(
        session(&server, SessionAction::FetchBackup, &candidate, &[46; 32]).await,
        AUTH_REJECTED
    );
    let mut channel = server.connect().await;
    let (_, open) = code
        .open_reset(channel.take_context().unwrap(), &[46; 32])
        .unwrap();
    assert_eq!(auth(&mut channel, 2, open).await.message, AUTH_REJECTED);
    assert_eq!(
        call(&server, &observer, bob_seed, lookup("alice")).await,
        ResponseMessage::Error(ErrorCode::DirectoryUnavailable)
    );
    let account = alice.finish_request().account;
    let pending_count: i64 = server.database.transaction(move |tx| {
        tx.query_row(
            "SELECT count(*) FROM accounts WHERE account_id = ?1 AND deleted_at IS NOT NULL
             AND display_name = '' AND discoverable = 0
             AND NOT EXISTS (SELECT 1 FROM sessions WHERE account_id = ?1 AND revoked_at IS NULL)
             AND NOT EXISTS (SELECT 1 FROM device_authorizations WHERE account_id = ?1 AND revoked_at IS NULL)
             AND NOT EXISTS (SELECT 1 FROM recovery_keys WHERE account_id = ?1)",
            [account.as_bytes()], |row| row.get(0),
        ).map_err(Into::into)
    }).await.unwrap();
    assert_eq!(pending_count, 1);
    assert_eq!(
        receipt(&server, &alice, None).await,
        ResponseMessage::Error(ErrorCode::RegistrationRejected)
    );
    server.sql("DROP TRIGGER cleanup_fault".into()).await;
    timeout(Duration::from_secs(5), async {
        loop {
            let remains: bool = server
                .database
                .transaction(move |tx| {
                    tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM accounts WHERE account_id = ?1)",
                        [account.as_bytes()],
                        |row| row.get(0),
                    )
                    .map_err(Into::into)
                })
                .await
                .unwrap();
            if !remains {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        call(&server, &observer, bob_seed, rename(1, "alice")).await,
        ResponseMessage::Error(ErrorCode::UsernameUnavailable)
    );
    server.finish().await;
}

#[tokio::test]
async fn exact_discovery_respects_visibility_and_profile_revisions() {
    let server = Running::start().await;
    let alice = enroll(&server).await;
    let bob = enroll_as(&server, 2, "bob").await;
    let (_, alice_seed) = alice.private_seeds();
    let (_, bob_seed) = bob.private_seeds();
    let alice_session = login(&server, alice_seed, SessionScope::Device).await;
    let bob_session = login_as(&server, "bob", bob_seed, SessionScope::Device).await;
    let unavailable = ResponseMessage::Error(ErrorCode::DirectoryUnavailable);
    assert_eq!(
        call(&server, &alice_session, alice_seed, lookup("bob")).await,
        unavailable
    );
    assert_eq!(
        call(&server, &alice_session, alice_seed, lookup("unknown")).await,
        unavailable
    );
    let ResponseMessage::Authentication(AuthenticationResponse::Directory(
        DirectoryResponse::Own {
            entry,
            revision,
            discoverable,
        },
    )) = call(&server, &bob_session, bob_seed, DirectoryAction::Own).await
    else {
        panic!("expected owner profile")
    };
    assert_eq!((revision, discoverable), (1, false));
    assert_eq!(entry.account, bob.finish_request().account);
    assert_eq!(entry.display_name.as_str(), "");

    let changed = call(&server, &bob_session, bob_seed, update(1, "Böb 🌱", true)).await;
    assert!(matches!(
        changed,
        ResponseMessage::Authentication(AuthenticationResponse::Directory(
            DirectoryResponse::Own {
                revision: 2,
                discoverable: true,
                ..
            }
        ))
    ));
    let ResponseMessage::Authentication(AuthenticationResponse::Directory(
        DirectoryResponse::Found(found),
    )) = call(&server, &alice_session, alice_seed, lookup("bob")).await
    else {
        panic!("expected exact discovery match")
    };
    assert_eq!(found.account, entry.account);
    assert_eq!(found.username.as_str(), "bob");
    assert_eq!(found.display_name.as_str(), "Böb 🌱");
    assert_eq!(found.ownership_key, bob.finish_request().ownership_key);
    assert!(Username::new("Bob").is_err());
    assert_eq!(
        call(&server, &alice_session, alice_seed, lookup("bob_")).await,
        unavailable
    );
    assert_eq!(
        call(&server, &bob_session, bob_seed, update(1, "stale", false)).await,
        ResponseMessage::Error(ErrorCode::RevisionConflict)
    );
    assert!(matches!(
        call(&server, &bob_session, bob_seed, update(2, "Böb 🌱", false)).await,
        ResponseMessage::Authentication(AuthenticationResponse::Directory(
            DirectoryResponse::Own {
                revision: 3,
                discoverable: false,
                ..
            }
        ))
    ));
    assert_eq!(
        call(&server, &alice_session, alice_seed, lookup("bob")).await,
        unavailable
    );
    assert!(DisplayName::new("hello\nworld").is_err());
    assert!(DisplayName::new(&"é".repeat(65)).is_err());
    server.finish().await;
}

#[tokio::test]
async fn directory_proofs_require_current_device_scope_and_share_an_account_quota() {
    let server = Running::start().await;
    let alice = enroll(&server).await;
    let bob = enroll_as(&server, 2, "bob").await;
    let (_, seed) = alice.private_seeds();
    let (_, bob_seed) = bob.private_seeds();
    let first = login(&server, seed, SessionScope::Device).await;
    let second = login(&server, seed, SessionScope::Device).await;
    let bob = login_as(&server, "bob", bob_seed, SessionScope::Device).await;
    let recovery = login(&server, &[43; 32], SessionScope::Recovery).await;
    let mut channel = server.connect().await;
    let request = first
        .directory_request(channel.take_context().unwrap(), DirectoryAction::Own, seed)
        .unwrap();
    let mut other = server.connect().await;
    assert_eq!(
        auth(&mut other, 2, request.clone()).await.message,
        AUTH_REJECTED
    );
    let AuthenticationRequest::Directory(mut changed) = request else {
        unreachable!()
    };
    changed.action = update(1, "unsigned change", true);
    assert_eq!(
        auth(&mut channel, 2, AuthenticationRequest::Directory(changed))
            .await
            .message,
        AUTH_REJECTED
    );
    let mut channel = server.connect().await;
    assert_eq!(
        auth(
            &mut channel,
            2,
            AuthenticationRequest::Directory(DirectoryRequest {
                token: recovery.token().clone(),
                action: DirectoryAction::Own,
                proof: [0; 64],
            })
        )
        .await
        .message,
        AUTH_REJECTED
    );
    for attempt in 0..16 {
        let session = if attempt % 2 == 0 { &first } else { &second };
        assert_eq!(
            call(&server, session, seed, lookup("missing")).await,
            ResponseMessage::Error(ErrorCode::DirectoryUnavailable)
        );
    }
    assert_eq!(
        call(&server, &second, seed, lookup("missing")).await,
        ResponseMessage::Error(ErrorCode::Busy)
    );
    assert!(matches!(
        call(&server, &bob, bob_seed, DirectoryAction::Own).await,
        ResponseMessage::Authentication(AuthenticationResponse::Directory(
            DirectoryResponse::Own { .. }
        ))
    ));
    server.finish().await;
}

#[tokio::test]
async fn messaging_directory_authenticates_the_owner_and_fences_replaced_generations() {
    use mestor_protocol::contact::MessagingCertificate;

    async fn certificate(
        server: &Running,
        seed: &[u8; 32],
        key_number: u8,
    ) -> (ClientSession, MessagingCertificate) {
        let mut channel = server.connect().await;
        let binding = channel.take_context().unwrap();
        let (login, begin) =
            ClientLoginExchange::start(binding, Username::new("alice").unwrap(), PASSWORD).unwrap();
        let ResponseMessage::Authentication(challenge) = auth(&mut channel, 2, begin).await.message
        else {
            panic!("expected challenge");
        };
        let (finish, completion) = login.finish_for_password_change(challenge, seed).unwrap();
        let ResponseMessage::Authentication(reply) = auth(&mut channel, 3, finish).await.message
        else {
            panic!("expected login");
        };
        let mut device = completion.accept(reply).unwrap();
        let ResponseMessage::Authentication(reply) =
            session(server, SessionAction::PasswordBackup, &device, seed).await
        else {
            panic!("expected ownership backup");
        };
        let owner = device.open_backup(reply).unwrap();
        let mut key = [key_number; 33];
        key[0] = 5;
        let mut raw = [0; 153];
        raw[..16].copy_from_slice(device.account().as_bytes());
        raw[16..48].copy_from_slice(&owner.public_key().unwrap());
        raw[48..56].copy_from_slice(&owner.device_generation().to_be_bytes());
        raw[56..89].copy_from_slice(&key);
        raw[89..].copy_from_slice(&owner.authorize_messaging_key(&key).unwrap());
        (device, MessagingCertificate::new(raw).unwrap())
    }

    let server = Running::start().await;
    let alice = enroll(&server).await;
    let bob = enroll_as(&server, 9, "bob").await;
    let (_, seed_a) = alice.private_seeds();
    let (_, seed_b) = bob.private_seeds();
    let bob = login_as(&server, "bob", seed_b, SessionScope::Device).await;
    let (old, first) = certificate(&server, seed_a, 7).await;
    let lookup = DirectoryAction::LookupMessaging {
        account: old.account(),
        ownership_key: *first.owner_key(),
    };
    let first_reply = ResponseMessage::Authentication(AuthenticationResponse::Directory(
        DirectoryResponse::MessagingIdentity(first.clone()),
    ));
    let mut bad = *first.as_bytes();
    bad[100] ^= 1;
    assert_eq!(
        call(
            &server,
            &old,
            seed_a,
            DirectoryAction::PublishMessaging(MessagingCertificate::new(bad).unwrap())
        )
        .await,
        AUTH_REJECTED
    );
    assert_eq!(
        call(
            &server,
            &old,
            seed_a,
            DirectoryAction::PublishMessaging(first.clone())
        )
        .await,
        first_reply
    );
    assert_eq!(
        call(
            &server,
            &old,
            seed_a,
            DirectoryAction::PublishMessaging(first.clone())
        )
        .await,
        first_reply
    );
    assert_eq!(
        call(&server, &bob, seed_b, lookup.clone()).await,
        first_reply
    );
    let missing = ResponseMessage::Error(ErrorCode::DirectoryUnavailable);
    assert_eq!(
        call(
            &server,
            &bob,
            seed_b,
            DirectoryAction::LookupMessaging {
                account: old.account(),
                ownership_key: [8; 32],
            }
        )
        .await,
        missing
    );
    let (same_device, other_key) = certificate(&server, seed_a, 9).await;
    assert_eq!(
        call(
            &server,
            &same_device,
            seed_a,
            DirectoryAction::PublishMessaging(other_key)
        )
        .await,
        ResponseMessage::Error(ErrorCode::RevisionConflict)
    );

    let next_seed = &[73; 32];
    let (recovery, change) = account_changes::recovery_authorization(&server, next_seed, 75).await;
    assert_eq!(
        account_changes::replacement(&server, &recovery, next_seed, change).await,
        ResponseMessage::Authentication(AuthenticationResponse::DeviceReplaced(2))
    );
    assert_eq!(call(&server, &bob, seed_b, lookup.clone()).await, missing);
    assert_eq!(
        call(
            &server,
            &old,
            seed_a,
            DirectoryAction::PublishMessaging(first.clone())
        )
        .await,
        AUTH_REJECTED
    );

    let (new, next) = certificate(&server, next_seed, 10).await;
    assert_eq!(next.generation(), 2);
    assert_eq!(next.owner_key(), first.owner_key());
    assert_eq!(
        call(
            &server,
            &new,
            next_seed,
            DirectoryAction::PublishMessaging(first)
        )
        .await,
        AUTH_REJECTED
    );
    let fresh_reply = ResponseMessage::Authentication(AuthenticationResponse::Directory(
        DirectoryResponse::MessagingIdentity(next.clone()),
    ));
    assert_eq!(
        call(
            &server,
            &new,
            next_seed,
            DirectoryAction::PublishMessaging(next)
        )
        .await,
        fresh_reply
    );
    assert_eq!(call(&server, &bob, seed_b, lookup).await, fresh_reply);
    server.finish().await;
}
