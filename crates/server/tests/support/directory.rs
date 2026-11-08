use super::*;
use mestor_protocol::directory::{
    DirectoryAction, DirectoryRequest, DirectoryResponse, DisplayName,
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
