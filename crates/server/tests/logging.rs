//! Separate process so other network tests cannot change tracing callsite interest.
mod support;
use mestor_protocol::account::{AccountRequest, OpaqueMessage, Username};
use mestor_protocol::error::ErrorCode;
use mestor_protocol::frame::*;
use mestor_server::config::Config;
use support::*;

#[path = "support/capture.rs"]
mod capture;
use capture::Capture;

#[tokio::test]
async fn account_operations_stay_unavailable_and_canaries_are_not_logged() {
    let capture = Capture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());
    let server = Running::start(Config::default()).await;
    let mut stream = server.connect().await;
    hello(&mut stream).await;
    send(
        &mut stream,
        &request(
            2,
            RequestMessage::Account(AccountRequest::LoginStart {
                username: Username::new("canary_user").unwrap(),
                opaque: OpaqueMessage::new(b"canary-password-payload").unwrap(),
            }),
        ),
    )
    .await;
    assert_eq!(
        response(&mut stream).await.message,
        ResponseMessage::Error(ErrorCode::OperationUnavailable)
    );
    send(&mut stream, &request(3, RequestMessage::Ping { nonce: 22 })).await;
    assert!(matches!(
        response(&mut stream).await.message,
        ResponseMessage::Pong { nonce: 22 }
    ));
    assert_eq!(server.finish().await.protocol_errors, 1);
    let logs = capture.0.lock().unwrap();
    assert!(
        logs.contains("server shell started") && logs.contains("server shell stopped"),
        "captured events: {logs}"
    );
    assert!(!logs.contains("canary_user") && !logs.contains("canary-password-payload"));
}
