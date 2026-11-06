//! Separate process so other network tests cannot change tracing callsite interest.
mod support;
use mestor_protocol::account::{AccountRequest, OpaqueMessage, Username};
use mestor_protocol::error::ErrorCode;
use mestor_protocol::frame::*;
use mestor_server::config::Config;
use std::sync::{Arc, Mutex};
use support::*;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<String>>);
impl tracing::Subscriber for Capture {
    fn register_callsite(
        &self,
        _: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }
    fn max_level_hint(&self) -> Option<tracing::metadata::LevelFilter> {
        Some(tracing::metadata::LevelFilter::TRACE)
    }
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Visitor<'a>(&'a mut String);
        impl tracing::field::Visit for Visitor<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                use std::fmt::Write;
                write!(self.0, "{}={value:?};", field.name()).unwrap();
            }
        }
        event.record(&mut Visitor(&mut self.0.lock().unwrap()));
    }
}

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
