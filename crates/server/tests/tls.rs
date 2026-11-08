#[allow(dead_code)]
mod support;
use mestor_protocol::frame::*;
use mestor_protocol::{
    error::ErrorCode,
    mailbox::{Capability, MailboxRequest},
};
use mestor_server::{ServerReport, config::Config, serve_tls};
use mestor_service_channel::{ClientEndpoint, ServerEndpoint, ServiceTrust};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

fn trust() -> ServiceTrust {
    ServiceTrust::from_json(include_bytes!(
        "../../service-channel/tests/fixtures/trust.json"
    ))
    .unwrap()
}
struct RunningTls {
    address: SocketAddr,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<std::io::Result<ServerReport>>,
}
impl RunningTls {
    async fn start(max_connections: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let endpoint = ServerEndpoint::new(
            trust(),
            include_bytes!("../../service-channel/tests/fixtures/leaf.der"),
            include_bytes!("../../service-channel/tests/fixtures/TEST-ONLY-leaf-key.der"),
        )
        .unwrap();
        let (stop, signal) = oneshot::channel();
        let task = tokio::spawn(serve_tls(
            listener,
            Config {
                bind: address,
                max_connections,
                ..Config::default()
            },
            endpoint,
            async {
                let _ = signal.await;
            },
        ));
        Self {
            address,
            stop,
            task,
        }
    }
    async fn finish(self) -> ServerReport {
        self.stop.send(()).unwrap();
        let report = timeout(Duration::from_secs(2), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(report.task_failures, 0);
        assert_eq!(report.aborted, 0);
        report
    }
}

#[tokio::test]
async fn tls_dispatch_flushes_hello_and_ping_and_rejects_plaintext() {
    let server = RunningTls::start(4).await;
    let tcp = TcpStream::connect(server.address).await.unwrap();
    let mut client = ClientEndpoint::new(trust())
        .unwrap()
        .connect(tcp)
        .await
        .unwrap();
    let _binding = client.take_context().unwrap();
    for (id, message) in [
        (
            1,
            RequestMessage::Hello {
                min_minor: 0,
                max_minor: 0,
            },
        ),
        (2, RequestMessage::Ping { nonce: 42 }),
    ] {
        let request = Request::new(RequestId::new(id).unwrap(), message);
        client
            .write_all(&encode_request(&request).unwrap())
            .await
            .unwrap();
        client.flush().await.unwrap();
        let response = support::response(&mut client).await;
        assert_eq!(response.request_id, id);
        assert!(matches!(
            (id, response.message),
            (1, ResponseMessage::Hello { .. }) | (2, ResponseMessage::Pong { nonce: 42 })
        ));
    }
    client.close().await.unwrap();
    let mut plain = TcpStream::connect(server.address).await.unwrap();
    plain.write_all(b"MSTR invalid plaintext").await.unwrap();
    let mut byte = [0];
    let rejected = timeout(Duration::from_secs(2), plain.read(&mut byte))
        .await
        .unwrap();
    // Rustls may send a TLS alert before closing an invalid plaintext peer.
    match rejected {
        Ok(1) => assert_eq!(byte[0], 0x15),
        Ok(0) | Err(_) => {}
        _ => unreachable!(),
    }
    let report = server.finish().await;
    assert_eq!(report.tls_errors, 1);
    assert_eq!(report.protocol_errors, 0);
}

#[tokio::test]
async fn tls_shell_does_not_enable_mailbox_operations() {
    let server = RunningTls::start(2).await;
    let tcp = TcpStream::connect(server.address).await.unwrap();
    let mut client = ClientEndpoint::new(trust())
        .unwrap()
        .connect(tcp)
        .await
        .unwrap();
    support::hello(&mut client).await;
    support::send(
        &mut client,
        &support::request(
            2,
            RequestMessage::Mailbox(MailboxRequest::Fetch {
                capability: Capability::new([42; 32]).unwrap(),
                after: 0,
            }),
        ),
    )
    .await;
    assert_eq!(
        support::response(&mut client).await,
        Response::error(2, ErrorCode::OperationUnavailable)
    );
    support::send(
        &mut client,
        &support::request(3, RequestMessage::Ping { nonce: 17 }),
    )
    .await;
    assert_eq!(
        support::response(&mut client).await.message,
        ResponseMessage::Pong { nonce: 17 }
    );
    client.close().await.unwrap();
    server.finish().await;
}

#[tokio::test]
async fn pending_tls_uses_the_existing_admission_budget_and_shutdown_path() {
    let server = RunningTls::start(1).await;
    let mut pending = TcpStream::connect(server.address).await.unwrap();
    pending.write_all(&[0x16]).await.unwrap();
    let mut excess = TcpStream::connect(server.address).await.unwrap();
    let mut byte = [0];
    let rejected = timeout(Duration::from_secs(2), excess.read(&mut byte))
        .await
        .unwrap();
    assert!(matches!(rejected, Ok(0) | Err(_)));
    let report = server.finish().await;
    assert_eq!(report.peak_tasks, 1);
    assert_eq!(report.rejected_at_capacity, 1);
}

#[tokio::test]
async fn unclean_tls_close_before_a_new_frame_is_a_transport_failure() {
    let server = RunningTls::start(1).await;
    let endpoint = ClientEndpoint::new(trust()).unwrap();
    let mut client = endpoint
        .connect(TcpStream::connect(server.address).await.unwrap())
        .await
        .unwrap();
    let hello = Request::new(
        RequestId::new(1).unwrap(),
        RequestMessage::Hello {
            min_minor: 0,
            max_minor: 0,
        },
    );
    client
        .write_all(&encode_request(&hello).unwrap())
        .await
        .unwrap();
    client.flush().await.unwrap();
    assert!(matches!(
        support::response(&mut client).await.message,
        ResponseMessage::Hello { .. }
    ));
    // Deliberately omit close_notify. The prior response ensures no partial
    // application prefix is pending before the abrupt underlying TCP EOF.
    drop(client);
    // With one permit, a new verified channel proves the first task completed.
    // Capacity rejections during reaping are expected; retries are bounded.
    let next = timeout(Duration::from_secs(2), async {
        loop {
            let tcp = TcpStream::connect(server.address).await.unwrap();
            if let Ok(channel) = endpoint.connect(tcp).await {
                break channel;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let _ = next.close().await;
    let report = server.finish().await;
    assert_eq!(report.protocol_errors, 0);
    assert_eq!(report.transport_errors, 1);
}
