mod support;
use mestor_protocol::error::ErrorCode;
use mestor_protocol::frame::*;
use mestor_server::config::Config;
use std::time::Duration;
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

#[tokio::test]
async fn hello_ping_and_two_coalesced_frames_work() {
    let server = Running::start(Config::default()).await;
    let mut stream = server.connect().await;
    hello(&mut stream).await;
    let first = request(2, RequestMessage::Ping { nonce: 11 });
    let second = request(3, RequestMessage::Ping { nonce: 12 });
    let mut bytes = encode_request(&first).unwrap();
    bytes.extend(encode_request(&second).unwrap());
    stream.write_all(&bytes).await.unwrap();
    assert_eq!(
        response(&mut stream).await.message,
        ResponseMessage::Pong { nonce: 11 }
    );
    assert_eq!(
        response(&mut stream).await.message,
        ResponseMessage::Pong { nonce: 12 }
    );
    let report = server.finish().await;
    assert_eq!(report.peak_tasks, 1);
    assert_eq!(report.completed, 1);
}

#[tokio::test]
async fn invalid_lengths_fail_without_waiting_for_body_and_next_client_works() {
    let server = Running::start(Config::default()).await;
    for (length, expected) in [
        (0u32, ErrorCode::InvalidLength),
        (u32::MAX, ErrorCode::FrameTooLarge),
    ] {
        let mut stream = server.connect().await;
        stream.write_all(&length.to_be_bytes()).await.unwrap();
        assert_eq!(
            response(&mut stream).await.message,
            ResponseMessage::Error(expected)
        );
    }
    let mut valid = server.connect().await;
    hello(&mut valid).await;
    assert_eq!(server.finish().await.protocol_errors, 2);
}

#[tokio::test]
async fn truncated_prefix_and_body_return_bounded_errors() {
    let server = Running::start(Config::default()).await;
    for bytes in [vec![0, 0], vec![0, 0, 0, 24, 77, 83]] {
        let mut stream = server.connect().await;
        stream.write_all(&bytes).await.unwrap();
        stream.shutdown().await.unwrap();
        let error = response(&mut stream).await;
        assert_eq!(
            error.message,
            ResponseMessage::Error(ErrorCode::TruncatedFrame)
        );
        assert_eq!(encode_response(&error).unwrap().len(), 26);
    }
    assert_eq!(server.finish().await.protocol_errors, 2);
}

#[tokio::test]
async fn incompatible_version_and_wrong_handshake_order_are_rejected() {
    let server = Running::start(Config::default()).await;
    let mut bytes = encode_request(&request(
        1,
        RequestMessage::Hello {
            min_minor: 0,
            max_minor: 0,
        },
    ))
    .unwrap();
    bytes[9] = 2;
    let mut stream = server.connect().await;
    stream.write_all(&bytes).await.unwrap();
    assert_eq!(
        response(&mut stream).await.message,
        ResponseMessage::Error(ErrorCode::UnsupportedVersion)
    );
    let mut stream = server.connect().await;
    send(&mut stream, &request(1, RequestMessage::Ping { nonce: 7 })).await;
    assert_eq!(
        response(&mut stream).await.message,
        ResponseMessage::Error(ErrorCode::UnexpectedMessage)
    );
    assert_eq!(server.finish().await.protocol_errors, 2);
}

#[tokio::test]
async fn reused_request_id_and_budget_close_ready_connections() {
    let server = Running::start(Config {
        max_requests: 2,
        ..Config::default()
    })
    .await;
    let mut stream = server.connect().await;
    hello(&mut stream).await;
    send(&mut stream, &request(1, RequestMessage::Ping { nonce: 8 })).await;
    assert_eq!(
        response(&mut stream).await.message,
        ResponseMessage::Error(ErrorCode::ReusedRequestId)
    );
    let mut stream = server.connect().await;
    hello(&mut stream).await;
    send(&mut stream, &request(2, RequestMessage::Ping { nonce: 8 })).await;
    assert!(matches!(
        response(&mut stream).await.message,
        ResponseMessage::Pong { .. }
    ));
    send(&mut stream, &request(3, RequestMessage::Ping { nonce: 8 })).await;
    assert_eq!(
        response(&mut stream).await.message,
        ResponseMessage::Error(ErrorCode::RequestLimit)
    );
    assert_eq!(server.finish().await.protocol_errors, 2);
}

#[tokio::test]
async fn slow_drip_does_not_reset_the_whole_frame_deadline() {
    let server = Running::start(Config {
        frame_timeout: Duration::from_millis(150),
        ..Config::default()
    })
    .await;
    let stream = server.connect().await;
    let (mut reader, mut writer) = stream.into_split();
    let drip = tokio::spawn(async move {
        let bytes = encode_request(&request(
            1,
            RequestMessage::Hello {
                min_minor: 0,
                max_minor: 0,
            },
        ))
        .unwrap();
        for byte in bytes {
            if writer.write_all(&[byte]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    assert_eq!(
        response(&mut reader).await.message,
        ResponseMessage::Error(ErrorCode::Timeout)
    );
    drip.abort();
    let _ = drip.await;
    assert_eq!(server.finish().await.timeouts, 1);
}

#[tokio::test]
async fn connection_capacity_is_bounded_and_existing_clients_remain_usable() {
    let server = Running::start(Config {
        max_connections: 2,
        ..Config::default()
    })
    .await;
    let mut one = server.connect().await;
    hello(&mut one).await;
    let mut two = server.connect().await;
    hello(&mut two).await;
    let mut excess = server.connect().await;
    let result = timeout(Duration::from_secs(2), excess.read(&mut [0; 1]))
        .await
        .unwrap();
    assert!(matches!(result, Ok(0)) || result.is_err());
    send(&mut one, &request(2, RequestMessage::Ping { nonce: 99 })).await;
    assert_eq!(
        response(&mut one).await.message,
        ResponseMessage::Pong { nonce: 99 }
    );
    let report = server.finish().await;
    assert_eq!(report.rejected_at_capacity, 1);
    assert!(report.peak_tasks <= 2);
    assert_eq!(report.completed, 2);
}

#[tokio::test]
async fn shutdown_interrupts_pending_frame_and_drains_tasks() {
    let server = Running::start(Config::default()).await;
    let mut stream = server.connect().await;
    hello(&mut stream).await;
    stream
        .write_all(&(MAX_FRAME_BODY as u32).to_be_bytes())
        .await
        .unwrap();
    let report = server.finish().await;
    assert_eq!(report.completed, 1);
    assert_eq!(report.aborted, 0);
    assert_eq!(report.timeouts, 0);
}

#[tokio::test]
async fn fragmented_transport_frame_is_reassembled() {
    let (mut writer, mut reader) = tokio::io::duplex(64);
    let value = request(
        1,
        RequestMessage::Hello {
            min_minor: 0,
            max_minor: 0,
        },
    );
    let bytes = encode_request(&value).unwrap();
    let producer = async {
        for byte in bytes {
            writer.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
    };
    let consumer = async {
        assert_eq!(
            mestor_server::transport::read_request(&mut reader)
                .await
                .unwrap()
                .unwrap(),
            value
        );
    };
    tokio::join!(producer, consumer);
}

#[test]
fn cli_help_and_invalid_configuration_do_not_echo_argument_values() {
    let binary = env!("CARGO_BIN_EXE_mestor-server");
    let help = std::process::Command::new(binary)
        .arg("--help")
        .output()
        .unwrap();
    assert!(help.status.success());
    let invalid = std::process::Command::new(binary)
        .args(["--unknown", "canary-cli-secret"])
        .output()
        .unwrap();
    assert!(!invalid.status.success());
    assert!(!String::from_utf8_lossy(&invalid.stderr).contains("canary-cli-secret"));
    let public = std::process::Command::new(binary)
        .args(["--bind", "0.0.0.0:9000"])
        .output()
        .unwrap();
    assert!(!public.status.success());
    let no_tls = std::process::Command::new(binary).output().unwrap();
    assert!(!no_tls.status.success());
    let bad_tls = std::process::Command::new(binary)
        .args([
            "--service-trust",
            "trust-path-canary",
            "--tls-cert-der",
            "cert-path-canary",
            "--tls-key-der",
            "key-path-canary",
        ])
        .output()
        .unwrap();
    assert!(!bad_tls.status.success());
    assert!(!String::from_utf8_lossy(&bad_tls.stderr).contains("canary"));
}
