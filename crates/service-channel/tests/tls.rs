mod support;
use mestor_service_channel::{ALPN, ChannelError, ClientEndpoint, ServerEndpoint};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use std::sync::Arc;
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn raw_server(
    cert: &[u8],
    versions: &[&'static rustls::SupportedProtocolVersion],
    alpn: &[u8],
) -> tokio_rustls::TlsAcceptor {
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.to_vec())],
                PrivateKeyDer::try_from(KEY.to_vec()).unwrap(),
            )
            .unwrap();
    if !alpn.is_empty() {
        config.alpn_protocols = vec![alpn.to_vec()];
    }
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

#[tokio::test]
async fn verified_handshake_flush_close_and_one_use_exporter() {
    let (mut client, mut server) = pair(trust()).await;
    let a = client.take_context().unwrap();
    let b = server.take_context().unwrap();
    assert!(a.as_bytes() == b.as_bytes(), "endpoint bindings differ");
    assert!(matches!(
        client.take_context(),
        Err(ChannelError::BindingAlreadyTaken)
    ));
    assert!(matches!(
        server.take_context(),
        Err(ChannelError::BindingAlreadyTaken)
    ));
    assert!(!format!("{client:?} {a:?}").contains(HOST));
    client.write_all(b"synthetic request").await.unwrap();
    client.flush().await.unwrap();
    let mut input = [0; 17];
    server.read_exact(&mut input).await.unwrap();
    assert_eq!(&input, b"synthetic request");
    client.close().await.unwrap();
    assert_eq!(server.read(&mut input).await.unwrap(), 0);
    let _ = server.close().await;
    let (mut other, peer) = pair(trust()).await;
    assert!(
        a.as_bytes() != other.take_context().unwrap().as_bytes(),
        "separate TLS connections share a binding"
    );
    let _ = tokio::join!(other.close(), peer.close());
}

#[tokio::test]
async fn wrong_ca_and_wrong_hostname_fail_before_verified_channel() {
    for wrong_ca in [true, false] {
        let mut value = record(&[7; 32]);
        if wrong_ca {
            value["ca_der_hex"] = serde_json::json!(hex(include_bytes!("fixtures/other-root.der")));
        } else {
            value["hostname"] = serde_json::json!(format!("a{}", &HOST[1..]));
        }
        let endpoint = ClientEndpoint::new(parse(&value)).unwrap();
        let server = ServerEndpoint::new(trust(), CERT, KEY).unwrap();
        let (a, b) = tokio::io::duplex(16_384);
        let (result, _) = tokio::join!(endpoint.connect(a), server.accept(b));
        assert!(matches!(result, Err(ChannelError::CertificateRejected)));
    }
}

#[tokio::test]
async fn expired_cert_wrong_alpn_missing_alpn_and_tls12_fail() {
    let expired = include_bytes!("fixtures/expired.der");
    for (cert, versions, alpn) in [
        (expired.as_slice(), vec![&rustls::version::TLS13], ALPN),
        (
            CERT,
            vec![&rustls::version::TLS13],
            b"another-protocol".as_slice(),
        ),
        (CERT, vec![&rustls::version::TLS13], b"".as_slice()),
        (CERT, vec![&rustls::version::TLS12], ALPN),
    ] {
        let server = raw_server(cert, &versions, alpn);
        let client = ClientEndpoint::new(trust()).unwrap();
        let (a, b) = tokio::io::duplex(16_384);
        let (result, _) = tokio::join!(client.connect(a), server.accept(b));
        assert!(result.is_err());
    }
}

#[test]
fn server_refuses_wrong_key_expired_cert_or_wrong_service_at_startup() {
    let mut wrong_key = KEY.to_vec();
    *wrong_key.last_mut().unwrap() ^= 1;
    assert!(ServerEndpoint::new(trust(), CERT, &wrong_key).is_err());
    assert!(ServerEndpoint::new(trust(), include_bytes!("fixtures/expired.der"), KEY).is_err());
    assert!(ServerEndpoint::new(trust(), &vec![0; 16_385], KEY).is_err());
    let mut value = record(&[7; 32]);
    value["hostname"] = serde_json::json!(format!("a{}", &HOST[1..]));
    assert!(ServerEndpoint::new(parse(&value), CERT, KEY).is_err());
}

#[tokio::test(start_paused = true)]
async fn silent_peers_have_bounded_handshake_deadlines() {
    let (a, _b) = tokio::io::duplex(16_384);
    assert!(matches!(
        ClientEndpoint::new(trust()).unwrap().connect(a).await,
        Err(ChannelError::Timeout)
    ));
    let (a, _b) = tokio::io::duplex(16_384);
    assert!(matches!(
        ServerEndpoint::new(trust(), CERT, KEY)
            .unwrap()
            .accept(a)
            .await,
        Err(ChannelError::Timeout)
    ));
}

#[tokio::test]
async fn plaintext_never_becomes_a_verified_service_channel() {
    let server = ServerEndpoint::new(trust(), CERT, KEY).unwrap();
    let (mut a, b) = tokio::io::duplex(16_384);
    a.write_all(b"MSTR plaintext probe").await.unwrap();
    let result = server.accept(b).await;
    assert!(matches!(result, Err(ChannelError::Handshake)));
}

#[tokio::test]
async fn transport_failure_is_not_reported_as_certificate_rejection() {
    let (a, b) = tokio::io::duplex(16_384);
    drop(b);
    let result = ClientEndpoint::new(trust()).unwrap().connect(a).await;
    assert!(matches!(result, Err(ChannelError::Handshake)));
}
