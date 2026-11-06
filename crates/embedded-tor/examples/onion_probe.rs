//! Operator-only transport qualification harness. No account requests or secrets.
use mestor_embedded_tor::{EmbeddedTor, OnionService, TorConfig, TorError};
use mestor_protocol::frame::{
    Request, RequestId, RequestMessage, ResponseMessage, decode_response, encode_request,
    validate_body_length,
};
use mestor_service_channel::{ChannelError, ClientEndpoint, ServiceTrust};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn main() {
    if run().is_err() {
        std::process::exit(1);
    }
}

fn run() -> Result<(), ()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 2 && !(args.len() == 4 && args[2] == "--reject-ca") {
        eprintln!(
            "usage: onion_probe <private-storage-root> <trusted-service-record.json> [--reject-ca <wrong-ca-record.json>]"
        );
        return Err(());
    }
    let trust = ServiceTrust::load(std::path::Path::new(&args[1])).map_err(|e| eprintln!("{e}"))?;
    let service =
        OnionService::new(trust.hostname(), trust.port()).map_err(|error| eprintln!("{error}"))?;
    let endpoint = ClientEndpoint::new(trust).map_err(|e| eprintln!("{e}"))?;
    let reject_endpoint = if args.len() == 4 {
        let trust =
            ServiceTrust::load(std::path::Path::new(&args[3])).map_err(|e| eprintln!("{e}"))?;
        Some(ClientEndpoint::new(trust).map_err(|e| eprintln!("{e}"))?)
    } else {
        None
    };
    let config =
        TorConfig::new(service, PathBuf::from(&args[0])).map_err(|error| eprintln!("{error}"))?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| eprintln!("runtime initialization failed"))?
        .block_on(probe(config, endpoint, reject_endpoint))
}

async fn probe(
    config: TorConfig,
    endpoint: ClientEndpoint,
    reject_endpoint: Option<ClientEndpoint>,
) -> Result<(), ()> {
    let started = Instant::now();
    let client = EmbeddedTor::new(config)
        .await
        .map_err(|e| eprintln!("{e}"))?;
    eprintln!("local state ready");
    client.bootstrap().await.map_err(|e| eprintln!("{e}"))?;
    eprintln!("bootstrap passed ({} ms)", started.elapsed().as_millis());
    // Both streams must use the same Arti instance. No automatic payload retry.
    for attempt in 1..=2 {
        let mut stream = client
            .connect_authenticated(&endpoint)
            .await
            .map_err(|e| eprintln!("{e}"))?;
        let _context = stream.take_context().map_err(|e| eprintln!("{e}"))?;
        if stream.take_context().is_ok() {
            return Err(());
        }
        let exchange = async {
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
                let request = Request::new(RequestId::new(id).map_err(|_| ())?, message);
                stream
                    .write_all(&encode_request(&request).map_err(|_| ())?)
                    .await
                    .map_err(|_| ())?;
                stream.flush().await.map_err(|_| ())?;
                let length = stream.read_u32().await.map_err(|_| ())? as usize;
                validate_body_length(length).map_err(|_| ())?;
                let mut frame = vec![0; length + 4];
                frame[..4].copy_from_slice(&(length as u32).to_be_bytes());
                stream.read_exact(&mut frame[4..]).await.map_err(|_| ())?;
                let response = decode_response(&frame).map_err(|_| ())?;
                if response.request_id != id
                    || !matches!(
                        (id, response.message),
                        (1, ResponseMessage::Hello { .. })
                            | (2, ResponseMessage::Pong { nonce: 42 })
                    )
                {
                    return Err(());
                }
            }
            Ok(())
        };
        tokio::time::timeout(Duration::from_secs(30), exchange)
            .await
            .map_err(|_| eprintln!("protocol exchange timed out"))?
            .map_err(|_| eprintln!("protocol exchange failed"))?;
        stream
            .close()
            .await
            .map_err(|_| eprintln!("stream shutdown failed"))?;
        eprintln!("verified TLS onion hello/ping passed; connection {attempt}");
    }
    if let Some(endpoint) = reject_endpoint {
        // Use the same Arti instance and destination after the positive controls.
        // A transport failure is inconclusive, not a passed certificate test.
        match client.connect_authenticated(&endpoint).await {
            Err(TorError::ServiceChannel(ChannelError::CertificateRejected)) => {
                eprintln!("wrong CA rejected before application traffic");
            }
            Err(error) => {
                eprintln!("negative CA check inconclusive: {error}");
                return Err(());
            }
            Ok(channel) => {
                let _ = channel.close().await;
                eprintln!("negative CA check failed: service was accepted");
                return Err(());
            }
        }
    }
    eprintln!(
        "transport probe passed ({} ms)",
        started.elapsed().as_millis()
    );
    Ok(())
}
