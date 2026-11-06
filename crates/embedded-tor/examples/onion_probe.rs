//! Operator-only transport qualification harness. No account requests or secrets.
use mestor_embedded_tor::{EmbeddedTor, OnionService, TorConfig};
use mestor_protocol::frame::{
    Request, RequestId, RequestMessage, ResponseMessage, decode_response, encode_request,
    validate_body_length,
};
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
    if args.len() != 3 {
        eprintln!("usage: onion_probe <private-storage-root> <trusted-v3-onion> <virtual-port>");
        return Err(());
    }
    let hostname = args[1].to_str().ok_or(())?;
    let port = args[2]
        .to_str()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(())?;
    let service = OnionService::new(hostname, port).map_err(|error| eprintln!("{error}"))?;
    let config =
        TorConfig::new(service, PathBuf::from(&args[0])).map_err(|error| eprintln!("{error}"))?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| eprintln!("runtime initialization failed"))?
        .block_on(probe(config))
}

async fn probe(config: TorConfig) -> Result<(), ()> {
    let started = Instant::now();
    let client = EmbeddedTor::new(config)
        .await
        .map_err(|e| eprintln!("{e}"))?;
    eprintln!("local state ready");
    client.bootstrap().await.map_err(|e| eprintln!("{e}"))?;
    eprintln!("bootstrap passed ({} ms)", started.elapsed().as_millis());
    // Both streams must use the same Arti instance. No automatic payload retry.
    for attempt in 1..=2 {
        let mut stream = client.connect().await.map_err(|e| eprintln!("{e}"))?;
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
            .shutdown()
            .await
            .map_err(|_| eprintln!("stream shutdown failed"))?;
        eprintln!("onion hello/ping passed; connection {attempt}");
    }
    eprintln!(
        "transport probe passed ({} ms)",
        started.elapsed().as_millis()
    );
    Ok(())
}
