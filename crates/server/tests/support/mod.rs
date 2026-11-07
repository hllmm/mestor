use mestor_protocol::frame::*;
use mestor_server::{ServerReport, config::Config, serve};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;
use tracing::instrument::WithSubscriber;

pub(crate) struct Running {
    address: SocketAddr,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<std::io::Result<ServerReport>>,
}
impl Running {
    pub(crate) async fn start(mut config: Config) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        config.bind = address;
        let (stop, signal) = oneshot::channel();
        let task = tokio::spawn(
            serve(listener, config, async {
                let _ = signal.await;
            })
            .with_current_subscriber(),
        );
        Self {
            address,
            stop,
            task,
        }
    }
    pub(crate) async fn connect(&self) -> TcpStream {
        timeout(Duration::from_secs(2), TcpStream::connect(self.address))
            .await
            .unwrap()
            .unwrap()
    }
    pub(crate) async fn finish(self) -> ServerReport {
        self.stop.send(()).unwrap();
        let report = timeout(Duration::from_secs(2), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(report.task_failures, 0);
        report
    }
}
pub(crate) fn request(id: u64, message: RequestMessage) -> Request {
    Request::new(RequestId::new(id).unwrap(), message)
}
pub(crate) async fn send(stream: &mut (impl tokio::io::AsyncWrite + Unpin), value: &Request) {
    timeout(Duration::from_secs(2), async {
        stream.write_all(&encode_request(value).unwrap()).await?;
        stream.flush().await
    })
    .await
    .unwrap()
    .unwrap();
}
pub(crate) async fn response(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Response {
    timeout(Duration::from_secs(2), async {
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix).await.unwrap();
        let length = u32::from_be_bytes(prefix) as usize;
        validate_body_length(length).unwrap();
        let mut bytes = prefix.to_vec();
        bytes.resize(length + 4, 0);
        stream.read_exact(&mut bytes[4..]).await.unwrap();
        decode_response(&bytes).unwrap()
    })
    .await
    .unwrap()
}
pub(crate) async fn hello(
    stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
) {
    send(
        stream,
        &request(
            1,
            RequestMessage::Hello {
                min_minor: 0,
                max_minor: 1,
            },
        ),
    )
    .await;
    assert!(matches!(
        response(stream).await.message,
        ResponseMessage::Hello {
            selected_minor: 0,
            ..
        }
    ));
}
