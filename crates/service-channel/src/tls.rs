use crate::binding::{ChannelBinding, EXPORTER_LABEL};
use crate::{
    ALPN, ChannelError, HANDSHAKE_DEADLINE, MAX_CERTIFICATE_BYTES, MAX_KEY_BYTES, ServiceTrust,
};
use rustls::client::{WebPkiServerVerifier, danger::ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, ProtocolVersion, RootCertStore, ServerConfig, SignatureAlgorithm};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

#[derive(Clone)]
pub struct ClientEndpoint {
    config: Arc<ClientConfig>,
    trust: Arc<ServiceTrust>,
}
#[derive(Clone)]
pub struct ServerEndpoint {
    config: Arc<ServerConfig>,
    trust: Arc<ServiceTrust>,
}

fn roots(trust: &ServiceTrust) -> Result<RootCertStore, ChannelError> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(trust.ca.clone()))
        .map_err(|_| ChannelError::InvalidCertificate)?;
    Ok(roots)
}

impl ClientEndpoint {
    pub fn new(trust: ServiceTrust) -> Result<Self, ChannelError> {
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|_| ChannelError::Configuration)?
                .with_root_certificates(roots(&trust)?)
                .with_no_client_auth();
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_early_data = false;
        Ok(Self {
            config: Arc::new(config),
            trust: Arc::new(trust),
        })
    }
    pub fn trust(&self) -> &ServiceTrust {
        &self.trust
    }

    /// Wrap an existing transport; this crate never opens a network destination.
    /// Application clients must supply this only through EmbeddedTor's matched
    /// destination API. In-memory IO is used by the TLS integration tests.
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        transport: S,
    ) -> Result<VerifiedChannel<S>, ChannelError> {
        let name = ServerName::try_from(self.trust.hostname.clone())
            .map_err(|_| ChannelError::InvalidTrust)?;
        let stream = tokio::time::timeout(
            HANDSHAKE_DEADLINE,
            TlsConnector::from(self.config.clone()).connect(name, transport),
        )
        .await
        .map_err(|_| ChannelError::Timeout)?
        .map_err(|error| {
            match error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            {
                Some(rustls::Error::InvalidCertificate(_)) => ChannelError::CertificateRejected,
                _ => ChannelError::Handshake,
            }
        })?;
        VerifiedChannel::new(stream.into(), self.trust.clone())
    }
}

impl ServerEndpoint {
    pub fn trust(&self) -> &ServiceTrust {
        &self.trust
    }

    pub fn from_files(
        trust: ServiceTrust,
        certificate: &std::path::Path,
        private_key: &std::path::Path,
    ) -> Result<Self, ChannelError> {
        let certificate = crate::read_bounded(certificate, MAX_CERTIFICATE_BYTES)?;
        let private_key = zeroize::Zeroizing::new(crate::read_bounded(private_key, MAX_KEY_BYTES)?);
        Self::new(trust, &certificate, &private_key)
    }
    /// One directly CA-issued Ed25519 leaf, DER PKCS#8 key, strict size bounds.
    /// The supplied service trust must match its chain and SAN before listening.
    pub fn new(
        trust: ServiceTrust,
        certificate: &[u8],
        private_key: &[u8],
    ) -> Result<Self, ChannelError> {
        if certificate.is_empty()
            || certificate.len() > MAX_CERTIFICATE_BYTES
            || private_key.is_empty()
            || private_key.len() > MAX_KEY_BYTES
        {
            return Err(ChannelError::TooLarge);
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let certificate = CertificateDer::from(certificate.to_vec());
        let name =
            ServerName::try_from(trust.hostname.clone()).map_err(|_| ChannelError::InvalidTrust)?;
        // Standard WebPKI verification, also performed by every connecting client.
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots(&trust)?), provider.clone())
            .build()
            .map_err(|_| ChannelError::InvalidCertificate)?
            .verify_server_cert(&certificate, &[], &name, &[], UnixTime::now())
            .map_err(|_| ChannelError::InvalidCertificate)?;
        let key =
            PrivateKeyDer::try_from(private_key.to_vec()).map_err(|_| ChannelError::InvalidKey)?;
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
            .map_err(|_| ChannelError::InvalidKey)?;
        if signing_key.algorithm() != SignatureAlgorithm::ED25519 {
            return Err(ChannelError::InvalidKey);
        }
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| ChannelError::Configuration)?
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .map_err(|_| ChannelError::InvalidKey)?;
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.max_early_data_size = 0;
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        Ok(Self {
            config: Arc::new(config),
            trust: Arc::new(trust),
        })
    }
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        transport: S,
    ) -> Result<VerifiedChannel<S>, ChannelError> {
        let stream = tokio::time::timeout(
            HANDSHAKE_DEADLINE,
            TlsAcceptor::from(self.config.clone()).accept(transport),
        )
        .await
        .map_err(|_| ChannelError::Timeout)?
        .map_err(|_| ChannelError::Handshake)?;
        VerifiedChannel::new(stream.into(), self.trust.clone())
    }
}

/// Only constructed after certificate-authenticated TLS 1.3 and exact ALPN.
/// It is a verified service transport, never an authenticated account session.
/// On the server, the connecting peer has no authenticated client identity.
pub struct VerifiedChannel<S> {
    stream: TlsStream<S>,
    binding: Option<ChannelBinding>,
    trust: Arc<ServiceTrust>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> VerifiedChannel<S> {
    fn new(stream: TlsStream<S>, trust: Arc<ServiceTrust>) -> Result<Self, ChannelError> {
        let (_, connection) = stream.get_ref();
        if connection.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || connection.alpn_protocol() != Some(ALPN)
            || connection.handshake_kind() == Some(rustls::HandshakeKind::Resumed)
        {
            return Err(ChannelError::Protocol);
        }
        let binding = match &stream {
            TlsStream::Client(stream) => {
                stream
                    .get_ref()
                    .1
                    .export_keying_material([0; 32], EXPORTER_LABEL, Some(&[]))
            }
            TlsStream::Server(stream) => {
                stream
                    .get_ref()
                    .1
                    .export_keying_material([0; 32], EXPORTER_LABEL, Some(&[]))
            }
        }
        .map_err(|_| ChannelError::Exporter)?;
        Ok(Self {
            stream,
            binding: Some(ChannelBinding(binding)),
            trust,
        })
    }

    pub fn take_context(&mut self) -> Result<crate::BoundContext, ChannelError> {
        self.binding
            .take()
            .map(|value| value.bind(&self.trust))
            .ok_or(ChannelError::BindingAlreadyTaken)
    }

    /// Consume and close after the single mechanism finishes, including errors.
    pub async fn close(mut self) -> Result<(), ChannelError> {
        tokio::time::timeout(HANDSHAKE_DEADLINE, self.stream.shutdown())
            .await
            .map_err(|_| ChannelError::Timeout)?
            .map_err(|_| ChannelError::Handshake)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VerifiedChannel<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VerifiedChannel<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
macro_rules! redacted {
    ($name:ident $(<$generic:ident>)?) => {
        impl$(<$generic>)? std::fmt::Debug for $name$(<$generic>)? {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "([redacted])"))
            }
        }
    };
}
redacted!(ClientEndpoint);
redacted!(ServerEndpoint);
redacted!(VerifiedChannel<S>);
