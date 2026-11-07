use crate::{ChannelError, ServiceTrust};
use mestor_protocol::frame::CURRENT_VERSION;

pub(crate) const EXPORTER_LABEL: &[u8] = b"EXPORTER-Channel-Binding";
const CONTEXT_DOMAIN: &[u8] = b"Mestor/OPAQUE/tls-exporter/v1\0";

/// RFC 9266 channel identifier. Not a secret, encryption key or account session.
/// Deliberately not Clone. One binding is issued per verified TLS channel.
pub struct ChannelBinding(pub(crate) [u8; 32]);

pub struct BoundContext {
    context: Vec<u8>,
    expected_key: [u8; 32],
}

impl ChannelBinding {
    /// Consume this channel binding for exactly one OPAQUE mechanism instance.
    /// Close the owning TLS channel at that mechanism's success OR failure.
    pub fn bind(self, service: &ServiceTrust) -> BoundContext {
        let mut context = CONTEXT_DOMAIN.to_vec();
        context.extend_from_slice(&CURRENT_VERSION.major.to_be_bytes());
        context.extend_from_slice(&CURRENT_VERSION.minor.to_be_bytes());
        context.extend_from_slice(service.hostname.as_bytes()); // exactly 62
        context.extend_from_slice(&service.port.to_be_bytes());
        context.extend_from_slice(&service.revision.to_be_bytes());
        context.extend_from_slice(&service.opaque_pin);
        context.extend_from_slice(&self.0);
        BoundContext {
            context,
            expected_key: service.opaque_pin,
        }
    }
}
impl BoundContext {
    pub fn as_bytes(&self) -> &[u8] {
        &self.context
    }
    /// Stable onion hostname and virtual port, without the revision or exporter.
    pub fn service_identity(&self) -> &[u8] {
        let start = CONTEXT_DOMAIN.len() + 4;
        &self.context[start..start + 64]
    }
    /// Pins are public, not passwords. A5 must call this before exposing an
    /// upload/export/session key; this helper does not itself execute OPAQUE.
    pub fn verify_server_key(&self, serialized: &[u8]) -> Result<(), ChannelError> {
        if serialized == self.expected_key {
            Ok(())
        } else {
            Err(ChannelError::ServiceKeyMismatch)
        }
    }
}
impl std::fmt::Debug for ChannelBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelBinding([redacted])")
    }
}
impl std::fmt::Debug for BoundContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BoundContext([redacted])")
    }
}
