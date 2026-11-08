use crate::{OnionService, TorConfig, TorError};
use arti_client::{
    BootstrapBehavior, DataStream, ErrorKind, HasKind, TorClient, config::TorClientConfigBuilder,
};
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::Semaphore;
use tor_rtcompat::PreferredRuntime;

const BOOTSTRAP_DEADLINE: Duration = Duration::from_secs(120);
const CONNECT_DEADLINE: Duration = Duration::from_secs(60);
const MAX_ATTEMPTS: usize = 4;

/// Native startup may call this before creating UI/worker threads. Arti reuses
/// the same initialization. An unrelated preinstalled provider is rejected.
pub fn initialize_crypto_provider() -> Result<(), TorError> {
    static PROVIDER: OnceLock<Result<(), TorError>> = OnceLock::new();
    *PROVIDER.get_or_init(|| {
        rustls::crypto::ring::default_provider()
            .install_default()
            .map_err(|_| TorError::CryptoProvider)
    })
}

/// Clones share one Arti instance, directory cache, guards, and attempt ceiling.
/// Keep this handle for the application lifetime, including reconnects. Dropping
/// a stream never replays application data; account/message retries belong above.
#[derive(Clone)]
pub struct EmbeddedTor {
    client: Arc<TorClient<PreferredRuntime>>,
    service: OnionService,
    attempts: Arc<Semaphore>,
}

impl EmbeddedTor {
    /// Initialize local state without bootstrapping. Requires an active Tokio
    /// runtime with time and I/O enabled. Local filesystem work belongs off the UI
    /// thread. Rejects a TLS provider installed by another component: native startup
    /// should let this adapter install the reviewed Ring provider first.
    pub async fn new(config: TorConfig) -> Result<Self, TorError> {
        tokio::runtime::Handle::try_current().map_err(|_| TorError::Runtime)?;
        initialize_crypto_provider()?;
        let root = config.storage_root;
        let (state, cache) = tokio::task::spawn_blocking(move || crate::storage::prepare(&root))
            .await
            .map_err(|_| TorError::Initialization)??;
        let mut builder = TorClientConfigBuilder::from_directories(state, cache);
        // Never honour ARTI_FS_DISABLE_PERMISSION_CHECKS or its generic counterpart.
        builder.storage().permissions().ignore_environment();
        let config_arti = builder.build().map_err(|_| TorError::Configuration)?;
        let runtime = PreferredRuntime::current().map_err(|_| TorError::Runtime)?;
        let client = TorClient::with_runtime(runtime)
            .config(config_arti)
            .bootstrap_behavior(BootstrapBehavior::Manual)
            .create_unbootstrapped_async()
            .await
            .map_err(|error| match error.kind() {
                ErrorKind::FsPermissions => TorError::StoragePermissions,
                ErrorKind::LocalResourceAlreadyInUse => TorError::StorageBusy,
                _ => TorError::Initialization,
            })?;
        Ok(Self {
            client,
            service: config.service,
            attempts: Arc::new(Semaphore::new(MAX_ATTEMPTS)),
        })
    }

    pub fn service(&self) -> &OnionService {
        &self.service
    }

    /// Background resource hint, not a network firewall. The application must
    /// cancel/gate its own requests; Arti may retain shared bootstrap work.
    pub fn set_background(&self, background: bool) {
        self.client.set_dormant(if background {
            arti_client::DormantMode::Soft
        } else {
            arti_client::DormantMode::Normal
        });
    }

    /// Deadlines bound the caller's wait. Arti's shared background bootstrap may
    /// continue after timeout/cancellation and is reused by the next attempt.
    pub async fn bootstrap(&self) -> Result<(), TorError> {
        let _permit = self.attempts.try_acquire().map_err(|_| TorError::Busy)?;
        self.bootstrap_inner().await
    }

    async fn bootstrap_inner(&self) -> Result<(), TorError> {
        tokio::time::timeout(BOOTSTRAP_DEADLINE, self.client.bootstrap())
            .await
            .map_err(|_| TorError::BootstrapTimeout)?
            .map_err(|_| TorError::Bootstrap)
    }

    /// Connect only to the configured v3 identity and virtual port. Arti's default
    /// non-optimistic stream waits for onion connection completion before returning.
    /// No application data is sent here. OPAQUE/channel-binding integration is a
    /// separate, still-gated account-layer task.
    pub async fn connect_authenticated(
        &self,
        endpoint: &mestor_service_channel::ClientEndpoint,
    ) -> Result<mestor_service_channel::VerifiedChannel<DataStream>, TorError> {
        let _permit = self.attempts.try_acquire().map_err(|_| TorError::Busy)?;
        if endpoint.trust().hostname() != self.service.hostname()
            || endpoint.trust().port() != self.service.port()
        {
            return Err(TorError::ServiceChannel(
                mestor_service_channel::ChannelError::DestinationMismatch,
            ));
        }
        self.bootstrap_inner().await?;
        let stream = tokio::time::timeout(
            CONNECT_DEADLINE,
            self.client
                .connect((self.service.hostname(), self.service.port())),
        )
        .await
        .map_err(|_| TorError::ConnectTimeout)?
        .map_err(|_| TorError::Connect)?;
        endpoint
            .connect(stream)
            .await
            .map_err(TorError::ServiceChannel)
    }
}

impl std::fmt::Debug for EmbeddedTor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EmbeddedTor([redacted])")
    }
}

/// Open reusable mailbox exchanges through the same verified onion transport
/// used for account operations.
pub struct TorMailboxConnector<'a> {
    pub tor: &'a EmbeddedTor,
    pub endpoint: &'a mestor_service_channel::ClientEndpoint,
}

impl mestor_service_channel::MailboxConnector for TorMailboxConnector<'_> {
    type Stream = DataStream;

    async fn connect(
        &self,
    ) -> Result<
        mestor_service_channel::VerifiedChannel<Self::Stream>,
        mestor_service_channel::MailboxFailure,
    > {
        use mestor_service_channel::MailboxFailure;
        self.tor
            .connect_authenticated(self.endpoint)
            .await
            .map_err(|error| match error {
                TorError::ServiceChannel(_) => MailboxFailure::Trust,
                _ => MailboxFailure::Offline,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn offline_initialization_shares_client_and_rejects_attempt_overflow() {
        let service = OnionService::new(
            "lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion",
            9847,
        )
        .unwrap();
        let parent = tempfile::tempdir().unwrap();
        let client =
            EmbeddedTor::new(TorConfig::new(service.clone(), parent.path().join("tor")).unwrap())
                .await
                .unwrap();
        let clone = client.clone();
        assert!(Arc::ptr_eq(&client.client, &clone.client));
        assert!(Arc::ptr_eq(&client.attempts, &clone.attempts));
        assert_eq!(clone.service(), &service);
        let _permits = client
            .attempts
            .try_acquire_many(MAX_ATTEMPTS as u32)
            .unwrap();
        assert_eq!(clone.bootstrap().await, Err(TorError::Busy));
        let trust_json = include_bytes!("../../service-channel/tests/fixtures/trust.json");
        let endpoint = mestor_service_channel::ClientEndpoint::new(
            mestor_service_channel::ServiceTrust::from_json(trust_json).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            clone.connect_authenticated(&endpoint).await,
            Err(TorError::Busy)
        ));
        drop(_permits);
        let wrong_port = String::from_utf8(trust_json.to_vec())
            .unwrap()
            .replace("9847", "9848");
        let endpoint = mestor_service_channel::ClientEndpoint::new(
            mestor_service_channel::ServiceTrust::from_json(wrong_port.as_bytes()).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            clone.connect_authenticated(&endpoint).await,
            Err(TorError::ServiceChannel(
                mestor_service_channel::ChannelError::DestinationMismatch
            ))
        ));
        assert!(!format!("{client:?}").contains(service.hostname()));
        // Manual bootstrap mode: no network bootstrap or application connection
        // is requested by this test. Busy is checked before entering either path.
    }
}
