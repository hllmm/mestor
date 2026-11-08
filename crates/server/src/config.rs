use crate::mailbox::Limits;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

pub const USAGE: &str = "mestor-server --service-trust <public-record.json> --tls-cert-der <leaf.der> --tls-key-der <key.der> [--database <absolute-path>] [--bind 127.0.0.1:9847] [--max-connections 64] [--frame-timeout-ms 5000] [--max-requests 256] [--shutdown-grace-ms 1000] [--mailbox-limits envelope,items,mailbox-bytes,global-bytes,page-items,page-bytes,ttl-seconds,batch]\nmestor-server backup <absolute-database-path> <absolute-new-output-path>\nmestor-server grant-registration <absolute-database-path> <operation-id-hex> <scope-commitment-hex>\nTLS 1.3 loopback protocol shell. Account operations are unavailable.";

#[derive(Clone)]
pub struct TlsFiles {
    pub trust: PathBuf,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
}
impl fmt::Debug for TlsFiles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsFiles([redacted])")
    }
}

#[derive(Clone)]
pub struct DatabaseFile(pub PathBuf);

impl fmt::Debug for DatabaseFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DatabaseFile([redacted])")
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: SocketAddr,
    pub max_connections: usize,
    pub frame_timeout: Duration,
    pub max_requests: u32,
    pub shutdown_grace: Duration,
    pub tls_files: Option<TlsFiles>,
    pub database: Option<DatabaseFile>,
    pub mailbox_limits: Limits,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9847),
            max_connections: 64,
            frame_timeout: Duration::from_secs(5),
            max_requests: 256,
            shutdown_grace: Duration::from_secs(1),
            tls_files: None,
            database: None,
            mailbox_limits: Limits::default(),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    UnknownOption,
    MissingValue,
    InvalidValue,
    NonLoopbackBind,
    OutOfRange,
    TooManyArguments,
    DuplicateOption,
    IncompleteTls,
}
impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ConfigError {}
impl Config {
    pub fn from_args(args: impl IntoIterator<Item = String>) -> Result<Self, ConfigError> {
        let mut config = Self::default();
        let mut args = args.into_iter();
        let mut count = 0;
        let (mut trust, mut certificate, mut private_key) = (None, None, None);
        let mut seen = std::collections::HashSet::new();
        while let Some(option) = args.next() {
            count += 1;
            if count > 10 {
                return Err(ConfigError::TooManyArguments);
            }
            if !matches!(
                option.as_str(),
                "--bind"
                    | "--max-connections"
                    | "--frame-timeout-ms"
                    | "--max-requests"
                    | "--shutdown-grace-ms"
                    | "--service-trust"
                    | "--tls-cert-der"
                    | "--tls-key-der"
                    | "--database"
                    | "--mailbox-limits"
            ) {
                return Err(ConfigError::UnknownOption);
            }
            if !seen.insert(option.clone()) {
                return Err(ConfigError::DuplicateOption);
            }
            let value = args.next().ok_or(ConfigError::MissingValue)?;
            if value.is_empty() || value.len() > 4096 {
                return Err(ConfigError::InvalidValue);
            }
            match option.as_str() {
                "--bind" => config.bind = value.parse().map_err(|_| ConfigError::InvalidValue)?,
                "--max-connections" => {
                    config.max_connections = value.parse().map_err(|_| ConfigError::InvalidValue)?
                }
                "--max-requests" => {
                    config.max_requests = value.parse().map_err(|_| ConfigError::InvalidValue)?
                }
                "--frame-timeout-ms" => {
                    config.frame_timeout =
                        Duration::from_millis(value.parse().map_err(|_| ConfigError::InvalidValue)?)
                }
                "--shutdown-grace-ms" => {
                    config.shutdown_grace =
                        Duration::from_millis(value.parse().map_err(|_| ConfigError::InvalidValue)?)
                }
                "--service-trust" => trust = Some(PathBuf::from(value)),
                "--tls-cert-der" => certificate = Some(PathBuf::from(value)),
                "--tls-key-der" => private_key = Some(PathBuf::from(value)),
                "--database" => config.database = Some(DatabaseFile(PathBuf::from(value))),
                "--mailbox-limits" => {
                    config.mailbox_limits = value.parse().map_err(|_| ConfigError::InvalidValue)?
                }
                _ => return Err(ConfigError::UnknownOption),
            }
        }
        config.tls_files = match (trust, certificate, private_key) {
            (None, None, None) => None, // A1 test API; executable requires all three.
            (Some(trust), Some(certificate), Some(private_key)) => Some(TlsFiles {
                trust,
                certificate,
                private_key,
            }),
            _ => return Err(ConfigError::IncompleteTls),
        };
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.bind.ip().is_loopback() {
            return Err(ConfigError::NonLoopbackBind);
        }
        if !(1..=1024).contains(&self.max_connections)
            || !(1..=4096).contains(&self.max_requests)
            || !(Duration::from_millis(100)..=Duration::from_secs(120))
                .contains(&self.frame_timeout)
            || !(Duration::from_millis(10)..=Duration::from_secs(10)).contains(&self.shutdown_grace)
            || !self.mailbox_limits.valid()
        {
            return Err(ConfigError::OutOfRange);
        }
        Ok(())
    }
}
