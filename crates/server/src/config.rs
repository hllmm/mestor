use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

pub const USAGE: &str = "mestor-server [--bind 127.0.0.1:9847] [--max-connections 64] [--frame-timeout-ms 5000] [--max-requests 256] [--shutdown-grace-ms 1000]\nA1 loopback protocol shell. Account operations are unavailable.";

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: SocketAddr,
    pub max_connections: usize,
    pub frame_timeout: Duration,
    pub max_requests: u32,
    pub shutdown_grace: Duration,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9847),
            max_connections: 64,
            frame_timeout: Duration::from_secs(5),
            max_requests: 256,
            shutdown_grace: Duration::from_secs(1),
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
        while let Some(option) = args.next() {
            count += 1;
            if count > 5 {
                return Err(ConfigError::TooManyArguments);
            }
            if !matches!(
                option.as_str(),
                "--bind"
                    | "--max-connections"
                    | "--frame-timeout-ms"
                    | "--max-requests"
                    | "--shutdown-grace-ms"
            ) {
                return Err(ConfigError::UnknownOption);
            }
            let value = args.next().ok_or(ConfigError::MissingValue)?;
            if value.len() > 128 {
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
                _ => return Err(ConfigError::UnknownOption),
            }
        }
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
        {
            return Err(ConfigError::OutOfRange);
        }
        Ok(())
    }
}
