use mestor_server::config::{Config, ConfigError};

fn parse(args: &[&str]) -> Result<Config, ConfigError> {
    Config::from_args(args.iter().map(|value| (*value).to_owned()))
}

#[test]
fn defaults_and_ipv4_ipv6_loopback_bindings_are_valid() {
    assert!(parse(&[]).is_ok());
    assert!(parse(&["--bind", "127.0.0.1:0"]).is_ok());
    assert!(parse(&["--bind", "[::1]:9847"]).is_ok());
}
#[test]
fn public_or_dns_bindings_are_rejected() {
    for address in [
        "0.0.0.0:9847",
        "[::]:9847",
        "192.168.1.1:9847",
        "example.com:9847",
    ] {
        assert!(parse(&["--bind", address]).is_err());
    }
}
#[test]
fn numeric_resource_limits_and_missing_values_are_rejected() {
    for args in [
        vec!["--max-connections", "0"],
        vec!["--max-connections", "1025"],
        vec!["--frame-timeout-ms", "0"],
        vec!["--frame-timeout-ms", "120001"],
        vec!["--max-requests", "0"],
        vec!["--max-requests", "4097"],
        vec!["--shutdown-grace-ms", "0"],
        vec!["--shutdown-grace-ms", "10001"],
        vec!["--max-requests", "not-a-number"],
        vec!["--max-requests"],
    ] {
        assert!(parse(&args).is_err());
    }
}

#[test]
fn mailbox_limits_are_configurable_within_protocol_ceilings() {
    let limits = parse(&[
        "--mailbox-limits",
        "32768,100,4194304,8388608,10,65536,60,7",
    ])
    .unwrap()
    .mailbox_limits;
    assert_eq!(limits.queue_items, 100);
    assert_eq!(limits.retention_seconds, 60);
    assert_eq!(limits.cleanup_items, 7);
    for value in [
        "65537,100,4194304,8388608,10,65536,60,7",
        "32768,100,4194304,8388608,51,65536,60,7",
        "32768,100,4194304,8388608,10,65535,60,7",
        "32768,100,4194304,8388608,10,65536,60,7,8",
        "32768,100,4194304,8388608,10,65536,60",
    ] {
        assert_eq!(
            parse(&["--mailbox-limits", value]).unwrap_err(),
            ConfigError::InvalidValue
        );
    }
}

#[test]
fn tls_options_are_complete_unique_and_redacted() {
    assert!(parse(&["--tls-cert-der", "certificate"]).is_err());
    assert!(parse(&["--max-requests", "1", "--max-requests", "2"]).is_err());
    let config = parse(&[
        "--service-trust",
        "trust-file-canary",
        "--tls-cert-der",
        "certificate-canary",
        "--tls-key-der",
        "private-key-canary",
        "--database",
        "database-path-canary",
    ])
    .unwrap();
    assert!(config.tls_files.is_some());
    assert!(config.database.is_some());
    let debug = format!("{config:?}");
    assert!(!debug.contains("canary"));
}
