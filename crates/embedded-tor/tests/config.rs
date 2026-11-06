use mestor_embedded_tor::{OnionService, TorConfig, TorError};

// A legacy v2 address must never be accepted. Tests never connect to a service.
const ONION: &str = "expyuzz4wqqyqhjn.onion";

// Synthetic v3 address encoding the compressed Ed25519 base point (58 66...66).
// The scalar is public; this fixture must never host a real service.
fn fixture() -> String {
    "lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion".into()
}

#[test]
fn canonical_identity_and_port() {
    let hostname = fixture();
    assert_eq!(hostname.len(), 62);
    let service = OnionService::new(&hostname.to_uppercase(), 9847).unwrap();
    assert_eq!(service.hostname(), hostname);
    assert_eq!(service.port(), 9847);
    assert_eq!(service, OnionService::new(&hostname, 9847).unwrap());
    assert_ne!(service, OnionService::new(&hostname, 80).unwrap());
    assert_eq!(OnionService::new(&hostname, 0), Err(TorError::InvalidPort));
}

#[test]
fn rejects_every_non_identity_destination() {
    let hostname = fixture();
    for invalid in [
        String::new(),
        "example.org".into(),
        "127.0.0.1".into(),
        "[::1]".into(),
        ONION.into(),
        format!("https://{hostname}"),
        format!("a.{hostname}"),
        format!("{hostname}:80"),
        format!("{hostname}."),
        format!(" {hostname}"),
        format!("{hostname}/"),
        format!("user@{hostname}"),
        "a".repeat(1_000_000),
        format!("{}\0", &hostname[..61]),
        "ü".repeat(31),
    ] {
        assert_eq!(OnionService::new(&invalid, 80), Err(TorError::InvalidOnion));
    }
}

#[test]
fn rejects_checksum_version_and_encoding_mutations() {
    let hostname = fixture();
    for index in 0..56 {
        let mut corrupt = hostname.as_bytes().to_vec();
        corrupt[index] = if corrupt[index] == b'a' { b'b' } else { b'a' };
        assert!(OnionService::new(std::str::from_utf8(&corrupt).unwrap(), 80).is_err());
    }
    assert!(OnionService::new(&format!("{}9.onion", &hostname[..55]), 80).is_err());
}

#[test]
fn redacts_paths_and_identity_from_debug_and_errors() {
    let hostname = fixture();
    let service = OnionService::new(&hostname, 9847).unwrap();
    let parent = tempfile::tempdir().unwrap();
    let config =
        TorConfig::new(service.clone(), parent.path().join("sensitive-path-canary")).unwrap();
    let debug = format!("{service:?} {config:?} {}", TorError::Connect);
    assert!(!debug.contains(&hostname));
    assert!(!debug.contains("sensitive-path-canary"));
}

#[test]
fn storage_requires_absolute_dedicated_path() {
    let service = OnionService::new(&fixture(), 9847).unwrap();
    for path in ["", ".", "relative/tor"] {
        assert_eq!(
            TorConfig::new(service.clone(), path.into()).unwrap_err(),
            TorError::InvalidStorage
        );
    }
    let parent = tempfile::tempdir().unwrap();
    assert!(TorConfig::new(service.clone(), parent.path().join("../tor")).is_err());
    #[cfg(windows)]
    assert!(TorConfig::new(service, r"\\server\share\tor".into()).is_err());
}
