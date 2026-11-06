mod support;
use mestor_service_channel::{ChannelError, ServiceTrust, read_bounded};
use support::*;

#[test]
fn strict_bounded_public_record_and_file_reads() {
    let valid = record(&[7; 32]);
    let trust = parse(&valid);
    assert_eq!(trust.hostname(), HOST);
    assert_eq!(trust.port(), 9847);
    assert_eq!(trust.revision(), 1);
    for (key, value) in [
        ("schema", serde_json::json!(2)),
        ("revision", serde_json::json!(0)),
        ("port", serde_json::json!(0)),
        ("hostname", serde_json::json!("example.com")),
        ("hostname", serde_json::json!(format!("https://{HOST}"))),
        ("opaque_server_key_hex", serde_json::json!("00".repeat(32))),
        ("opaque_server_key_hex", serde_json::json!("ff".repeat(33))),
        ("opaque_server_key_hex", serde_json::json!("gg".repeat(32))),
        ("ca_der_hex", serde_json::json!("00".repeat(16_385))),
        ("unrecognized", serde_json::json!(true)),
    ] {
        let mut invalid = valid.clone();
        invalid[key] = value;
        assert!(ServiceTrust::from_json(&serde_json::to_vec(&invalid).unwrap()).is_err());
    }
    let duplicate = serde_json::to_string(&valid)
        .unwrap()
        .replacen('{', "{\"schema\":1,", 1);
    assert!(ServiceTrust::from_json(duplicate.as_bytes()).is_err());
    assert!(matches!(
        ServiceTrust::from_json(&vec![b' '; 36_865]),
        Err(ChannelError::TooLarge)
    ));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("public-record");
    std::fs::write(&path, serde_json::to_vec(&valid).unwrap()).unwrap();
    assert!(ServiceTrust::load(&path).is_ok());
    assert_eq!(read_bounded(&path, 2), Err(ChannelError::TooLarge));
    assert_eq!(read_bounded(&path, usize::MAX), Err(ChannelError::TooLarge));
    assert!(!format!("{trust:?}").contains(HOST));
}
