use mestor_platform_probe::storage_probe;

#[test]
fn sqlite_postcard_record_survives_connection_reopen() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let record = storage_probe(&dir.path().join("probe.sqlite"))
        .expect("SQLite write, close, reopen, read, and Postcard decode");
    assert_eq!(record.revision, 1);
    assert_eq!(record.payload, b"mestor-platform-check");
}
