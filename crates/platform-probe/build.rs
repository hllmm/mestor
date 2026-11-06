use std::{io::Read, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=MESTOR_QA_TRUST_RECORD");
    if std::env::var_os("CARGO_FEATURE_NETWORK_QUALIFICATION").is_none() {
        return;
    }
    assert_eq!(
        std::env::var("PROFILE").as_deref(),
        Ok("debug"),
        "network-qualification is debug-only and cannot be packaged as a release"
    );
    let source = PathBuf::from(
        std::env::var_os("MESTOR_QA_TRUST_RECORD")
            .expect("Set MESTOR_QA_TRUST_RECORD to an explicitly trusted public QA record"),
    );
    let mut bytes = Vec::new();
    std::fs::File::open(&source)
        .expect("QA trust record unavailable")
        .take(36_865)
        .read_to_end(&mut bytes)
        .expect("QA trust record unreadable");
    assert!(
        !bytes.is_empty() && bytes.len() <= 36_864,
        "QA trust record exceeds bounds"
    );
    println!("cargo:rerun-if-changed={}", source.display());
    std::fs::write(
        PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("qa-service-trust.json"),
        bytes,
    )
    .expect("Could not embed public QA trust record");
}
