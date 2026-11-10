use sha2::{Digest, Sha256};
use std::{fmt::Write, io::Read, path::PathBuf};

fn main() {
    embed_windows_icon();
    println!("cargo:rerun-if-env-changed=MESTOR_QA_TRUST_RECORD");
    println!("cargo:rerun-if-env-changed=MESTOR_RELEASE_TRUST_RECORD");
    println!("cargo:rerun-if-env-changed=MESTOR_RELEASE_TRUST_SHA256");
    let release = std::env::var_os("CARGO_FEATURE_RELEASE_ACCOUNTS").is_some();
    let qualification = std::env::var_os("CARGO_FEATURE_NETWORK_QUALIFICATION").is_some();
    if !release && !qualification {
        return;
    }
    assert!(
        !(release && qualification),
        "Release accounts and network qualification are mutually exclusive"
    );
    assert_eq!(
        std::env::var("PROFILE").as_deref(),
        Ok(if release { "release" } else { "debug" }),
        "Release accounts require the release profile and network qualification requires a debug profile"
    );
    let variable = if release {
        "MESTOR_RELEASE_TRUST_RECORD"
    } else {
        "MESTOR_QA_TRUST_RECORD"
    };
    let source = PathBuf::from(
        std::env::var_os(variable)
            .unwrap_or_else(|| panic!("Set {variable} to an explicitly trusted public record")),
    );
    let mut bytes = Vec::new();
    std::fs::File::open(&source)
        .expect("Public trust record unavailable")
        .take(36_865)
        .read_to_end(&mut bytes)
        .expect("Public trust record unreadable");
    assert!(
        !bytes.is_empty() && bytes.len() <= 36_864,
        "Public trust record exceeds bounds"
    );
    if release {
        let expected = std::env::var("MESTOR_RELEASE_TRUST_SHA256")
            .expect("Set MESTOR_RELEASE_TRUST_SHA256 to the reviewed public record hash");
        let mut actual = String::with_capacity(64);
        for byte in Sha256::digest(&bytes) {
            write!(actual, "{byte:02x}").unwrap();
        }
        assert!(
            expected.eq_ignore_ascii_case(&actual),
            "Release trust record SHA-256 mismatch"
        );
    }
    println!("cargo:rerun-if-changed={}", source.display());
    std::fs::write(
        PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("service-trust.json"),
        bytes,
    )
    .expect("Could not embed public trust record");
}

fn embed_windows_icon() {
    let target = std::env::var("TARGET").unwrap();
    if !target.ends_with("-windows-msvc") {
        return;
    }
    println!("cargo:rerun-if-changed=ui/mestor.ico");
    println!("cargo:rerun-if-changed=ui/mestor.rc");
    let output = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("mestor-icon.res");
    let resource_compiler =
        cc::windows_registry::find_tool(&target, "rc.exe").expect("Windows SDK resource compiler");
    let status = resource_compiler
        .to_command()
        .args(["/nologo", "/fo"])
        .arg(&output)
        .arg("ui/mestor.rc")
        .status()
        .expect("Could not run the Windows SDK resource compiler");
    assert!(status.success(), "Could not compile the Mestor icon");
    println!(
        "cargo:rustc-link-arg-bin=mestor-platform-probe-ui={}",
        output.display()
    );
}
