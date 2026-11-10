#[cfg(all(
    windows,
    any(feature = "account-qualification", feature = "release-accounts")
))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    mestor_platform_probe::run_accounts()
}

#[cfg(not(any(
    target_os = "android",
    all(
        windows,
        any(feature = "account-qualification", feature = "release-accounts")
    )
)))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let directory = std::env::temp_dir().join("mestor-platform-probe");
    std::fs::create_dir_all(&directory)?;
    mestor_platform_probe::run_probe(directory.join("probe.sqlite"))
}

#[cfg(target_os = "android")]
fn main() {}
