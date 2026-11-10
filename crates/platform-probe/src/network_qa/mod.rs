//! Shared native network lifecycle and trust storage.
pub mod lifecycle;
pub(crate) mod revision;
#[cfg(windows)]
pub mod windows_power;

#[cfg(feature = "network-qualification")]
mod probe;
#[cfg(feature = "network-qualification")]
pub use probe::{Snapshot, Worker};

pub(crate) const BUNDLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/service-trust.json"));

pub(crate) fn check_creation_policy() -> Result<(), &'static str> {
    #[cfg(target_os = "android")]
    {
        use std::io::Read;
        let mut status = String::new();
        std::fs::File::open("/proc/self/status")
            .map_err(|_| "creation-policy")?
            .take(16_384)
            .read_to_string(&mut status)
            .map_err(|_| "creation-policy")?;
        let mask = status
            .lines()
            .find_map(|line| line.strip_prefix("Umask:"))
            .and_then(|s| u32::from_str_radix(s.trim(), 8).ok())
            .ok_or("creation-policy")?;
        if mask & 0o077 != 0o077 {
            return Err("creation-policy");
        }
    }
    Ok(())
}
