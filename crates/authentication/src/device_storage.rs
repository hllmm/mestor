//! Protected device seeds. Portable ownership backups use a separate format.
use mestor_protocol::account::FlowId;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
pub use android::AndroidProtector;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::DpapiProtector;
#[cfg(test)]
mod tests;

const HEADER: &[u8; 4] = b"MDS1";
const MAX_BLOB: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    Locked,
    Unavailable,
    Invalid,
    Missing,
    Io,
}

#[derive(Clone)]
pub struct DeviceSlot {
    service: [u8; 64],
    account: FlowId,
    public_key: [u8; 32],
}

impl DeviceSlot {
    pub fn new(service: [u8; 64], account: FlowId, public_key: [u8; 32]) -> Self {
        Self {
            service,
            account,
            public_key,
        }
    }

    pub fn matches(&self, service: &[u8], account: FlowId) -> bool {
        self.service == service && self.account == account
    }

    pub fn for_seed(
        service: [u8; 64],
        account: FlowId,
        seed: &[u8; 32],
    ) -> Result<Self, StoreError> {
        let key = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| StoreError::Invalid)?;
        let public_key = key
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| StoreError::Invalid)?;
        Ok(Self::new(service, account, public_key))
    }

    fn context(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"Mestor/local-device-seed/v1\0");
        digest.update(HEADER);
        digest.update(self.service);
        digest.update(self.account.as_bytes());
        digest.update(self.public_key);
        digest.finalize().into()
    }

    fn matches_seed(&self, seed: &[u8; 32]) -> bool {
        Ed25519KeyPair::from_seed_unchecked(seed)
            .is_ok_and(|key| key.public_key().as_ref() == self.public_key)
    }
}

mod sealed {
    pub trait Sealed {}
}

/// Platform protection is mandatory. Implementations are owned by this crate.
pub trait DeviceProtector: sealed::Sealed {
    fn wrap(&mut self, context: &[u8; 32], seed: &[u8; 32]) -> Result<Vec<u8>, StoreError>;
    fn unwrap(
        &mut self,
        context: &[u8; 32],
        blob: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, StoreError>;
}

impl<P: DeviceProtector> sealed::Sealed for &mut P {}
impl<P: DeviceProtector> DeviceProtector for &mut P {
    fn wrap(&mut self, context: &[u8; 32], seed: &[u8; 32]) -> Result<Vec<u8>, StoreError> {
        (**self).wrap(context, seed)
    }

    fn unwrap(
        &mut self,
        context: &[u8; 32],
        blob: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, StoreError> {
        (**self).unwrap(context, blob)
    }
}

pub struct DeviceVault<P> {
    private_dir: PathBuf,
    protector: P,
    unlocked: bool,
}

impl<P: DeviceProtector> DeviceVault<P> {
    /// The caller supplies an existing, app-private directory it controls.
    pub fn new(private_dir: PathBuf, protector: P) -> Result<Self, StoreError> {
        if !private_dir.is_absolute() || !private_dir.is_dir() {
            return Err(StoreError::Io);
        }
        Ok(Self {
            private_dir,
            protector,
            unlocked: false,
        })
    }

    /// Call after application unlock. Merely constructing the vault leaves it locked.
    pub fn unlock(&mut self) {
        self.unlocked = true;
    }

    pub fn lock(&mut self) {
        self.unlocked = false;
    }

    pub fn persist(&mut self, slot: &DeviceSlot, seed: &[u8; 32]) -> Result<(), StoreError> {
        self.check_unlocked()?;
        if !slot.matches_seed(seed) {
            return Err(StoreError::Invalid);
        }
        let path = self.path(slot);
        match self.read_seed(slot, &path) {
            Ok(_) => return Ok(()),
            Err(StoreError::Missing) => {}
            Err(error) => return Err(error),
        }
        let protected = self.protector.wrap(&slot.context(), seed)?;
        if protected.is_empty() || protected.len() > MAX_BLOB {
            return Err(StoreError::Invalid);
        }
        let mut pending =
            tempfile::NamedTempFile::new_in(&self.private_dir).map_err(|_| StoreError::Io)?;
        pending
            .write_all(HEADER)
            .and_then(|_| pending.write_all(&protected))
            .and_then(|_| pending.as_file().sync_all())
            .map_err(|_| StoreError::Io)?;
        match pending.persist_noclobber(&path) {
            Ok(_) => Ok(()),
            Err(error) if error.error.kind() == ErrorKind::AlreadyExists => self.verify(slot),
            Err(_) => Err(StoreError::Io),
        }
    }

    /// Derive a separate storage key from the unlocked device credential.
    /// The account signing seed never leaves the vault.
    pub fn messaging_storage_key(
        &mut self,
        slot: &DeviceSlot,
    ) -> Result<Zeroizing<[u8; 32]>, StoreError> {
        use ring::hkdf::{HKDF_SHA256, Salt};
        let seed = self.load(slot)?;
        let salt = Salt::new(HKDF_SHA256, &slot.context());
        let material = salt.extract(seed.as_ref());
        let label: &[&[u8]] = &[b"Mestor/local-messaging-key/v1\0"];
        let key = material
            .expand(label, HKDF_SHA256)
            .map_err(|_| StoreError::Invalid)?;
        let mut storage = Zeroizing::new([0; 32]);
        key.fill(storage.as_mut())
            .map_err(|_| StoreError::Invalid)?;
        Ok(storage)
    }
    /// Validate a saved seed without returning it to the caller.
    pub fn verify(&mut self, slot: &DeviceSlot) -> Result<(), StoreError> {
        self.load(slot).map(|_| ())
    }

    /// Remove this local slot after the application confirms retirement.
    pub fn remove_retired(&mut self, slot: &DeviceSlot) -> Result<(), StoreError> {
        self.check_unlocked()?;
        match std::fs::remove_file(self.path(slot)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(_) => Err(StoreError::Io),
        }
    }

    pub(crate) fn load(&mut self, slot: &DeviceSlot) -> Result<Zeroizing<[u8; 32]>, StoreError> {
        self.check_unlocked()?;
        self.read_seed(slot, &self.path(slot))
    }

    fn check_unlocked(&self) -> Result<(), StoreError> {
        if self.unlocked {
            Ok(())
        } else {
            Err(StoreError::Locked)
        }
    }

    fn path(&self, slot: &DeviceSlot) -> PathBuf {
        let name: String = slot
            .context()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        self.private_dir.join(format!("{name}.device"))
    }

    fn read_seed(
        &mut self,
        slot: &DeviceSlot,
        path: &Path,
    ) -> Result<Zeroizing<[u8; 32]>, StoreError> {
        let file = File::open(path).map_err(|error| match error.kind() {
            ErrorKind::NotFound => StoreError::Missing,
            _ => StoreError::Io,
        })?;
        if !file.metadata().map_err(|_| StoreError::Io)?.is_file() {
            return Err(StoreError::Invalid);
        }
        let mut bytes = Vec::new();
        file.take((HEADER.len() + MAX_BLOB + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| StoreError::Io)?;
        let blob = bytes.strip_prefix(HEADER).ok_or(StoreError::Invalid)?;
        if blob.is_empty() || blob.len() > MAX_BLOB {
            return Err(StoreError::Invalid);
        }
        let seed = self.protector.unwrap(&slot.context(), blob)?;
        if !slot.matches_seed(&seed) {
            return Err(StoreError::Invalid);
        }
        Ok(seed)
    }
}
