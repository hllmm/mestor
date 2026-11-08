use super::*;

const SEED: [u8; 32] = [0x63; 32];

fn slot(account: u8) -> DeviceSlot {
    DeviceSlot::for_seed([7; 64], FlowId::new([account; 16]).unwrap(), &SEED).unwrap()
}

struct Unavailable;
impl sealed::Sealed for Unavailable {}
impl DeviceProtector for Unavailable {
    fn wrap(&mut self, _: &[u8; 32], _: &[u8; 32]) -> Result<Vec<u8>, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn unwrap(&mut self, _: &[u8; 32], _: &[u8]) -> Result<Zeroizing<[u8; 32]>, StoreError> {
        Err(StoreError::Unavailable)
    }
}

#[test]
fn locked_or_failed_protection_creates_no_file() {
    let root = tempfile::tempdir().unwrap();
    let mut vault = DeviceVault::new(root.path().into(), Unavailable).unwrap();
    assert_eq!(vault.persist(&slot(1), &SEED), Err(StoreError::Locked));
    vault.unlock();
    assert_eq!(vault.persist(&slot(1), &SEED), Err(StoreError::Unavailable));
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

#[cfg(windows)]
#[test]
fn dpapi_reopens_and_rejects_context_swaps_and_tampering() {
    let root = tempfile::tempdir().unwrap();
    let mut vault = DeviceVault::new(root.path().into(), DpapiProtector).unwrap();
    let first = slot(1);
    vault.unlock();
    assert_eq!(vault.persist(&first, &[8; 32]), Err(StoreError::Invalid));
    vault.persist(&first, &SEED).unwrap();
    let chat_key = vault.messaging_storage_key(&first).unwrap();
    assert_ne!(*chat_key, SEED);
    let path = vault.path(&first);
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.windows(SEED.len()).any(|value| value == SEED));
    vault.persist(&first, &SEED).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    vault.lock();
    assert_eq!(vault.verify(&first), Err(StoreError::Locked));
    assert_eq!(
        vault.messaging_storage_key(&first).err(),
        Some(StoreError::Locked)
    );
    let mut reopened = DeviceVault::new(root.path().into(), DpapiProtector).unwrap();
    reopened.unlock();
    assert_eq!(*reopened.load(&first).unwrap(), SEED);
    assert_eq!(*reopened.messaging_storage_key(&first).unwrap(), *chat_key);
    let different = slot(2);
    std::fs::copy(&path, reopened.path(&different)).unwrap();
    assert_eq!(reopened.verify(&different), Err(StoreError::Invalid));
    let mut tampered = bytes;
    *tampered.last_mut().unwrap() ^= 1;
    std::fs::write(&path, &tampered).unwrap();
    assert_eq!(reopened.verify(&first), Err(StoreError::Invalid));
    assert_eq!(reopened.persist(&first, &SEED), Err(StoreError::Invalid));
    assert_eq!(std::fs::read(&path).unwrap(), tampered);
}

#[cfg(windows)]
#[test]
fn cleanup_removes_only_the_retired_slot_and_can_be_retried() {
    let root = tempfile::tempdir().unwrap();
    let mut vault = DeviceVault::new(root.path().into(), DpapiProtector).unwrap();
    let retired = slot(1);
    let next_seed = [0x92; 32];
    let next = DeviceSlot::for_seed([7; 64], FlowId::new([1; 16]).unwrap(), &next_seed).unwrap();
    vault.unlock();
    vault.persist(&retired, &SEED).unwrap();
    vault.persist(&next, &next_seed).unwrap();
    vault.lock();
    assert_eq!(vault.remove_retired(&retired), Err(StoreError::Locked));
    vault.unlock();
    vault.remove_retired(&retired).unwrap();
    vault.remove_retired(&retired).unwrap();
    assert_eq!(vault.verify(&retired), Err(StoreError::Missing));
    assert_eq!(*vault.load(&next).unwrap(), next_seed);
}
