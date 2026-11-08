//! Android instrumentation entry point for synthetic Keystore evidence.
#[cfg(not(debug_assertions))]
compile_error!("device-storage qualification requires a debug build");

use jni::{
    JNIEnv,
    objects::{JClass, JString},
    sys::{jboolean, jint},
};
use mestor_authentication::device_storage::{
    AndroidProtector, DeviceSlot, DeviceVault, StoreError,
};
use mestor_protocol::account::FlowId;
use std::{fs, path::PathBuf};

#[unsafe(no_mangle)]
extern "system" fn Java_org_mestor_probe_DeviceStoreQualification_verifyNative(
    mut env: JNIEnv<'_>,
    _: JClass<'_>,
    bridge: JClass<'_>,
    directory: JString<'_>,
    write: jboolean,
) -> jint {
    let result = verify(&mut env, &bridge, &directory, write != 0);
    result.err().unwrap_or(0)
}

fn verify(
    env: &mut JNIEnv<'_>,
    bridge: &JClass<'_>,
    directory: &JString<'_>,
    write: bool,
) -> Result<(), jint> {
    let directory = PathBuf::from(String::from(env.get_string(directory).map_err(|_| 3)?));
    let protector = AndroidProtector::new(env, bridge).map_err(|_| 4)?;
    let mut vault = DeviceVault::new(directory.clone(), protector).map_err(|_| 5)?;
    let seed = [0x63; 32];
    let account = FlowId::new([0x51; 16]).map_err(|_| 6)?;
    let slot = DeviceSlot::for_seed([0x27; 64], account, &seed).map_err(|_| 6)?;
    if vault.verify(&slot) != Err(StoreError::Locked) {
        return Err(7);
    }
    vault.unlock();
    if write {
        vault.persist(&slot, &seed).map_err(|_| 8)?;
    }
    vault.verify(&slot).map_err(|_| 9)?;
    let mut records = fs::read_dir(directory)
        .map_err(|_| 10)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|value| value == "device"));
    let path = records.next().ok_or(10)?;
    if records.next().is_some() {
        return Err(10);
    }
    let bytes = fs::read(&path).map_err(|_| 10)?;
    if bytes.len() != 64 || bytes.windows(seed.len()).any(|bytes| bytes == seed) {
        return Err(11);
    }
    if !write {
        let mut tampered = bytes.clone();
        tampered[63] ^= 1;
        fs::write(&path, tampered).map_err(|_| 12)?;
        let rejected = vault.verify(&slot) == Err(StoreError::Invalid)
            && vault.persist(&slot, &seed) == Err(StoreError::Invalid);
        fs::write(&path, bytes).map_err(|_| 12)?;
        if !rejected {
            return Err(13);
        }
    }
    vault.lock();
    if vault.verify(&slot) != Err(StoreError::Locked) {
        return Err(7);
    }
    Ok(())
}
