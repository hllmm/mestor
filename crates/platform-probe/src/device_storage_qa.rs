//! Android Keystore integration and private qualification entry point.
#[cfg(feature = "device-storage-qualification")]
use jni::{
    JNIEnv,
    objects::JString,
    sys::{jboolean, jint},
};
use jni::{
    JavaVM,
    objects::{JClass, JObject, JValue},
};
use mestor_authentication::device_storage::{AndroidProtector, StoreError};
#[cfg(feature = "device-storage-qualification")]
use mestor_authentication::device_storage::{DeviceSlot, DeviceVault};
#[cfg(feature = "device-storage-qualification")]
use mestor_protocol::account::FlowId;
#[cfg(feature = "device-storage-qualification")]
use std::{fs, path::PathBuf};

pub fn activity_protector(
    app: &slint::android::AndroidApp,
) -> Result<AndroidProtector, StoreError> {
    // AndroidApp owns these JNI references for the duration of this call.
    let vm =
        unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) }.map_err(|_| StoreError::Unavailable)?;
    let raw: jni::sys::jobject = app.activity_as_ptr().cast();
    // JObject is transparent over jobject. Borrow the reference owned by AndroidApp.
    let activity = unsafe { &*std::ptr::from_ref(&raw).cast::<JObject<'_>>() };
    let mut env = vm
        .attach_current_thread()
        .map_err(|_| StoreError::Unavailable)?;
    let result = env.with_local_frame(8, |env| -> jni::errors::Result<Option<AndroidProtector>> {
        let loader = env
            .call_method(activity, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
            .l()?;
        let name = env.new_string("org.mestor.probe.KeystoreBridge")?;
        let class = env
            .call_method(
                loader,
                "loadClass",
                "(Ljava/lang/String;)Ljava/lang/Class;",
                &[JValue::Object(name.as_ref())],
            )?
            .l()?;
        Ok(AndroidProtector::new(env, &JClass::from(class)).ok())
    });
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    result.ok().flatten().ok_or(StoreError::Unavailable)
}

#[unsafe(no_mangle)]
#[cfg(feature = "device-storage-qualification")]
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

#[cfg(feature = "device-storage-qualification")]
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
