use super::{DeviceProtector, StoreError, sealed};
use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JByteArray, JClass, JValue},
};
use zeroize::Zeroizing;

const WRAPPED_BYTES: usize = 12 + 32 + 16;

pub struct AndroidProtector {
    vm: JavaVM,
    bridge: GlobalRef,
}

impl AndroidProtector {
    /// Supply the Keystore bridge class loaded by the application's class loader.
    pub fn new(env: &JNIEnv<'_>, bridge: &JClass<'_>) -> Result<Self, StoreError> {
        Ok(Self {
            vm: env.get_java_vm().map_err(|_| StoreError::Unavailable)?,
            bridge: env
                .new_global_ref(bridge)
                .map_err(|_| StoreError::Unavailable)?,
        })
    }

    fn call(
        &self,
        method: &str,
        context: &[u8; 32],
        input: &[u8],
        output: &mut [u8],
        secret_input: bool,
    ) -> Result<(), StoreError> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|_| StoreError::Unavailable)?;
        let result = env.with_local_frame(8, |env| -> jni::errors::Result<bool> {
            let aad = env.byte_array_from_slice(context)?;
            let input = env.byte_array_from_slice(input)?;
            let class: &JClass<'_> = self.bridge.as_obj().into();
            let result = env.call_static_method(
                class,
                method,
                "([B[B)[B",
                &[JValue::Object(input.as_ref()), JValue::Object(aad.as_ref())],
            );
            // Clear any pending Java exception before wiping the JNI input.
            if result.is_err() && env.exception_check()? {
                env.exception_clear()?;
            }
            if secret_input {
                env.set_byte_array_region(&input, 0, &[0; 32])?;
            }
            let output_array = JByteArray::from(result?.l()?);
            if output_array.is_null()
                || env.get_array_length(&output_array)? as usize != output.len()
            {
                return Ok(false);
            }
            // Read the exact bounded length without leaving a second plaintext Vec.
            let mut scratch = Zeroizing::new([0i8; WRAPPED_BYTES]);
            env.get_byte_array_region(&output_array, 0, &mut scratch[..output.len()])?;
            if !secret_input {
                env.set_byte_array_region(&output_array, 0, &[0; 32])?;
            }
            for (dest, src) in output.iter_mut().zip(scratch.iter()) {
                *dest = *src as u8;
            }
            Ok(true)
        });
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
        match result {
            Ok(true) => Ok(()),
            Ok(false) => Err(StoreError::Invalid),
            Err(_) => Err(StoreError::Unavailable),
        }
    }
}

impl sealed::Sealed for AndroidProtector {}

impl DeviceProtector for AndroidProtector {
    fn wrap(&mut self, context: &[u8; 32], seed: &[u8; 32]) -> Result<Vec<u8>, StoreError> {
        let mut output = vec![0; WRAPPED_BYTES];
        self.call("wrap", context, seed, &mut output, true)?;
        Ok(output)
    }

    fn unwrap(
        &mut self,
        context: &[u8; 32],
        blob: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, StoreError> {
        if blob.len() != WRAPPED_BYTES {
            return Err(StoreError::Invalid);
        }
        let mut output = Zeroizing::new([0; 32]);
        self.call("unwrap", context, blob, output.as_mut(), false)?;
        Ok(output)
    }
}
