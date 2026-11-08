use super::{DeviceProtector, MAX_BLOB, StoreError, sealed};
use std::{ptr, slice};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
};
use zeroize::{Zeroize, Zeroizing};

pub struct DpapiProtector;
impl sealed::Sealed for DpapiProtector {}

struct Output(CRYPT_INTEGER_BLOB);

impl Output {
    fn bytes(&self, max: usize) -> Result<&[u8], StoreError> {
        let len = self.0.cbData as usize;
        if self.0.pbData.is_null() || len == 0 || len > max {
            return Err(StoreError::Invalid);
        }
        // DPAPI owns the buffer until this guard calls LocalFree.
        Ok(unsafe { slice::from_raw_parts(self.0.pbData, len) })
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            // The returned allocation is writable and has cbData bytes.
            unsafe {
                slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize).zeroize();
                LocalFree(self.0.pbData.cast());
            }
        }
    }
}

fn input(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    // CryptProtectData and CryptUnprotectData treat these input blobs as read-only.
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr().cast_mut(),
    }
}

impl DeviceProtector for DpapiProtector {
    fn wrap(&mut self, context: &[u8; 32], seed: &[u8; 32]) -> Result<Vec<u8>, StoreError> {
        let mut output = Output(CRYPT_INTEGER_BLOB::default());
        let success = unsafe {
            CryptProtectData(
                &input(seed),
                ptr::null(),
                &input(context),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        };
        if success == 0 {
            return Err(StoreError::Unavailable);
        }
        Ok(output.bytes(MAX_BLOB)?.to_vec())
    }

    fn unwrap(
        &mut self,
        context: &[u8; 32],
        blob: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, StoreError> {
        if blob.is_empty() || blob.len() > MAX_BLOB {
            return Err(StoreError::Invalid);
        }
        let mut output = Output(CRYPT_INTEGER_BLOB::default());
        let success = unsafe {
            CryptUnprotectData(
                &input(blob),
                ptr::null_mut(),
                &input(context),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        };
        if success == 0 {
            return Err(StoreError::Invalid);
        }
        let plain = output.bytes(32)?;
        if plain.len() != 32 {
            return Err(StoreError::Invalid);
        }
        let mut seed = Zeroizing::new([0; 32]);
        seed.copy_from_slice(plain);
        Ok(seed)
    }
}
