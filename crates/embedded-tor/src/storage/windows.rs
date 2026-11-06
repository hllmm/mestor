//! fs-mistrust 0.16.1 accepts all Windows ACLs. Add an explicit local DACL policy.
//! Native startup must supply a trusted private parent; this module protects its
//! dedicated Tor subtree and rejects reparse points, not hostile administrators.
use crate::TorError;
use std::{ffi::c_void, os::windows::ffi::OsStrExt, path::Path, ptr};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, HANDLE, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
        },
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetSecurityDescriptorControl,
        GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{CreateDirectoryW, FILE_ALL_ACCESS},
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

struct LocalMemory(*mut c_void);
impl Drop for LocalMemory {
    fn drop(&mut self) {
        // SAFETY: each allocation is returned by a documented LocalAlloc-based
        // Windows security API, is owned here, and is freed exactly once.
        unsafe {
            LocalFree(self.0);
        }
    }
}
struct Token(HANDLE);
impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: this is an owned OpenProcessToken handle.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn wide(value: &std::ffi::OsStr) -> Result<Vec<u16>, TorError> {
    let mut value: Vec<_> = value.encode_wide().collect();
    if value.contains(&0) {
        return Err(TorError::InvalidStorage);
    }
    value.push(0);
    Ok(value)
}

struct Policy {
    // usize elements provide TOKEN_USER and SID alignment; SID pointers stay
    // valid while this allocation is retained, even when the Vec itself moves.
    user_buffer: Vec<usize>,
    system: LocalMemory,
    descriptor: LocalMemory,
}

impl Policy {
    fn new() -> Result<Self, TorError> {
        // SAFETY: output pointers reference initialized, live storage; all BOOL
        // and status results are checked before reading returned data. Windows
        // allocations and the token are retained in owning RAII wrappers.
        unsafe {
            let mut token = ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(TorError::StoragePermissions);
            }
            let token = Token(token);
            let mut length = 0;
            GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut length);
            if !(size_of::<TOKEN_USER>()..=4096).contains(&(length as usize)) {
                return Err(TorError::StoragePermissions);
            }
            let mut user_buffer = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
            if GetTokenInformation(
                token.0,
                TokenUser,
                user_buffer.as_mut_ptr().cast(),
                length,
                &mut length,
            ) == 0
            {
                return Err(TorError::StoragePermissions);
            }
            let user = (&*user_buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            let mut sid_string = ptr::null_mut();
            if ConvertSidToStringSidW(user, &mut sid_string) == 0 {
                return Err(TorError::StoragePermissions);
            }
            let _sid_string = LocalMemory(sid_string.cast());
            // A Windows SID string has a documented bounded representation.
            let mut len = 0;
            while len < 184 && *sid_string.add(len) != 0 {
                len += 1;
            }
            if len == 184 {
                return Err(TorError::StoragePermissions);
            }
            let sid = String::from_utf16(std::slice::from_raw_parts(sid_string, len))
                .map_err(|_| TorError::StoragePermissions)?;
            let sddl = wide(std::ffi::OsStr::new(&format!(
                "O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"
            )))?;
            let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                ptr::null_mut(),
            ) == 0
            {
                return Err(TorError::StoragePermissions);
            }
            let descriptor = LocalMemory(descriptor);
            let system_string = wide(std::ffi::OsStr::new("S-1-5-18"))?;
            let mut system: PSID = ptr::null_mut();
            if ConvertStringSidToSidW(system_string.as_ptr(), &mut system) == 0 {
                return Err(TorError::StoragePermissions);
            }
            Ok(Self {
                user_buffer,
                system: LocalMemory(system),
                descriptor,
            })
        }
    }

    fn ensure_directory(&self, path: &Path) -> Result<(), TorError> {
        let path_wide = wide(path.as_os_str())?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descriptor.0,
            bInheritHandle: 0,
        };
        // SAFETY: path is NUL-terminated and the descriptor outlives the call.
        if unsafe { CreateDirectoryW(path_wide.as_ptr(), &attributes) } == 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
                return Err(TorError::StoragePermissions);
            }
        }
        self.check(path, true)
    }

    fn check(&self, path: &Path, require_protected: bool) -> Result<(), TorError> {
        use std::os::windows::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).map_err(|_| TorError::StoragePermissions)?;
        if meta.file_attributes() & 0x400 != 0 || (!meta.is_dir() && !meta.is_file()) {
            return Err(TorError::StoragePermissions);
        }
        let path_wide = wide(path.as_os_str())?;
        // SAFETY: GetNamedSecurityInfoW owns the returned allocation, and its
        // owner/ACL/ACE pointers remain within that allocation until it is freed.
        // Only ACCESS_ALLOWED_ACE (type 0) is interpreted with that layout.
        unsafe {
            let mut owner = ptr::null_mut();
            let mut acl: *mut ACL = ptr::null_mut();
            let mut descriptor = ptr::null_mut();
            let result = GetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut acl,
                ptr::null_mut(),
                &mut descriptor,
            );
            if result != 0 {
                return Err(TorError::StoragePermissions);
            }
            let descriptor = LocalMemory(descriptor);
            let user = (&*self.user_buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            if owner.is_null() || acl.is_null() || EqualSid(owner, user) == 0 {
                return Err(TorError::StoragePermissions);
            }
            let mut control = 0;
            let mut revision = 0;
            if GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) == 0
                || (require_protected && control & SE_DACL_PROTECTED == 0)
            {
                return Err(TorError::StoragePermissions);
            }
            let mut user_full_access = false;
            for index in 0..u32::from((*acl).AceCount) {
                let mut ace = ptr::null_mut();
                if GetAce(acl, index, &mut ace) == 0 {
                    return Err(TorError::StoragePermissions);
                }
                let header = &*ace.cast::<ACE_HEADER>();
                if header.AceType != 0
                    || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
                {
                    return Err(TorError::StoragePermissions);
                }
                let ace = &*ace.cast::<ACCESS_ALLOWED_ACE>();
                let sid = ptr::addr_of!(ace.SidStart) as PSID;
                let is_user = EqualSid(sid, user) != 0;
                if !is_user && EqualSid(sid, self.system.0) == 0 {
                    return Err(TorError::StoragePermissions);
                }
                // INHERIT_ONLY_ACE (0x08) does not grant access to this object.
                if is_user
                    && ace.Mask & FILE_ALL_ACCESS == FILE_ALL_ACCESS
                    && ace.Header.AceFlags & 0x08 == 0
                    // Directories must propagate the private user grant to
                    // files AND subdirectories, without NO_PROPAGATE (0x04).
                    && (!meta.is_dir() || ace.Header.AceFlags & 0x07 == 0x03)
                {
                    user_full_access = true;
                }
            }
            if !user_full_access {
                return Err(TorError::StoragePermissions);
            }
        }
        Ok(())
    }
}

pub(super) fn prepare(root: &Path, state: &Path, cache: &Path) -> Result<(), TorError> {
    let policy = Policy::new()?;
    for path in [root, state, cache] {
        policy.ensure_directory(path)?;
    }
    // Upstream does not check Windows files. Reject pre-existing permissive
    // descendants as well, without rewriting their ACLs or following junctions.
    let mut pending = vec![root.to_path_buf()];
    let mut inspected = 0usize;
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).map_err(|_| TorError::StoragePermissions)? {
            let entry = entry.map_err(|_| TorError::StoragePermissions)?;
            inspected += 1;
            // Bound startup traversal, including a corrupt/unexpected cache tree.
            if inspected > 16_384 {
                return Err(TorError::StoragePermissions);
            }
            policy.check(&entry.path(), false)?;
            if entry
                .file_type()
                .map_err(|_| TorError::StoragePermissions)?
                .is_dir()
            {
                pending.push(entry.path());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::GetSecurityDescriptorDacl;

    #[test]
    fn rejects_directory_that_cannot_propagate_its_private_user_grant() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("tor");
        let policy = Policy::new().unwrap();
        // Construct a valid, protected owner-only DACL whose user ACE grants
        // access to the directory but does not propagate to newly created files.
        // SAFETY: the policy owns the mutable descriptor throughout these calls;
        // GetSecurityDescriptorDacl/GetAce return pointers inside that allocation.
        unsafe {
            let mut present = 0;
            let mut defaulted = 0;
            let mut acl = ptr::null_mut();
            assert_ne!(
                GetSecurityDescriptorDacl(
                    policy.descriptor.0,
                    &mut present,
                    &mut acl,
                    &mut defaulted
                ),
                0
            );
            let mut ace = ptr::null_mut();
            assert_ne!(GetAce(acl, 0, &mut ace), 0);
            (*ace.cast::<ACE_HEADER>()).AceFlags = 0;
        }
        assert_eq!(
            policy.ensure_directory(&root),
            Err(TorError::StoragePermissions)
        );
    }
}
