use crate::TorError;
use std::path::{Component, Path, PathBuf};

#[cfg(windows)]
mod windows;

pub(crate) fn validate_path(root: &Path) -> Result<(), TorError> {
    if !root.is_absolute()
        || root.file_name().is_none()
        || root
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(TorError::InvalidStorage);
    }
    #[cfg(windows)]
    if !matches!(root.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
    {
        return Err(TorError::InvalidStorage);
    }
    Ok(())
}

pub(crate) fn prepare(root: &Path) -> Result<(PathBuf, PathBuf), TorError> {
    validate_path(root)?;
    // Reject symlinks/junctions in existing path components rather than silently
    // following a different storage destination. Native startup owns the parent.
    for ancestor in root.ancestors() {
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if meta.file_attributes() & 0x400 != 0 {
                        return Err(TorError::InvalidStorage);
                    }
                }
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(TorError::InvalidStorage);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && ancestor == root => {}
            Err(_) => return Err(TorError::InvalidStorage),
        }
    }
    let state = root.join("state");
    let cache = root.join("cache");
    #[cfg(windows)]
    windows::prepare(root, &state, &cache)?;
    #[cfg(not(windows))]
    {
        let mut builder = fs_mistrust::Mistrust::builder();
        builder.ignore_environment();
        let mistrust = builder.build().map_err(|_| TorError::Configuration)?;
        for dir in [root, &state, &cache] {
            mistrust
                .make_directory(dir)
                .map_err(|_| TorError::StoragePermissions)?;
        }
    }
    Ok((state, cache))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_persistent_directories_and_preserves_marker() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("tor");
        let (state, cache) = prepare(&root).unwrap();
        assert_ne!(state, cache);
        std::fs::write(state.join("marker"), b"persistent-guard-state-fixture").unwrap();
        assert_eq!(prepare(&root).unwrap(), (state.clone(), cache));
        assert_eq!(
            std::fs::read(state.join("marker")).unwrap(),
            b"persistent-guard-state-fixture"
        );
    }

    #[test]
    fn rejects_file_instead_of_directory_and_missing_parent() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("tor");
        std::fs::write(&root, b"fixture").unwrap();
        assert!(prepare(&root).is_err());
        assert!(prepare(&parent.path().join("absent/tor")).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn rejects_inherited_or_permissive_acl_without_repairing_it() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("tor");
        std::fs::create_dir(&root).unwrap();
        assert_eq!(prepare(&root), Err(TorError::StoragePermissions));
        std::fs::remove_dir(&root).unwrap();
        let (state, _) = prepare(&root).unwrap();
        let marker = state.join("private-file");
        std::fs::write(&marker, b"fixture").unwrap();
        let result = std::process::Command::new("icacls.exe")
            .arg(&marker)
            .args(["/grant", "*S-1-1-0:(R)"])
            .output()
            .unwrap();
        assert!(result.status.success());
        assert_eq!(prepare(&root), Err(TorError::StoragePermissions));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_world_readable_directory_and_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("tor");
        prepare(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(prepare(&root), Err(TorError::StoragePermissions));
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = parent.path().join("link");
        symlink(&root, &link).unwrap();
        assert_eq!(prepare(&link), Err(TorError::InvalidStorage));
    }
}
