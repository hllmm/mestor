use super::{BUSY_TIMEOUT, DbError, schema};
use rusqlite::{
    Connection, OpenFlags,
    backup::{Backup, StepResult},
};
use std::{
    fs,
    io::ErrorKind,
    path::Path,
    time::{Duration, Instant},
};

const MAX_BACKUP_BYTES: u64 = 64 * 1024 * 1024;
const COPY_BUDGET: Duration = Duration::from_secs(5);
const PAGES_PER_STEP: u32 = 64;

/// Copy a committed snapshot of an existing account DB to a new file. This is a
/// synchronous operator operation. Both paths must be in trusted private directories.
pub fn backup(source: &Path, output: &Path) -> Result<(), DbError> {
    schema::validate_path(source)?;
    schema::validate_path(output)?;
    // A fresh filename also needs a fresh SQLite sidecar namespace.
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let mut candidate = output.as_os_str().to_os_string();
        candidate.push(suffix);
        match fs::symlink_metadata(candidate) {
            Ok(_) => return Err(DbError::DestinationExists),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(DbError::Storage),
        }
    }
    let mut source = Connection::open_with_flags(
        source,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    source.busy_timeout(BUSY_TIMEOUT)?;
    source.pragma_update(None, "trusted_schema", false)?;
    // Keep one read snapshot across the size check and all backup steps, even
    // when the server commits concurrently in its separate WAL connection.
    let snapshot = source.transaction()?;
    schema::require_supported(&snapshot)?;
    let pages: u32 = snapshot.pragma_query_value(None, "page_count", |row| row.get(0))?;
    let page_size: u32 = snapshot.pragma_query_value(None, "page_size", |row| row.get(0))?;
    if u64::from(pages) * u64::from(page_size) > MAX_BACKUP_BYTES {
        return Err(DbError::BackupTooLarge);
    }

    let staged = tempfile::Builder::new()
        .prefix(".mestor-backup-")
        .tempfile_in(output.parent().ok_or(DbError::InvalidPath)?)
        .map_err(|_| DbError::Storage)?;
    let mut destination = Connection::open_with_flags(
        staged.path(),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    destination.busy_timeout(BUSY_TIMEOUT)?;
    destination.pragma_update(None, "synchronous", "FULL")?;

    let deadline = Instant::now() + COPY_BUDGET;
    {
        let copy = Backup::new(&snapshot, &mut destination)?;
        let mut finished = false;
        for _ in 0..pages.div_ceil(PAGES_PER_STEP) {
            if Instant::now() >= deadline {
                return Err(DbError::BackupTimeout);
            }
            match copy.step(PAGES_PER_STEP as i32)? {
                StepResult::Done => {
                    finished = true;
                    break;
                }
                StepResult::More => {}
                StepResult::Busy | StepResult::Locked => return Err(DbError::Busy),
                _ => return Err(DbError::Sqlite),
            }
        }
        if !finished || Instant::now() >= deadline {
            return Err(DbError::BackupTimeout);
        }
    }
    destination
        .close()
        .map_err(|(_, error)| DbError::from(error))?;
    snapshot.rollback()?;
    staged.as_file().sync_all().map_err(|_| DbError::Storage)?;
    staged.persist_noclobber(output).map_err(|error| {
        if error.error.kind() == ErrorKind::AlreadyExists {
            DbError::DestinationExists
        } else {
            DbError::Storage
        }
    })?;
    Ok(())
}
