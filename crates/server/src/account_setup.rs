use mestor_authentication::opaque::QualificationSetup;
use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::ExitCode,
};

#[cfg(feature = "release-accounts")]
const COMMANDS: (&str, &str) = ("init-accounts", "serve-accounts");
#[cfg(not(feature = "release-accounts"))]
const COMMANDS: (&str, &str) = ("qa-init-accounts", "qa-serve-accounts");

#[cfg(feature = "release-accounts")]
const HEADER: &[u8] = b"MESTOR-RELEASE-OPAQUE-V1\0";
#[cfg(not(feature = "release-accounts"))]
const HEADER: &[u8] = b"";

pub fn parse(mut args: Vec<String>) -> Result<(Vec<String>, Option<QualificationSetup>), ExitCode> {
    let mut setup = None;
    match args.as_slice() {
        [command, path] if command == COMMANDS.0 => {
            return Err(match initialize(Path::new(path)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => failed(),
            });
        }
        [command, path, ..] if command == COMMANDS.1 => {
            setup = Some(load(Path::new(path)).map_err(|_| failed())?);
            args.drain(..2);
        }
        _ => {}
    }
    Ok((args, setup))
}

fn failed() -> ExitCode {
    if cfg!(feature = "release-accounts") {
        eprintln!("Release account setup failed");
    } else {
        eprintln!("Private qualification setup failed");
    }
    ExitCode::FAILURE
}

fn initialize(path: &Path) -> io::Result<()> {
    check_path(path)?;
    let (pin, record) =
        QualificationSetup::generate_record().map_err(|_| io::ErrorKind::InvalidData)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(HEADER)?;
    file.write_all(&record)?;
    file.sync_all()?;
    let mut output = io::stdout().lock();
    for byte in pin {
        write!(output, "{byte:02x}")?;
    }
    writeln!(output)
}

fn load(path: &Path) -> io::Result<QualificationSetup> {
    check_path(path)?;
    #[cfg(not(feature = "release-accounts"))]
    let mut file = std::fs::File::open(path)?;
    #[cfg(feature = "release-accounts")]
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.permissions().mode() & 0o077 != 0
        || meta.len() > (256 + HEADER.len()) as u64
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut header = [0; HEADER.len()];
    file.read_exact(&mut header)?;
    if header.as_slice() != HEADER {
        return Err(io::ErrorKind::InvalidData.into());
    }
    QualificationSetup::read_record(file).map_err(|_| io::ErrorKind::InvalidData.into())
}

fn check_path(path: &Path) -> io::Result<()> {
    if cfg!(feature = "release-accounts") && !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

#[cfg(feature = "release-accounts")]
pub async fn bind_database(
    database: &mestor_server::db::Database,
    trust: &mestor_service_channel::ServiceTrust,
) -> Result<(), mestor_server::db::DbError> {
    use mestor_server::db::DbError;
    use rusqlite::{OptionalExtension, params};

    let endpoint = format!("{}:{}", trust.hostname(), trust.port());
    let key = *trust.opaque_server_key();
    database
        .transaction(move |tx| {
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS release_account_binding (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    endpoint TEXT NOT NULL,
                    opaque_public_key BLOB NOT NULL CHECK (length(opaque_public_key) = 32)
                ) STRICT;",
            )?;
            let previous = tx
                .query_row(
                    "SELECT endpoint, opaque_public_key FROM release_account_binding WHERE id = 1",
                    [],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, [u8; 32]>(1)?)),
                )
                .optional()?;
            if let Some(previous) = previous {
                return if previous == (endpoint, key) {
                    Ok(())
                } else {
                    Err(DbError::AuthorizationRejected)
                };
            }
            if tx.query_row("SELECT EXISTS(SELECT 1 FROM accounts)", [], |row| {
                row.get::<_, bool>(0)
            })? {
                return Err(DbError::AuthorizationRejected);
            }
            tx.execute(
                "INSERT INTO release_account_binding VALUES (1, ?1, ?2)",
                params![endpoint, key],
            )?;
            Ok(())
        })
        .await
}

#[cfg(all(test, feature = "release-accounts"))]
mod tests {
    use super::*;
    use mestor_server::db::{Database, DbError};
    use mestor_service_channel::ServiceTrust;

    #[test]
    fn release_setup_rejects_qualification_records_symlinks_and_public_modes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("opaque.setup");
        let (public, record) = QualificationSetup::generate_record().unwrap();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(&record).unwrap();
        assert!(load(&path).is_err());
        file.set_len(0).unwrap();
        drop(file);
        let mut file = OpenOptions::new().write(true).open(&path).unwrap();
        file.write_all(HEADER).unwrap();
        file.write_all(&record).unwrap();
        drop(file);
        assert_eq!(load(&path).unwrap().public_key(), public);
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(load(&link).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(&path).is_err());
    }

    #[tokio::test]
    async fn release_database_requires_matching_binding_and_rejects_existing_unbound_accounts() {
        let directory = tempfile::tempdir().unwrap();
        let database = Database::open(directory.path().join("release.sqlite"), 1).unwrap();
        let bytes = include_bytes!("../../service-channel/tests/fixtures/trust.json");
        let trust = ServiceTrust::from_json(bytes).unwrap();
        bind_database(&database, &trust).await.unwrap();
        bind_database(&database, &trust).await.unwrap();
        let mut changed: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        changed["port"] = serde_json::json!(trust.port() + 1);
        let changed = ServiceTrust::from_json(&serde_json::to_vec(&changed).unwrap()).unwrap();
        assert_eq!(
            bind_database(&database, &changed).await,
            Err(DbError::AuthorizationRejected)
        );
        database.close().unwrap();

        let database = Database::open(directory.path().join("unbound.sqlite"), 1).unwrap();
        database
            .transaction(|tx| {
                tx.execute(
                    "INSERT INTO accounts (account_id, created_at) VALUES (?1, 1)",
                    [[1u8; 16]],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(
            bind_database(&database, &trust).await,
            Err(DbError::AuthorizationRejected)
        );
        database.close().unwrap();
    }
}
