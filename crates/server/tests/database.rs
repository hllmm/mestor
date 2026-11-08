use mestor_server::db::{Database, DbError, backup};
use rusqlite::{Connection, OpenFlags, Transaction, params};
use std::{
    fs,
    future::{Future, ready},
    path::{Path, PathBuf},
    pin::Pin,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const ACCOUNT: [u8; 16] = [42; 16];
const WAIT: Duration = Duration::from_secs(10);

fn insert_account(transaction: &Transaction<'_>, id: [u8; 16]) -> Result<(), DbError> {
    transaction.execute(
        "INSERT INTO accounts(account_id, created_at) VALUES (?1, 10)",
        [id],
    )?;
    Ok(())
}

#[tokio::test]
async fn new_database_migrates_once_and_rejects_foreign_keys() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("accounts.sqlite");
    let database = Database::open(path.clone(), 2).unwrap();
    let invalid = database
        .transaction(|transaction| {
            let table_count: i64 = transaction.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(table_count, 20);
            for (pragma, expected) in [
                ("application_id", i32::from_be_bytes(*b"MSTR")),
                ("user_version", 8),
                ("foreign_keys", 1),
                ("synchronous", 2),
                ("busy_timeout", 250),
            ] {
                let actual: i32 = transaction.pragma_query_value(None, pragma, |row| row.get(0))?;
                assert_eq!(actual, expected, "{pragma}");
            }
            let journal: String =
                transaction.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
            assert_eq!(journal, "wal");
            transaction.execute(
                "INSERT INTO usernames(canonical, account_id) VALUES ('missing', ?1)",
                [ACCOUNT],
            )?;
            Ok(())
        })
        .await;
    assert_eq!(invalid, Err(DbError::Constraint));
    database
        .transaction(|transaction| insert_account(transaction, ACCOUNT))
        .await
        .unwrap();
    database.close().unwrap();
    Database::open(path.clone(), 2).unwrap().close().unwrap();
    let connection = Connection::open(&path).unwrap();
    let rows: i64 = connection
        .query_row("SELECT count(*) FROM accounts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 1);
}

#[test]
fn unrelated_or_future_databases_are_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let foreign = directory.path().join("foreign.sqlite");
    {
        let connection = Connection::open(&foreign).unwrap();
        connection
            .execute_batch("CREATE TABLE foreign_data (value INTEGER);")
            .unwrap();
    }
    let before = fs::read(&foreign).unwrap();
    assert!(matches!(
        Database::open(foreign.clone(), 1),
        Err(DbError::WrongSchema)
    ));
    assert_eq!(fs::read(foreign).unwrap(), before);

    let future = directory.path().join("future.sqlite");
    Database::open(future.clone(), 1).unwrap().close().unwrap();
    {
        let connection = Connection::open(&future).unwrap();
        connection.pragma_update(None, "user_version", 9).unwrap();
    }
    assert!(matches!(
        Database::open(future, 1),
        Err(DbError::WrongSchema)
    ));
}

#[test]
fn older_backups_upgrade_without_losing_accounts_or_recovery_records() {
    let directory = tempfile::tempdir().unwrap();
    for version in [1, 2, 3, 4, 5, 6, 7] {
        let old = directory.path().join(format!("old-{version}.sqlite"));
        let copy = directory.path().join(format!("copy-{version}.sqlite"));
        let connection = Connection::open(&old).unwrap();
        connection
            .execute_batch(include_str!("../../../migrations/server/0001_accounts.sql"))
            .unwrap();
        connection
            .pragma_update(None, "application_id", i32::from_be_bytes(*b"MSTR"))
            .unwrap();
        connection
            .pragma_update(None, "user_version", version)
            .unwrap();
        connection
            .execute(
                "INSERT INTO accounts(account_id, created_at) VALUES (?1, 10)",
                [ACCOUNT],
            )
            .unwrap();
        if version >= 2 {
            connection
                .execute_batch(include_str!(
                    "../../../migrations/server/0002_recovery_keys.sql"
                ))
                .unwrap();
            connection.execute(
                "INSERT INTO recovery_keys (account_id, credential_revision, locator, verifier, encrypted_envelope)
                 VALUES (?1, 1, zeroblob(32), zeroblob(32), zeroblob(61))",
                [ACCOUNT],
            ).unwrap();
        }
        if version >= 3 {
            connection
                .execute_batch(include_str!(
                    "../../../migrations/server/0003_account_maintenance.sql"
                ))
                .unwrap();
        }
        if version >= 4 {
            connection
                .execute_batch(include_str!(
                    "../../../migrations/server/0004_mailboxes.sql"
                ))
                .unwrap();
            connection.execute_batch("INSERT INTO mailbox_entries
              (owner, scope, contact, submission, digest, accepted_at, expires_at, purge_at, ciphertext)
              SELECT account_id, 1, account_id, zeroblob(16), zeroblob(32), 10, 11, 12, x'010203' FROM accounts;
              INSERT INTO mailbox_entries
              (owner, scope, contact, submission, digest, accepted_at, expires_at, purge_at, ciphertext)
              SELECT account_id, 2, account_id, zeroblob(16), zeroblob(32), 10, 11, 12, x'01020304' FROM accounts;").unwrap();
        }
        if version >= 5 {
            connection
                .execute_batch(include_str!(
                    "../../../migrations/server/0005_invitation_queue.sql"
                ))
                .unwrap();
        }
        if version >= 6 {
            connection
                .execute_batch(include_str!("../../../migrations/server/0006_prekeys.sql"))
                .unwrap();
        }
        if version >= 7 {
            connection
                .execute_batch(include_str!(
                    "../../../migrations/server/0007_messaging_identities.sql"
                ))
                .unwrap();
        }
        drop(connection);
        backup(&old, &copy).unwrap();
        Database::open(copy.clone(), 1).unwrap().close().unwrap();
        let connection = Connection::open(copy).unwrap();
        let state: (i64, i64) = connection.query_row(
            "SELECT (SELECT count(*) FROM accounts WHERE account_id = ?1), (SELECT count(*) FROM recovery_keys)",
            [ACCOUNT], |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        assert_eq!(state, (1, i64::from(version >= 2)));
        let totals: (i64, i64, i64) = connection.query_row(
            "SELECT invitation_bytes, queued_bytes, invitation_receipts FROM mailbox_totals WHERE id = 1", [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).unwrap();
        assert_eq!(totals, if version >= 4 { (3, 7, 1) } else { (0, 0, 0) });
        assert_eq!(
            connection
                .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                .unwrap(),
            8
        );
    }
}

#[tokio::test]
async fn cleanup_batches_roll_back_on_failure_and_resume_after_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cleanup.sqlite");
    let database = Database::open(path.clone(), 2).unwrap();
    database.transaction(|tx| {
        insert_account(tx, ACCOUNT)?;
        insert_account(tx, [43; 16])?;
        tx.execute("UPDATE accounts SET deleted_at = 10 WHERE account_id = ?1", [ACCOUNT])?;
        tx.execute("INSERT INTO usernames(canonical, retired_at) VALUES ('retired_user', 10)", [])?;
        tx.execute("INSERT INTO opaque_credentials (account_id, suite, record) VALUES (?1, 1, x'01')", [ACCOUNT])?;
        tx.execute(
            "INSERT INTO identity_backups (account_id, credential_revision, format, encrypted_envelope)
             VALUES (?1, 1, 1, x'01')", [ACCOUNT],
        )?;
        for index in 1u8..=65 {
            tx.execute(
                "INSERT INTO device_authorizations (account_id, generation, device_public_key, authorized_at, revoked_at)
                 VALUES (?1, ?2, ?3, 10, 10)", params![ACCOUNT, index, [index; 32]],
            )?;
            tx.execute(
                "INSERT INTO sessions (token_hash, account_id, credential_revision, scope,
                    device_generation, created_at, expires_at, revoked_at)
                 VALUES (?1, ?2, 1, 'device', ?3, 10, 11, 10)", params![[index; 32], ACCOUNT, index],
            )?;
            tx.execute(
                "INSERT INTO operation_receipts (scope_hash, operation_id, kind, request_digest,
                    account_id, result_code, created_at, expires_at)
                 VALUES (?1, ?2, 1, ?1, ?3, 0, 10, 11)", params![[index; 32], [index; 16], ACCOUNT],
            )?;
        }
        tx.execute_batch("CREATE TRIGGER cleanup_fault BEFORE DELETE ON opaque_credentials
            BEGIN SELECT RAISE(ABORT, 'fixture'); END")?;
        Ok(())
    }).await.unwrap();
    let counts = |tx: &Transaction<'_>| {
        tx.query_row(
            "SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM operation_receipts),
                             (SELECT count(*) FROM device_authorizations)",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .map_err(Into::into)
    };
    assert_eq!(
        database.purge_deleted_batch().await,
        Err(DbError::Constraint)
    );
    assert_eq!(database.transaction(counts).await.unwrap(), (65, 65, 65));
    database
        .transaction(|tx| {
            tx.execute_batch("DROP TRIGGER cleanup_fault")?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(database.purge_deleted_batch().await.unwrap());
    assert_eq!(database.transaction(counts).await.unwrap(), (33, 33, 65));
    database.close().unwrap();

    let reopened = Database::open(path, 2).unwrap();
    for _ in 0..4 {
        assert!(reopened.purge_deleted_batch().await.unwrap());
    }
    assert!(!reopened.purge_deleted_batch().await.unwrap());
    assert_eq!(reopened.transaction(counts).await.unwrap(), (0, 0, 0));
    reopened.transaction(|tx| {
        let (accounts, retired, backups): (i64, i64, i64) = tx.query_row(
            "SELECT (SELECT count(*) FROM accounts), (SELECT count(*) FROM usernames WHERE retired_at IS NOT NULL),
                    (SELECT count(*) FROM identity_backups)", [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!((accounts, retired, backups), (1, 1, 0));
        Ok(())
    }).await.unwrap();
    reopened.close().unwrap();
}

#[tokio::test]
async fn concurrent_canonical_name_claims_commit_once_and_retirement_keeps_the_name() {
    let directory = tempfile::tempdir().unwrap();
    let database = Database::open(directory.path().join("names.sqlite"), 4).unwrap();
    let claim = |id, supplied: &'static str| {
        database.transaction(move |transaction| {
            insert_account(transaction, id)?;
            transaction.execute(
                "INSERT INTO usernames(canonical, account_id) VALUES (?1, ?2)",
                params![supplied.to_ascii_lowercase(), id],
            )?;
            Ok(())
        })
    };
    let (first, second) = tokio::join!(claim([1; 16], "Alice"), claim([2; 16], "ALIce"));
    assert!(matches!(
        (first, second),
        (Ok(()), Err(DbError::Constraint)) | (Err(DbError::Constraint), Ok(()))
    ));
    database
        .transaction(|transaction| {
            transaction.execute(
                "UPDATE usernames SET account_id = NULL, retired_at = 20 WHERE canonical = 'alice'",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(claim([3; 16], "Alice").await, Err(DbError::Constraint));
    for invalid in ["Alice", "alice\0hidden"] {
        assert_eq!(
            database
                .transaction(move |transaction| {
                    insert_account(transaction, [4; 16])?;
                    transaction.execute(
                        "INSERT INTO usernames(canonical, account_id) VALUES (?1, ?2)",
                        params![invalid, [4u8; 16]],
                    )?;
                    Ok(())
                })
                .await,
            Err(DbError::Constraint)
        );
    }
    database
        .transaction(|transaction| {
            let accounts: i64 =
                transaction.query_row("SELECT count(*) FROM accounts", [], |row| row.get(0))?;
            assert_eq!(accounts, 1);
            Ok(())
        })
        .await
        .unwrap();
    database.close().unwrap();
}

#[tokio::test]
async fn generation_and_challenge_constraints_bind_related_rows() {
    let directory = tempfile::tempdir().unwrap();
    let database = Database::open(directory.path().join("bindings.sqlite"), 2).unwrap();
    database
        .transaction(|transaction| {
            insert_account(transaction, ACCOUNT)?;
            transaction.execute(
                "INSERT INTO device_authorizations(account_id, generation, device_public_key, authorized_at, revoked_at)
                 VALUES (?1, 1, zeroblob(32), 10, NULL)",
                [ACCOUNT],
            )?;
            transaction.execute_batch(
                "INSERT INTO captcha_challenges
                    (challenge_id, operation_id, context_hash, parameters, created_at, expires_at)
                 VALUES (zeroblob(16), zeroblob(16), zeroblob(32), x'01', 10, 130)",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    for sql in [
        "INSERT INTO device_authorizations(account_id, generation, device_public_key, authorized_at, revoked_at)
         VALUES (?1, 2, zeroblob(32), 20, NULL)",
        "INSERT INTO sessions
            (token_hash, account_id, credential_revision, scope, device_generation, created_at, expires_at)
         VALUES (zeroblob(32), ?1, 1, 'device', 2, 20, 50)",
        "INSERT INTO sessions
            (token_hash, account_id, credential_revision, scope, device_generation, created_at, expires_at)
         VALUES (zeroblob(32), ?1, 1, 'recovery', 1, 20, 50)",
    ] {
        assert_eq!(
            database.transaction(move |transaction| {
                transaction.execute(sql, [ACCOUNT])?;
                Ok(())
            }).await,
            Err(DbError::Constraint)
        );
    }
    assert_eq!(database.transaction(|transaction| {
        transaction.execute_batch(
            "INSERT INTO registration_authorizations
                (token_hash, challenge_id, operation_id, context_hash, source, created_at, expires_at)
             VALUES (zeroblob(32), zeroblob(16), zeroblob(16), randomblob(32), 'captcha', 20, 50)",
        )?;
        Ok(())
    }).await, Err(DbError::Constraint));
    database.close().unwrap();
}

#[tokio::test]
async fn failures_at_each_account_write_rollback_all_rows_and_grant_consumption() {
    let directory = tempfile::tempdir().unwrap();
    let database = Database::open(directory.path().join("rollback.sqlite"), 2).unwrap();
    database
        .transaction(|transaction| {
            transaction.execute_batch(
                "INSERT INTO registration_authorizations
                (token_hash, operation_id, context_hash, source, created_at, expires_at)
             VALUES (zeroblob(32), zeroblob(16), zeroblob(32), 'operator', 1, 100)",
            )?;
            Ok(())
        })
        .await
        .unwrap();

    let steps = [
        "INSERT INTO accounts(account_id, created_at) VALUES (?1, 10)",
        "INSERT INTO usernames(canonical, account_id) VALUES ('alice', ?1)",
        "INSERT INTO opaque_credentials(account_id, suite, record) VALUES (?1, 1, x'01')",
        "INSERT INTO public_identities(account_id, format, ownership_public_key, record)
         VALUES (?1, 1, zeroblob(32), x'01')",
        "INSERT INTO identity_backups(account_id, credential_revision, format, encrypted_envelope)
         VALUES (?1, 1, 1, x'01')",
        "INSERT INTO device_authorizations(account_id, generation, device_public_key, authorized_at)
         VALUES (?1, 1, zeroblob(32), 10)",
        "UPDATE registration_authorizations SET consumed_at = 10
         WHERE token_hash = zeroblob(32) AND EXISTS (SELECT 1 FROM accounts WHERE account_id = ?1)",
        "INSERT INTO operation_receipts
            (scope_hash, operation_id, kind, request_digest, account_id, result_code, created_at, expires_at)
         VALUES (zeroblob(32), zeroblob(16), 1, zeroblob(32), ?1, 0, 10, 100)",
    ];
    for failure_after in 1..=steps.len() {
        let result = database
            .transaction(move |transaction| {
                for sql in &steps[..failure_after] {
                    assert_eq!(transaction.execute(sql, [ACCOUNT])?, 1);
                }
                transaction.execute(
                    "INSERT INTO accounts(account_id, created_at) VALUES (x'01', 10)",
                    [],
                )?;
                Ok(())
            })
            .await;
        assert_eq!(result, Err(DbError::Constraint));
        database.transaction(|transaction| {
            let remaining: i64 = transaction.query_row(
                "SELECT (SELECT count(*) FROM accounts)
                    + (SELECT count(*) FROM usernames)
                    + (SELECT count(*) FROM opaque_credentials)
                    + (SELECT count(*) FROM public_identities)
                    + (SELECT count(*) FROM identity_backups)
                    + (SELECT count(*) FROM device_authorizations)
                    + (SELECT count(*) FROM operation_receipts)
                    + (SELECT count(*) FROM registration_authorizations WHERE consumed_at IS NOT NULL)",
                [], |row| row.get(0),
            )?;
            assert_eq!(remaining, 0);
            Ok(())
        }).await.unwrap();
    }

    database
        .transaction(move |transaction| {
            for sql in steps {
                assert_eq!(transaction.execute(sql, [ACCOUNT])?, 1);
            }
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        database
            .transaction(|transaction| {
                transaction.execute("UPDATE opaque_credentials SET revision = 2", [])?;
                Ok(())
            })
            .await,
        Err(DbError::Constraint)
    ); // Deferred FK fails at COMMIT.
    database
        .transaction(|transaction| {
            let revision: i64 =
                transaction.query_row("SELECT revision FROM opaque_credentials", [], |row| {
                    row.get(0)
                })?;
            assert_eq!(revision, 1);
            transaction.execute("UPDATE opaque_credentials SET revision = 2", [])?;
            transaction.execute("UPDATE identity_backups SET credential_revision = 2", [])?;
            Ok(())
        })
        .await
        .unwrap();
    database.close().unwrap();
}

async fn poll_pending<T>(future: Pin<&mut impl Future<Output = T>>) {
    tokio::select! {
        biased;
        _ = future => panic!("database operation completed before release"),
        _ = ready(()) => {}
    }
}

#[tokio::test]
async fn bounded_queue_rejects_overflow_and_skips_cancelled_waiting_work() {
    let directory = tempfile::tempdir().unwrap();
    let database = Database::open(directory.path().join("queue.sqlite"), 1).unwrap();
    let (entered, active) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let mut running = Box::pin(database.transaction(move |transaction| {
        let _ = entered.send(());
        wait.recv_timeout(WAIT).map_err(|_| DbError::Closed)?;
        insert_account(transaction, ACCOUNT)
    }));
    poll_pending(running.as_mut()).await;
    tokio::time::timeout(WAIT, active).await.unwrap().unwrap();
    let mut queued =
        Box::pin(database.transaction(|transaction| insert_account(transaction, [3; 16])));
    poll_pending(queued.as_mut()).await;
    assert_eq!(database.transaction(|_| Ok(())).await, Err(DbError::Busy));
    drop(queued);
    release.send(()).unwrap();
    running.await.unwrap();
    database.close().unwrap();
    let connection = Connection::open(directory.path().join("queue.sqlite")).unwrap();
    let accounts: i64 = connection
        .query_row("SELECT count(*) FROM accounts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(accounts, 1);
}

#[tokio::test]
async fn sqlite_writer_contention_returns_busy_and_recovers_after_release() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("busy.sqlite");
    let database = Database::open(path.clone(), 1).unwrap();
    let other = Connection::open(&path).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let result = tokio::time::timeout(WAIT, database.transaction(|_| Ok(())))
        .await
        .unwrap();
    assert_eq!(result, Err(DbError::Busy));
    other.execute_batch("ROLLBACK").unwrap();
    database
        .transaction(|transaction| insert_account(transaction, ACCOUNT))
        .await
        .unwrap();
    database.close().unwrap();
}

#[tokio::test]
async fn backup_command_snapshots_committed_wal_and_never_replaces_an_output() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("live.sqlite");
    let output = directory.path().join("snapshot.sqlite");
    let database = Database::open(path.clone(), 2).unwrap();
    database
        .transaction(|transaction| {
            insert_account(transaction, ACCOUNT)?;
            // Exercise more than one 64-page copy step using valid account rows.
            for seed in 1..=4 {
                let id = [seed; 16];
                insert_account(transaction, id)?;
                transaction.execute(
                    "INSERT INTO opaque_credentials(account_id, suite, record) VALUES (?1, 1, x'01')",
                    [id],
                )?;
                transaction.execute(
                    "INSERT INTO identity_backups(account_id, credential_revision, format, encrypted_envelope)
                     VALUES (?1, 1, 1, zeroblob(65536))",
                    [id],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();
    let (entered, active) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let mut writing = Box::pin(database.transaction(move |transaction| {
        transaction.execute("UPDATE accounts SET revision = 2", [])?;
        let _ = entered.send(());
        wait.recv_timeout(WAIT).map_err(|_| DbError::Closed)?;
        Ok(())
    }));
    poll_pending(writing.as_mut()).await;
    tokio::time::timeout(WAIT, active).await.unwrap().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_mestor-server"))
        .arg("backup")
        .arg(&path)
        .arg(&output)
        .output()
        .unwrap();
    release.send(()).unwrap();
    writing.await.unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(backup(&path, &output), Err(DbError::DestinationExists));
    assert_eq!(backup(&path, &path), Err(DbError::DestinationExists));
    database.close().unwrap();
    let snapshot = Connection::open_with_flags(&output, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (revision, envelope_count): (i64, i64) = snapshot
        .query_row(
            "SELECT revision, (SELECT count(*) FROM identity_backups WHERE length(encrypted_envelope) = 65536)
             FROM accounts WHERE account_id = ?1",
            [ACCOUNT],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((revision, envelope_count), (1, 4));
    let integrity: String = snapshot
        .pragma_query_value(None, "quick_check", |row| row.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    drop(snapshot);
    Database::open(output, 2).unwrap().close().unwrap();
}

#[test]
fn oversized_backup_never_creates_an_output() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("large.sqlite");
    let output = directory.path().join("snapshot.sqlite");
    Database::open(path.clone(), 1).unwrap().close().unwrap();
    {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch("CREATE TABLE backup_fixture AS SELECT zeroblob(67108864) AS payload")
            .unwrap();
    }
    assert_eq!(backup(&path, &output), Err(DbError::BackupTooLarge));
    assert!(!output.exists());
}

struct OwnedChild(Child);

impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn write_until_killed(path: &Path) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let database = Database::open(path.to_owned(), 1).unwrap();
    runtime
        .block_on(database.transaction(|transaction| insert_account(transaction, ACCOUNT)))
        .unwrap();
    let marker = path.with_extension("ready");
    let _: Result<(), DbError> = runtime.block_on(database.transaction(move |transaction| {
        transaction.execute("UPDATE accounts SET revision = 2", [])?;
        transaction.execute(
            "INSERT INTO usernames(canonical, account_id) VALUES ('alice', ?1)",
            [ACCOUNT],
        )?;
        fs::write(marker, b"uncommitted").unwrap();
        thread::sleep(WAIT + WAIT);
        Err(DbError::Closed)
    }));
    panic!("parent did not terminate the crash fixture");
}

#[test]
fn reopens_after_terminating_writer() {
    const CHILD_DB: &str = "MESTOR_TEST_CRASH_DB";
    if let Some(path) = std::env::var_os(CHILD_DB) {
        write_until_killed(&PathBuf::from(path));
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("crash.sqlite");
    let mut child = OwnedChild(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "reopens_after_terminating_writer"])
            .env(CHILD_DB, &path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + WAIT;
    while !path.with_extension("ready").exists() {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "crash fixture exited early"
        );
        assert!(
            Instant::now() < deadline,
            "crash fixture did not reach the transaction"
        );
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        fs::metadata(directory.path().join("crash.sqlite-wal"))
            .unwrap()
            .len()
            > 32
    );
    child.0.kill().unwrap();
    assert!(!child.0.wait().unwrap().success());

    let database = Database::open(path, 1).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime
        .block_on(database.transaction(|transaction| {
            let revision: i64 =
                transaction.query_row("SELECT revision FROM accounts", [], |row| row.get(0))?;
            let names: i64 =
                transaction.query_row("SELECT count(*) FROM usernames", [], |row| row.get(0))?;
            assert_eq!((revision, names), (1, 0));
            Ok(())
        }))
        .unwrap();
    database.close().unwrap();
}
