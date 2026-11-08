//! Dedicated SQLite writer for trusted server operations.
mod backup;
mod cleanup;
mod schema;

pub use backup::backup;

use rusqlite::{Connection, ErrorCode, Transaction, TransactionBehavior};
use std::{fmt, path::PathBuf, thread, time::Duration};
use tokio::sync::{mpsc, oneshot};

pub const DEFAULT_QUEUE_CAPACITY: usize = 32;
const MAX_QUEUE_CAPACITY: usize = 256;
const BUSY_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DbError {
    InvalidPath,
    InvalidCapacity,
    WrongSchema,
    Busy,
    Closed,
    Constraint,
    AuthorizationRejected,
    Storage,
    Sqlite,
    BackupTooLarge,
    BackupTimeout,
    DestinationExists,
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for DbError {}

impl From<rusqlite::Error> for DbError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Self::Busy,
            Some(ErrorCode::ConstraintViolation) => Self::Constraint,
            Some(
                ErrorCode::CannotOpen
                | ErrorCode::DiskFull
                | ErrorCode::SystemIoFailure
                | ErrorCode::ReadOnly,
            ) => Self::Storage,
            _ => Self::Sqlite,
        }
    }
}

type Job = Box<dyn FnOnce(&mut Connection) + Send>;

pub struct Database {
    queue: mpsc::Sender<Job>,
    worker: thread::JoinHandle<()>,
}

impl Database {
    /// Synchronous startup. The path must be in a trusted private local directory.
    /// Capacity counts waiting jobs. At most one additional job can be running.
    pub fn open(path: PathBuf, capacity: usize) -> Result<Self, DbError> {
        schema::validate_path(&path)?;
        if !(1..=MAX_QUEUE_CAPACITY).contains(&capacity) {
            return Err(DbError::InvalidCapacity);
        }
        let (queue, mut jobs) = mpsc::channel::<Job>(capacity);
        let (ready, initialized) = std::sync::mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("mestor-database".into())
            .spawn(move || match schema::open_writer(&path) {
                Ok(mut connection) => {
                    if ready.send(Ok(())).is_err() {
                        return;
                    }
                    while let Some(job) = jobs.blocking_recv() {
                        job(&mut connection);
                    }
                }
                Err(error) => {
                    let _ = ready.send(Err(error));
                }
            })
            .map_err(|_| DbError::Storage)?;
        initialized.recv().map_err(|_| DbError::Closed)??;
        Ok(Self { queue, worker })
    }

    /// Admit a trusted, bounded SQL operation and commit it in one immediate
    /// transaction. Pending work with a dropped caller is skipped. Running
    /// work finishes even if the caller drops its reply.
    pub async fn transaction<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&Transaction<'_>) -> Result<T, DbError> + Send + 'static,
    ) -> Result<T, DbError> {
        let permit = self.queue.try_reserve().map_err(|error| match error {
            mpsc::error::TrySendError::Full(()) => DbError::Busy,
            mpsc::error::TrySendError::Closed(()) => DbError::Closed,
        })?;
        let (reply, result) = oneshot::channel();
        permit.send(Box::new(move |connection| {
            if !reply.is_closed() {
                let result = (|| {
                    let transaction =
                        connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let value = operation(&transaction)?;
                    transaction.commit()?;
                    Ok(value)
                })();
                let _ = reply.send(result);
            }
        }));
        result.await.map_err(|_| DbError::Closed)?
    }

    /// Close admission and wait for previously admitted work. Use off the async runtime.
    pub fn close(self) -> Result<(), DbError> {
        drop(self.queue);
        self.worker.join().map_err(|_| DbError::Closed)
    }
}
