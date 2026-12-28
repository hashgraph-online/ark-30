//! One bounded snapshot per authority. Backends serialize the entire decision
//! under one writer lock. There is no second writable checkpoint or job table.
use super::{Error, Result};
use std::sync::{Arc, Mutex};

/// Maximum encoded authority or synthetic receiver state. Reserve space for
/// recovery records before approaching this bound. A full host fails closed.
pub const MAX_STATE: usize = 16 * 1024 * 1024;

/// Trusted adapter for a single authority. Never expose this interface to
/// action definitions or unauthenticated callers. A backend must hold exclusive
/// access between loading the current bytes and durable commit, run the final
/// check after staging any replacement, and roll back on *every* earlier error.
/// If it cannot determine whether commit succeeded, return CommitUncertain.
pub trait DecisionStore {
    /// Consistent snapshot. None means the store has never been initialized.
    fn read(&self) -> Result<Option<Vec<u8>>>;
    /// None from change means a read-only result. No check is required then.
    fn transaction<T>(
        &self,
        change: impl FnOnce(Option<&[u8]>) -> Result<(T, Option<Vec<u8>>)>,
        check: impl FnOnce() -> Result<()>,
    ) -> Result<T>;
}

/// Non-durable reference store. Clones share the same authority.
#[derive(Default, Clone)]
pub struct Memory(Arc<Mutex<Option<Vec<u8>>>>);
impl DecisionStore for Memory {
    fn read(&self) -> Result<Option<Vec<u8>>> {
        Ok(self.0.lock().map_err(|_| Error::RecoveryRequired)?.clone())
    }
    fn transaction<T>(
        &self,
        change: impl FnOnce(Option<&[u8]>) -> Result<(T, Option<Vec<u8>>)>,
        check: impl FnOnce() -> Result<()>,
    ) -> Result<T> {
        let mut state = self.0.lock().map_err(|_| Error::RecoveryRequired)?;
        let (value, replacement) = change(state.as_deref())?;
        if let Some(bytes) = replacement {
            if bytes.len() > MAX_STATE {
                return Err(Error::Capacity);
            }
            check()?;
            *state = Some(bytes);
        }
        Ok(value)
    }
}

#[cfg(feature = "sqlite")]
pub use sqlite::Sqlite;
#[cfg(feature = "sqlite")]
mod sqlite {
    use super::*;
    use rusqlite::{Connection, ErrorCode, OptionalExtension, TransactionBehavior};
    use std::{path::Path, time::Duration};

    /// Local single-host SQLite adapter. Use a private local filesystem and a
    /// distinct file per authority and receiver. Protect file access and backups.
    /// The supported storage model assumes trusted storage and serial writers.
    pub struct Sqlite(Mutex<Connection>);

    fn database(e: rusqlite::Error) -> Error {
        match e.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Error::Busy,
            Some(ErrorCode::DiskFull | ErrorCode::TooBig) => Error::Capacity,
            Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => Error::RecoveryRequired,
            _ => Error::Storage,
        }
    }
    fn read(db: &Connection) -> Result<Option<Vec<u8>>> {
        db.query_row(
            "SELECT body FROM adaptive_v1 WHERE singleton=1",
            [],
            |row| {
                let value = row.get_ref(0)?.as_blob()?;
                Ok(if value.len() <= MAX_STATE {
                    Ok(value.to_vec())
                } else {
                    Err(Error::RecoveryRequired)
                })
            },
        )
        .optional()
        .map_err(database)?
        .transpose()
    }

    impl Sqlite {
        /// Open or create an empty container. Only Host::install enrolls a new
        /// authority. Host::open never falls back to enrollment on a missing row.
        pub fn open(path: impl AsRef<Path>) -> Result<Self> {
            Self::from_connection(Connection::open(path).map_err(database)?)
        }
        /// Take exclusive ownership of a dedicated connection. For testing
        /// capacity an application can set max_page_count before handoff.
        pub fn from_connection(db: Connection) -> Result<Self> {
            db.busy_timeout(Duration::from_secs(5)).map_err(database)?;
            db.execute_batch(
                "PRAGMA trusted_schema=OFF;
                PRAGMA synchronous=FULL;
                CREATE TABLE IF NOT EXISTS adaptive_v1(
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    body BLOB NOT NULL
                ) STRICT;",
            )
            .map_err(database)?;
            let mode: String = db
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .map_err(database)?;
            if !matches!(mode.as_str(), "delete" | "persist" | "truncate" | "wal") {
                return Err(Error::Storage);
            }
            Ok(Self(Mutex::new(db)))
        }
    }
    impl DecisionStore for Sqlite {
        fn read(&self) -> Result<Option<Vec<u8>>> {
            let db = self.0.lock().map_err(|_| Error::RecoveryRequired)?;
            read(&db)
        }
        fn transaction<T>(
            &self,
            change: impl FnOnce(Option<&[u8]>) -> Result<(T, Option<Vec<u8>>)>,
            check: impl FnOnce() -> Result<()>,
        ) -> Result<T> {
            let mut db = self.0.lock().map_err(|_| Error::RecoveryRequired)?;
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(database)?;
            let old = read(&tx)?;
            let (value, replacement) = change(old.as_deref())?;
            if let Some(bytes) = replacement {
                if bytes.len() > MAX_STATE {
                    return Err(Error::Capacity);
                }
                let count = if old.is_some() {
                    tx.execute("UPDATE adaptive_v1 SET body=?1 WHERE singleton=1", [bytes])
                } else {
                    tx.execute(
                        "INSERT INTO adaptive_v1(singleton,body) VALUES(1,?1)",
                        [bytes],
                    )
                }
                .map_err(database)?;
                if count != 1 {
                    return Err(Error::StaleCheckpoint);
                }
                check()?;
                tx.commit().map_err(|_| Error::CommitUncertain)?;
            }
            Ok(value)
        }
    }
}
