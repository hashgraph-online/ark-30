//! Local qualification of Adaptive/1 on a single SQLite writer.
//! Only synthetic invoice approvals are supported. No payment interface exists.
use anyhow::{Result, ensure};
use rusqlite::Connection;
use std::{path::Path, time::Duration};
pub mod database;
pub mod fixture;
pub mod writer;

/// Open one database connection per worker. All readers must use this configuration.
pub fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.busy_timeout(Duration::from_secs(10))?;
    db.execute_batch(
        "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;",
    )?;
    ensure!(db.query_row("PRAGMA synchronous", [], |r| r.get::<_, i64>(0))? == 2);
    ensure!(db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))? == "wal");
    db.execute_batch(include_str!("schema.sql"))?;
    Ok(db)
}
