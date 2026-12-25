use crate::domain::error::WatchpostError;
use rusqlite::Connection;
use std::path::Path;
use std::sync::{Arc, Mutex};

pub type DbConn = Arc<Mutex<Connection>>;

pub fn open_db(path: &Path) -> Result<DbConn, WatchpostError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(path).map_err(|e| WatchpostError::Database(e.to_string()))?;
    migrate(&conn)?;
    Ok(Arc::new(Mutex::new(conn)))
}

pub fn open_in_memory() -> Result<DbConn, WatchpostError> {
    let conn = Connection::open_in_memory().map_err(|e| WatchpostError::Database(e.to_string()))?;
    migrate(&conn)?;
    Ok(Arc::new(Mutex::new(conn)))
}

fn migrate(conn: &Connection) -> Result<(), WatchpostError> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS events (
            id TEXT PRIMARY KEY,
            key TEXT NOT NULL,
            category TEXT NOT NULL,
            severity INTEGER NOT NULL,
            title TEXT NOT NULL,
            detail TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            reviewed INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_events_key ON events(key, created_at);

        CREATE TABLE IF NOT EXISTS incidents (
            id TEXT PRIMARY KEY,
            key TEXT NOT NULL UNIQUE,
            severity INTEGER NOT NULL,
            title TEXT NOT NULL,
            event_count INTEGER NOT NULL DEFAULT 1,
            updated_at INTEGER NOT NULL,
            resolved INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS baselines (
            path TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            modified_epoch INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ignored (
            key TEXT PRIMARY KEY,
            title TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        ",
    )
    .map_err(|e| WatchpostError::Database(e.to_string()))
}
