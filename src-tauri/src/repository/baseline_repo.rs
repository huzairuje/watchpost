use crate::domain::error::WatchpostError;
use crate::domain::integrity::FileBaseline;
use crate::repository::sqlite::DbConn;
use rusqlite::params;

pub trait BaselineRepository: Send + Sync {
    fn list_baselines(&self) -> Result<Vec<FileBaseline>, WatchpostError>;
    fn replace_baselines(&self, items: &[FileBaseline]) -> Result<(), WatchpostError>;
}

pub struct SqliteBaselineRepository {
    db: DbConn,
}

impl SqliteBaselineRepository {
    pub fn new(db: DbConn) -> Self {
        Self { db }
    }
}

impl BaselineRepository for SqliteBaselineRepository {
    fn list_baselines(&self) -> Result<Vec<FileBaseline>, WatchpostError> {
        let conn = self.db.lock().map_err(|e| WatchpostError::Database(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT path, sha256, size_bytes, modified_epoch FROM baselines ORDER BY path")
            .map_err(|e| WatchpostError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(FileBaseline {
                    path: row.get(0)?,
                    sha256: row.get(1)?,
                    size_bytes: row.get::<_, i64>(2)? as u64,
                    modified_epoch: row.get(3)?,
                })
            })
            .map_err(|e| WatchpostError::Database(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| WatchpostError::Database(e.to_string()))
    }

    fn replace_baselines(&self, items: &[FileBaseline]) -> Result<(), WatchpostError> {
        let mut conn = self.db.lock().map_err(|e| WatchpostError::Database(e.to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| WatchpostError::Database(e.to_string()))?;
        tx.execute("DELETE FROM baselines", [])
            .map_err(|e| WatchpostError::Database(e.to_string()))?;
        for item in items {
            tx.execute(
                "INSERT INTO baselines (path, sha256, size_bytes, modified_epoch) VALUES (?1, ?2, ?3, ?4)",
                params![
                    item.path,
                    item.sha256,
                    item.size_bytes as i64,
                    item.modified_epoch
                ],
            )
            .map_err(|e| WatchpostError::Database(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| WatchpostError::Database(e.to_string()))?;
        Ok(())
    }
}
