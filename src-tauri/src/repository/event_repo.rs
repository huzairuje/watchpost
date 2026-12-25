use crate::domain::error::WatchpostError;
use crate::domain::event::{Incident, SecurityEvent, Severity};
use crate::repository::sqlite::DbConn;
use rusqlite::params;

pub trait EventRepository: Send + Sync {
    fn record_event(&self, event: &SecurityEvent) -> Result<(), WatchpostError>;
    fn list_events(&self, limit: usize) -> Result<Vec<SecurityEvent>, WatchpostError>;
    fn upsert_incident(&self, incident: &Incident) -> Result<(), WatchpostError>;
    fn list_incidents(&self) -> Result<Vec<Incident>, WatchpostError>;
    fn set_incident_resolved(&self, id: &str, resolved: bool) -> Result<(), WatchpostError>;
}

pub struct SqliteEventRepository {
    db: DbConn,
}

impl SqliteEventRepository {
    pub fn new(db: DbConn) -> Self {
        Self { db }
    }
}

fn severity_from_i64(val: i64) -> Severity {
    match val {
        3 => Severity::Critical,
        2 => Severity::Warn,
        _ => Severity::Info,
    }
}

impl EventRepository for SqliteEventRepository {
    fn record_event(&self, event: &SecurityEvent) -> Result<(), WatchpostError> {
        let conn = self.db.lock().map_err(|e| WatchpostError::Database(e.to_string()))?;
        conn.execute(
            "INSERT OR REPLACE INTO events (id, key, category, severity, title, detail, created_at, reviewed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                event.id,
                event.key,
                event.category,
                event.severity as i64,
                event.title,
                event.detail,
                event.created_at,
                if event.reviewed { 1 } else { 0 }
            ],
        )
        .map_err(|e| WatchpostError::Database(e.to_string()))?;
        Ok(())
    }

    fn list_events(&self, limit: usize) -> Result<Vec<SecurityEvent>, WatchpostError> {
        let conn = self.db.lock().map_err(|e| WatchpostError::Database(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, key, category, severity, title, detail, created_at, reviewed
                 FROM events ORDER BY created_at DESC LIMIT ?1",
            )
            .map_err(|e| WatchpostError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                Ok(SecurityEvent {
                    id: row.get(0)?,
                    key: row.get(1)?,
                    category: row.get(2)?,
                    severity: severity_from_i64(row.get(3)?),
                    title: row.get(4)?,
                    detail: row.get(5)?,
                    created_at: row.get(6)?,
                    reviewed: row.get::<_, i64>(7)? != 0,
                })
            })
            .map_err(|e| WatchpostError::Database(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| WatchpostError::Database(e.to_string()))
    }

    fn upsert_incident(&self, incident: &Incident) -> Result<(), WatchpostError> {
        let conn = self.db.lock().map_err(|e| WatchpostError::Database(e.to_string()))?;
        conn.execute(
            "INSERT INTO incidents (id, key, severity, title, event_count, updated_at, resolved)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(key) DO UPDATE SET
               severity = MAX(incidents.severity, excluded.severity),
               title = excluded.title,
               event_count = incidents.event_count + 1,
               updated_at = excluded.updated_at,
               resolved = 0",
            params![
                incident.id,
                incident.key,
                incident.severity as i64,
                incident.title,
                incident.event_count as i64,
                incident.updated_at,
                if incident.resolved { 1 } else { 0 }
            ],
        )
        .map_err(|e| WatchpostError::Database(e.to_string()))?;
        Ok(())
    }

    fn list_incidents(&self) -> Result<Vec<Incident>, WatchpostError> {
        let conn = self.db.lock().map_err(|e| WatchpostError::Database(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, key, severity, title, event_count, updated_at, resolved
                 FROM incidents ORDER BY resolved ASC, severity DESC, updated_at DESC",
            )
            .map_err(|e| WatchpostError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(Incident {
                    id: row.get(0)?,
                    key: row.get(1)?,
                    severity: severity_from_i64(row.get(2)?),
                    title: row.get(3)?,
                    event_count: row.get::<_, i64>(4)? as usize,
                    updated_at: row.get(5)?,
                    resolved: row.get::<_, i64>(6)? != 0,
                })
            })
            .map_err(|e| WatchpostError::Database(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| WatchpostError::Database(e.to_string()))
    }

    fn set_incident_resolved(&self, id: &str, resolved: bool) -> Result<(), WatchpostError> {
        let conn = self.db.lock().map_err(|e| WatchpostError::Database(e.to_string()))?;
        conn.execute(
            "UPDATE incidents SET resolved = ?2 WHERE id = ?1",
            params![id, if resolved { 1 } else { 0 }],
        )
        .map_err(|e| WatchpostError::Database(e.to_string()))?;
        Ok(())
    }
}
