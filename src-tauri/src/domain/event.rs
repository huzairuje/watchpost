use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info = 1,
    Warn = 2,
    Critical = 3,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: String,
    pub key: String,
    pub category: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub created_at: i64,
    pub reviewed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub key: String,
    pub severity: Severity,
    pub title: String,
    pub event_count: usize,
    pub updated_at: i64,
    pub resolved: bool,
}
