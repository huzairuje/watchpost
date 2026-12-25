use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenPort {
    pub proto: String,
    pub address: String,
    pub port: u16,
    pub process_name: String,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiToolFinding {
    pub tool: String,
    pub config_path: String,
    pub server_name: String,
    pub risk_level: RiskLevel,
    pub summary: String,
    pub redacted_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InventorySnapshot {
    pub os_name: String,
    pub open_ports: Vec<OpenPort>,
    pub ai_findings: Vec<AiToolFinding>,
    pub installed_apps_count: usize,
    pub installed_apps: Vec<String>,
}
