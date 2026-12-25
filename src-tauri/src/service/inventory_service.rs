use crate::domain::inventory::{AiToolFinding, InventorySnapshot, RiskLevel};
use crate::platform::SystemProbe;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub struct InventoryService {
    probe: Arc<dyn SystemProbe>,
}

impl InventoryService {
    pub fn new(probe: Arc<dyn SystemProbe>) -> Self {
        Self { probe }
    }

    pub fn snapshot(&self) -> InventorySnapshot {
        let installed_apps = self.probe.list_installed_apps();
        let open_ports = self.probe.list_open_ports();
        let ai_findings = scan_ai_tools();
        InventorySnapshot {
            os_name: self.probe.os_name().to_string(),
            open_ports,
            ai_findings,
            installed_apps_count: installed_apps.len(),
            installed_apps,
        }
    }
}

fn candidate_ai_configs() -> Vec<(&'static str, PathBuf)> {
    let mut targets = Vec::new();
    let Some(home) = dirs::home_dir() else {
        return targets;
    };
    let rels = [
        ("Claude Code", ".claude/settings.json"),
        ("Cursor MCP", ".cursor/mcp.json"),
        ("Cursor Hooks", ".cursor/hooks.json"),
        ("Codex", ".codex/config.toml"),
        ("Gemini CLI", ".gemini/settings.json"),
        ("Windsurf MCP", ".codeium/windsurf/mcp_config.json"),
    ];
    for (tool, rel) in rels {
        targets.push((tool, home.join(rel)));
    }
    if let Some(cfg) = dirs::config_dir() {
        targets.push(("VS Code MCP", cfg.join("Code/User/mcp.json")));
    }
    targets
}

pub fn scan_ai_tools() -> Vec<AiToolFinding> {
    let mut findings = Vec::new();
    for (tool, path) in candidate_ai_configs() {
        if !path.exists() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            if let Ok(json) = serde_json::from_str::<Value>(&raw) {
                findings.extend(audit_json_config(tool, &path, &json));
                continue;
            }
        }
        findings.push(AiToolFinding {
            tool: tool.into(),
            config_path: path.to_string_lossy().to_string(),
            server_name: "config".into(),
            risk_level: RiskLevel::Low,
            summary: "Configuration file present.".into(),
            redacted_preview: redact_secrets(&raw.lines().take(6).collect::<Vec<_>>().join("\n")),
        });
    }
    findings
}

fn audit_json_config(tool: &str, path: &Path, json: &Value) -> Vec<AiToolFinding> {
    let mut out = Vec::new();
    if let Some(servers) = json.get("mcpServers").and_then(|v| v.as_object()) {
        for (name, cfg) in servers {
            let preview = redact_secrets(&serde_json::to_string_pretty(cfg).unwrap_or_default());
            let has_env_secrets = cfg.get("env").and_then(|v| v.as_object()).is_some_and(|m| !m.is_empty());
            let uses_remote_url = cfg.get("url").and_then(|v| v.as_str()).is_some();
            let (risk_level, summary) = if uses_remote_url {
                (RiskLevel::Medium, "Remote MCP server endpoint configured.".into())
            } else if has_env_secrets {
                (RiskLevel::Medium, "Local MCP server with environment variables.".into())
            } else {
                (RiskLevel::Low, "Local MCP server configured.".into())
            };
            out.push(AiToolFinding {
                tool: tool.into(),
                config_path: path.to_string_lossy().to_string(),
                server_name: name.clone(),
                risk_level,
                summary,
                redacted_preview: preview,
            });
        }
    }
    if out.is_empty() {
        out.push(AiToolFinding {
            tool: tool.into(),
            config_path: path.to_string_lossy().to_string(),
            server_name: "settings".into(),
            risk_level: RiskLevel::Low,
            summary: "AI tool settings file present.".into(),
            redacted_preview: redact_secrets(
                &serde_json::to_string_pretty(json)
                    .unwrap_or_default()
                    .lines()
                    .take(8)
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
        });
    }
    out
}

pub fn redact_secrets(input: &str) -> String {
    let mut lines = Vec::new();
    for line in input.lines() {
        let lower = line.to_ascii_lowercase();
        let sensitive_key = ["token", "secret", "password", "api_key", "apikey", "authorization"]
            .iter()
            .any(|k| lower.contains(k));
        if sensitive_key {
            if let Some((lhs, _)) = line.split_once(':') {
                lines.push(format!("{}: \"[REDACTED]\"", lhs));
                continue;
            }
            if let Some((lhs, _)) = line.split_once('=') {
                lines.push(format!("{} = \"[REDACTED]\"", lhs.trim_end()));
                continue;
            }
        }
        lines.push(line.to_string());
    }
    lines.join("\n")
}
