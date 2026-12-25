export type CheckCategory = "access" | "firewall" | "integrity" | "updates";
export type CheckStatus = "pass" | "warn" | "fail" | "info";
export type Severity = "info" | "warn" | "critical";
export type IntegrityStatus = "clean" | "modified" | "added" | "missing" | "unreadable";
export type RiskLevel = "low" | "medium" | "high";

export interface FixAction {
  command: string;
  explanation: string;
  requires_admin: boolean;
}

export interface SecurityCheck {
  id: string;
  title: string;
  category: CheckCategory;
  status: CheckStatus;
  summary: string;
  fix: FixAction | null;
}

export interface FileBaseline {
  path: string;
  sha256: string;
  size_bytes: number;
  modified_epoch: number;
}

export interface IntegrityFinding {
  path: string;
  status: IntegrityStatus;
  expected_sha256: string | null;
  actual_sha256: string | null;
  size_bytes: number;
}

export interface OpenPort {
  proto: string;
  address: string;
  port: number;
  process_name: string;
  pid: number | null;
}

export interface AiToolFinding {
  tool: string;
  config_path: string;
  server_name: string;
  risk_level: RiskLevel;
  summary: string;
  redacted_preview: string;
}

export interface InventorySnapshot {
  os_name: string;
  open_ports: OpenPort[];
  ai_findings: AiToolFinding[];
  installed_apps_count: number;
  installed_apps: string[];
}

export interface SecurityEvent {
  id: string;
  key: string;
  category: string;
  severity: Severity;
  title: string;
  detail: string;
  created_at: number;
  reviewed: boolean;
}

export interface Incident {
  id: string;
  key: string;
  severity: Severity;
  title: string;
  event_count: number;
  updated_at: number;
  resolved: boolean;
}
