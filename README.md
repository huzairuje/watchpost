# Watchpost

Local-first security, privacy, and posture monitor for **Linux** and **Windows**, built with Tauri v2 (Rust + React/TypeScript + SQLite).

## Features

- **Host Security Checks:** Audits firewall, disk encryption, SSH configuration and private key permissions, kernel ASLR, UAC/RDP (Windows), plain-text cloud credentials, and pending package updates with reviewable remediation commands.
- **File Integrity:** SHA-256 baseline verification for critical OS and SSH configuration files stored locally in SQLite.
- **Inventory & AI Tool Audit:** Lists listening TCP/UDP ports, installed desktop apps, and audits local AI tool configs (`.claude`, `.cursor`, `.codex`, `.gemini`, Windsurf, VS Code MCP) with automatic secret/token redaction.
- **Incidents & Event Log:** Correlates check failures and file integrity drift into local SQLite incidents.

## Development

```bash
npm install
npm run tauri dev
```

## Testing & Build

```bash
cd src-tauri && cargo test
cd .. && npm run build
npm run tauri build
```
