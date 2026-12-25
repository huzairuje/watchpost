# Watchpost Domain Glossary

- **SecurityCheck**: A deterministic posture audit for the current OS (`Access`, `Firewall`, `Integrity`, `Updates`) returning `Pass`, `Warn`, `Fail`, or `Info` plus an optional reviewable `FixAction`.
- **FixAction**: A transparent, human-reviewable shell command and explanation that resolves a failing `SecurityCheck`. Never executed without explicit user confirmation.
- **FileBaseline**: A recorded SHA-256 digest, size, and modification timestamp for a sensitive OS or user file path used to detect unauthorized drift.
- **IntegrityStatus**: Comparison result between a live file and its `FileBaseline`: `Clean`, `Modified`, `Added`, `Missing`, or `Unreadable`.
- **AiToolFinding**: An audited configuration entry from a local AI coding tool (`.claude`, `.cursor`, `.codex`, `.gemini`, VS Code, Windsurf) with secrets/tokens redacted before storage.
- **SecurityEvent**: A timestamped local observation (check failure, integrity drift, or AI config risk) stored in SQLite.
- **Incident**: One or more correlated `SecurityEvent` records grouped by subject/target with severity and resolution status.
