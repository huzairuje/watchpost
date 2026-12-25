# Watchpost

Local-first security, privacy, and posture monitor for Linux and Windows built with Tauri v2 (Rust + React/TypeScript + SQLite).

## Architecture

Clean Architecture with strict dependency direction (`commands -> service -> domain`, `repository -> domain`, `platform -> domain`):

- `src-tauri/src/domain/`: Pure domain types, rules, and error types. Zero I/O, SQL, or OS calls.
- `src-tauri/src/repository/`: SQLite persistence and traits (`EventRepository`, `BaselineRepository`).
- `src-tauri/src/platform/`: OS-specific `SystemProbe` implementations (`linux.rs`, `windows.rs`).
- `src-tauri/src/service/`: Application use cases (checks, file integrity, inventory & AI tool audit, incident correlation).
- `src-tauri/src/commands/`: Thin Tauri IPC handlers.
- `src/`: React + TypeScript UI (`services/`, `hooks/`, `components/`, `pages/`, `types/`).

## Design & Code Rules

- Read `DESIGN.md` before any UI change. Follow WCAG AA contrast, keyboard accessibility (`Tab`, `Enter`/`Space`, `Escape`), and explicit empty/loading/error states.
- Keep abstractions lean: only introduce a trait when two real implementations exist (e.g., `linux` vs `windows`, or `sqlite` vs `:memory:` test double).
- Never execute system fix commands silently; always surface the exact command for user review.
- Redact secrets/tokens before persisting AI tool configs or credential findings.

## Agent skills

### Issue tracker

Local markdown issue tracking under `.scratch/` (ready to wire to GitHub Issues when a remote and `gh` CLI are configured). See `docs/agents/issue-tracker.md`.

### Domain docs

Single-context domain glossary (`GLOSSARY.md`) and ADRs (`docs/adr/`). See `docs/agents/domain.md`.
