# ADR 0001: Tauri v2 with Clean Architecture (Domain / Repository / Service / Platform)

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

Watchpost must run natively on both Linux and Windows with a small binary footprint, zero telemetry, local SQLite storage, and direct OS inspection. Both humans and AI agents need to navigate and extend the codebase without coupling UI or business rules to OS-specific APIs or SQLite queries.

## Decision

1. Use **Tauri v2** (Rust backend + React/TypeScript frontend + `rusqlite` bundled SQLite).
2. Enforce Clean Architecture boundaries in `src-tauri/src/`:
   - `domain/`: Pure types and rules.
   - `repository/`: Trait-backed SQLite persistence (`EventRepository`, `BaselineRepository`).
   - `platform/`: `SystemProbe` trait with `linux.rs` and `windows.rs` behind `#[cfg(target_os)]`.
   - `service/`: Use-case orchestration (`CheckService`, `IntegrityService`, `InventoryService`, `IncidentService`).
   - `commands/`: Thin Tauri IPC adapters.
3. Keep traits minimal: only abstract where two real implementations exist (Linux vs Windows, SQLite vs `:memory:` tests).

## Consequences

- Business logic and SQLite queries are unit-testable on Linux without launching a GUI.
- Adding a new OS check or AI tool scanner touches only `platform/` or `service/` without rewriting UI or storage.
