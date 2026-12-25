pub mod commands;
pub mod domain;
pub mod platform;
pub mod repository;
pub mod service;

use crate::platform::default_probe;
use crate::repository::baseline_repo::SqliteBaselineRepository;
use crate::repository::event_repo::SqliteEventRepository;
use crate::repository::sqlite::open_db;
use crate::service::check_service::CheckService;
use crate::service::incident_service::IncidentService;
use crate::service::integrity_service::IntegrityService;
use crate::service::inventory_service::InventoryService;
use std::path::PathBuf;
use std::sync::Arc;

pub struct AppState {
    pub checks: CheckService,
    pub integrity: IntegrityService,
    pub inventory: InventoryService,
    pub incidents: IncidentService,
    pub db_path: PathBuf,
}

fn resolve_db_path() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("watchpost")
        .join("watchpost.db")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let db_path = resolve_db_path();
    let db = open_db(&db_path).expect("failed to open Watchpost SQLite database");

    let probe: Arc<dyn platform::SystemProbe> = Arc::from(default_probe());
    let event_repo = Arc::new(SqliteEventRepository::new(db.clone()));
    let baseline_repo = Arc::new(SqliteBaselineRepository::new(db));

    let state = AppState {
        checks: CheckService::new(probe.clone(), event_repo.clone()),
        integrity: IntegrityService::new(probe.clone(), baseline_repo, event_repo.clone()),
        inventory: InventoryService::new(probe),
        incidents: IncidentService::new(event_repo),
        db_path,
    };

    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            commands::checks::run_security_checks,
            commands::integrity::verify_file_integrity,
            commands::integrity::rebuild_file_baseline,
            commands::inventory::get_inventory_snapshot,
            commands::events::list_incidents,
            commands::events::list_events,
            commands::events::set_incident_resolved,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Watchpost");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::check::SecurityCheck;
    use crate::domain::inventory::OpenPort;
    use crate::platform::SystemProbe;
    use crate::repository::baseline_repo::BaselineRepository;
    use crate::repository::event_repo::EventRepository;
    use crate::repository::sqlite::open_in_memory;
    use crate::service::integrity_service::hash_file;
    use crate::service::inventory_service::redact_secrets;
    use std::io::Write;

    struct StubProbe {
        watched: Vec<PathBuf>,
    }

    impl SystemProbe for StubProbe {
        fn os_name(&self) -> &'static str {
            "TestOS"
        }
        fn run_security_checks(&self) -> Vec<SecurityCheck> {
            vec![]
        }
        fn watched_integrity_paths(&self) -> Vec<PathBuf> {
            self.watched.clone()
        }
        fn list_open_ports(&self) -> Vec<OpenPort> {
            vec![]
        }
        fn list_installed_apps(&self) -> Vec<String> {
            vec![]
        }
    }

    #[test]
    fn redacts_tokens_and_secrets_in_ai_configs() {
        let input = "{\n  \"GITHUB_TOKEN\": \"ghp_secret123\",\n  \"port\": 8080\n}";
        let out = redact_secrets(input);
        assert!(!out.contains("ghp_secret123"));
        assert!(out.contains("[REDACTED]"));
        assert!(out.contains("8080"));
    }

    #[test]
    fn detects_file_integrity_drift_against_sqlite_baseline() {
        let tmp = std::env::temp_dir().join("watchpost_integrity_test.txt");
        fs_write(&tmp, b"initial-host-config");

        let db = open_in_memory().unwrap();
        let events = Arc::new(SqliteEventRepository::new(db.clone()));
        let baselines = Arc::new(SqliteBaselineRepository::new(db));
        let probe = Arc::new(StubProbe {
            watched: vec![tmp.clone()],
        });

        let svc = IntegrityService::new(probe, baselines.clone(), events.clone());
        let init = svc.initialize_baseline().unwrap();
        assert_eq!(init.len(), 1);
        assert_eq!(baselines.list_baselines().unwrap().len(), 1);

        let clean = svc.verify().unwrap();
        assert_eq!(clean[0].status, crate::domain::integrity::IntegrityStatus::Clean);

        fs_write(&tmp, b"tampered-host-config");
        let modified = svc.verify().unwrap();
        assert_eq!(modified[0].status, crate::domain::integrity::IntegrityStatus::Modified);
        assert_eq!(events.list_incidents().unwrap().len(), 1);

        let _ = std::fs::remove_file(&tmp);
        let _ = hash_file(&tmp);
    }

    fn fs_write(path: &PathBuf, bytes: &[u8]) {
        let mut f = std::fs::File::create(path).unwrap();
        f.write_all(bytes).unwrap();
    }
}
