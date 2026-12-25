use crate::domain::check::{CheckStatus, SecurityCheck};
use crate::domain::error::WatchpostError;
use crate::domain::event::{Incident, SecurityEvent, Severity};
use crate::platform::SystemProbe;
use crate::repository::event_repo::EventRepository;
use chrono::Utc;
use std::sync::Arc;

pub struct CheckService {
    probe: Arc<dyn SystemProbe>,
    events: Arc<dyn EventRepository>,
}

impl CheckService {
    pub fn new(probe: Arc<dyn SystemProbe>, events: Arc<dyn EventRepository>) -> Self {
        Self { probe, events }
    }

    pub fn run_all(&self) -> Result<Vec<SecurityCheck>, WatchpostError> {
        let checks = self.probe.run_security_checks();
        let now = Utc::now().timestamp();

        for check in &checks {
            let severity = match check.status {
                CheckStatus::Fail => Some(Severity::Critical),
                CheckStatus::Warn => Some(Severity::Warn),
                CheckStatus::Pass | CheckStatus::Info => None,
            };
            if let Some(sev) = severity {
                let event = SecurityEvent {
                    id: format!("{}-{}", check.id, now),
                    key: check.id.clone(),
                    category: "check".into(),
                    severity: sev,
                    title: check.title.clone(),
                    detail: check.summary.clone(),
                    created_at: now,
                    reviewed: false,
                };
                self.events.record_event(&event)?;
                self.events.upsert_incident(&Incident {
                    id: format!("inc-{}", check.id),
                    key: check.id.clone(),
                    severity: sev,
                    title: check.title.clone(),
                    event_count: 1,
                    updated_at: now,
                    resolved: false,
                })?;
            }
        }
        Ok(checks)
    }
}
