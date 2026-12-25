use crate::domain::error::WatchpostError;
use crate::domain::event::{Incident, SecurityEvent};
use crate::repository::event_repo::EventRepository;
use std::sync::Arc;

pub struct IncidentService {
    events: Arc<dyn EventRepository>,
}

impl IncidentService {
    pub fn new(events: Arc<dyn EventRepository>) -> Self {
        Self { events }
    }

    pub fn list_events(&self, limit: usize) -> Result<Vec<SecurityEvent>, WatchpostError> {
        self.events.list_events(limit)
    }

    pub fn list_incidents(&self) -> Result<Vec<Incident>, WatchpostError> {
        self.events.list_incidents()
    }

    pub fn set_resolved(&self, id: &str, resolved: bool) -> Result<(), WatchpostError> {
        self.events.set_incident_resolved(id, resolved)
    }
}
