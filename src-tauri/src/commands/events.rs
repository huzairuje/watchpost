use crate::domain::event::{Incident, SecurityEvent};
use crate::AppState;
use tauri::State;

#[tauri::command]
pub fn list_incidents(state: State<'_, AppState>) -> Result<Vec<Incident>, String> {
    state.incidents.list_incidents().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_events(state: State<'_, AppState>, limit: Option<usize>) -> Result<Vec<SecurityEvent>, String> {
    state
        .incidents
        .list_events(limit.unwrap_or(100))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn set_incident_resolved(
    state: State<'_, AppState>,
    id: String,
    resolved: bool,
) -> Result<(), String> {
    state
        .incidents
        .set_resolved(&id, resolved)
        .map_err(|e| e.to_string())
}
