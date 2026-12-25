use crate::domain::integrity::{FileBaseline, IntegrityFinding};
use crate::AppState;
use tauri::State;

#[tauri::command]
pub fn verify_file_integrity(state: State<'_, AppState>) -> Result<Vec<IntegrityFinding>, String> {
    state.integrity.verify().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn rebuild_file_baseline(state: State<'_, AppState>) -> Result<Vec<FileBaseline>, String> {
    state
        .integrity
        .initialize_baseline()
        .map_err(|e| e.to_string())
}
