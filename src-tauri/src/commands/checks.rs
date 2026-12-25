use crate::domain::check::SecurityCheck;
use crate::AppState;
use tauri::State;

#[tauri::command]
pub fn run_security_checks(state: State<'_, AppState>) -> Result<Vec<SecurityCheck>, String> {
    state.checks.run_all().map_err(|e| e.to_string())
}
