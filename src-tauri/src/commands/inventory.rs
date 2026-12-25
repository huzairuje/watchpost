use crate::domain::inventory::InventorySnapshot;
use crate::AppState;
use tauri::State;

#[tauri::command]
pub fn get_inventory_snapshot(state: State<'_, AppState>) -> Result<InventorySnapshot, String> {
    Ok(state.inventory.snapshot())
}
