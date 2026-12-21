#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use securevault_backup_agent::crypto::{generate_device_keys, DeviceKeyBundle};
use securevault_backup_agent::offline_queue::OfflineQueue;
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::State;

struct AgentState {
    authorized_folders: Mutex<Vec<String>>,
    queue_db_path: PathBuf,
}

#[tauri::command]
fn generate_endpoint_keys() -> DeviceKeyBundle {
    generate_device_keys()
}

#[tauri::command]
fn set_authorized_folders(folders: Vec<String>, state: State<'_, AgentState>) -> Result<usize, String> {
    let mut guard = state.authorized_folders.lock().map_err(|e| e.to_string())?;
    *guard = folders;
    Ok(guard.len())
}

#[tauri::command]
fn enqueue_local_file(file_path: String, state: State<'_, AgentState>) -> Result<usize, String> {
    let queue = OfflineQueue::open(&state.queue_db_path).map_err(|e| e.to_string())?;
    queue.enqueue(&file_path).map_err(|e| e.to_string())?;
    queue.pending_count().map_err(|e| e.to_string())
}

#[tauri::command]
fn get_offline_queue_depth(state: State<'_, AgentState>) -> Result<usize, String> {
    let queue = OfflineQueue::open(&state.queue_db_path).map_err(|e| e.to_string())?;
    queue.pending_count().map_err(|e| e.to_string())
}

fn main() {
    let queue_path = std::env::temp_dir().join("securevault_offline_queue.sqlite3");
    tauri::Builder::default()
        .manage(AgentState {
            authorized_folders: Mutex::new(Vec::new()),
            queue_db_path: queue_path,
        })
        .invoke_handler(tauri::generate_handler![
            generate_endpoint_keys,
            set_authorized_folders,
            enqueue_local_file,
            get_offline_queue_depth
        ])
        .run(tauri::generate_context!())
        .expect("error while running SecureVault Tauri 2 desktop agent");
}
