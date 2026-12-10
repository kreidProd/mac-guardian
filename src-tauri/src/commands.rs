use std::fs;

use crate::controls::{
    list_launch_agents, list_system_controls, reveal_in_finder, toggle_control,
    toggle_user_launch_agent, upgrade_homebrew,
};
use crate::incident::{
    execute_panic_lockdown, list_incidents, restore_wifi_network, reverse_engineer_incident_ai,
    sever_snake_head,
};
use crate::intel::{
    build_intel_overview, check_online, create_immutable_snapshot, run_osv_scan, sync_threat_feeds,
};
use crate::models::{
    BootstrapPayload, ChatRequest, ChatResponse, GuardianModelsConfig, IncidentReport,
    IntelOverview, LaunchAgentItem, ModelRoles, OsvScanSummary, PathInspection, ScanDetail,
    StorageHealth, SystemControl,
};
use crate::ollama::{
    chat_with_ollama, fetch_models, reanalyze_scan_with_ollama, unload_model_from_ram,
};
use crate::scanner::{
    approve_finding_line, execute_host_scan, get_machine_metadata, get_scan_detail,
    inspect_file_path, list_scan_dates, read_config, resolve_repo_root, summarize_scan,
    write_config,
};

pub async fn build_bootstrap() -> Result<BootstrapPayload, String> {
    let root = resolve_repo_root();
    let cfg = read_config(&root);
    let (ollama_online, models) = fetch_models(&cfg).await;
    let online = check_online().await;
    let controls = list_system_controls(&root);
    let intel = build_intel_overview(&root, &controls, online);
    let incidents = list_incidents(&root);
    let dates = list_scan_dates(&root);
    let latest_scan = dates.first().and_then(|d| get_scan_detail(&root, d));
    let scans = dates
        .iter()
        .filter_map(|d| summarize_scan(&root, d))
        .collect();

    let payload = BootstrapPayload {
        app_name: cfg.app_name,
        machine: get_machine_metadata(&root),
        active_model: cfg.active_model,
        model_roles: cfg.model_roles,
        ollama_online,
        models,
        offline_model_guide: cfg.offline_model_guide,
        online_research_checklist: cfg.online_research_checklist,
        controls,
        launch_items: list_launch_agents(),
        scans,
        latest_scan,
        intel,
        incidents,
    };

    let ds_dir = root.join("datasets");
    let _ = fs::create_dir_all(&ds_dir);
    if let Ok(json) = serde_json::to_string(&payload) {
        let _ = fs::write(ds_dir.join("bootstrap_cache.json"), json);
    }
    Ok(payload)
}

#[tauri::command]
pub fn get_cached_bootstrap() -> Option<BootstrapPayload> {
    let root = resolve_repo_root();
    let raw = fs::read_to_string(root.join("datasets").join("bootstrap_cache.json")).ok()?;
    serde_json::from_str::<BootstrapPayload>(&raw).ok()
}

#[tauri::command]
pub async fn get_bootstrap() -> Result<BootstrapPayload, String> {
    build_bootstrap().await
}

#[tauri::command]
pub fn get_scan(date: String) -> Result<ScanDetail, String> {
    let root = resolve_repo_root();
    get_scan_detail(&root, &date).ok_or_else(|| format!("Scan {date} not found"))
}

#[tauri::command]
pub fn run_audit_scan(rebaseline: bool) -> Result<ScanDetail, String> {
    let root = resolve_repo_root();
    execute_host_scan(&root, rebaseline)
}

#[tauri::command]
pub fn approve_finding(raw_line: String, date: String) -> Result<ScanDetail, String> {
    let root = resolve_repo_root();
    approve_finding_line(&root, &raw_line, &date)
}

#[tauri::command]
pub fn inspect_path(path: String) -> Result<PathInspection, String> {
    Ok(inspect_file_path(&path))
}

#[tauri::command]
pub fn reveal_path(path: String) -> Result<(), String> {
    reveal_in_finder(&path)
}

#[tauri::command]
pub fn set_system_control(control_id: String, enable: bool) -> Result<Vec<SystemControl>, String> {
    let root = resolve_repo_root();
    toggle_control(&root, &control_id, enable)
}

#[tauri::command]
pub fn set_launch_agent(plist_path: String, enable: bool) -> Result<Vec<LaunchAgentItem>, String> {
    toggle_user_launch_agent(&plist_path, enable)
}

#[tauri::command]
pub fn update_model_selection(
    active_model: Option<String>,
    model_roles: Option<ModelRoles>,
) -> Result<GuardianModelsConfig, String> {
    let root = resolve_repo_root();
    let mut cfg = read_config(&root);
    if let Some(m) = active_model {
        if !m.trim().is_empty() {
            cfg.active_model = m.trim().to_string();
        }
    }
    if let Some(roles) = model_roles {
        cfg.model_roles = roles;
    }
    write_config(&root, &cfg)?;
    Ok(cfg)
}

#[tauri::command]
pub async fn unload_ollama_model(model: String) -> Result<(), String> {
    unload_model_from_ram(&model).await
}

#[tauri::command]
pub async fn reanalyze_scan(date: String, model: Option<String>) -> Result<ScanDetail, String> {
    let root = resolve_repo_root();
    reanalyze_scan_with_ollama(&root, &date, model).await
}

#[tauri::command]
pub async fn chat_local(request: ChatRequest) -> Result<ChatResponse, String> {
    let root = resolve_repo_root();
    chat_with_ollama(&root, request).await
}

#[tauri::command]
pub fn upgrade_brew(package: Option<String>) -> Result<String, String> {
    upgrade_homebrew(package.as_deref())
}

#[tauri::command]
pub async fn sync_datasets() -> Result<IntelOverview, String> {
    let root = resolve_repo_root();
    sync_threat_feeds(&root).await
}

#[tauri::command]
pub async fn run_osv_audit(target: Option<String>) -> Result<OsvScanSummary, String> {
    let root = resolve_repo_root();
    let online = check_online().await;
    run_osv_scan(&root, target.as_deref(), !online)
}

#[tauri::command]
pub fn seal_immutable_snapshot() -> Result<StorageHealth, String> {
    let root = resolve_repo_root();
    create_immutable_snapshot(&root)
}

#[tauri::command]
pub fn trigger_panic(contain_network: bool) -> Result<IncidentReport, String> {
    let root = resolve_repo_root();
    execute_panic_lockdown(&root, contain_network)
}

#[tauri::command]
pub fn sever_process(pid: i32, binary_path: Option<String>) -> Result<String, String> {
    let root = resolve_repo_root();
    sever_snake_head(&root, pid, binary_path.as_deref())
}

#[tauri::command]
pub fn restore_network() -> Result<String, String> {
    restore_wifi_network()
}

#[tauri::command]
pub async fn reverse_engineer_incident(incident_id: String) -> Result<IncidentReport, String> {
    let root = resolve_repo_root();
    reverse_engineer_incident_ai(&root, &incident_id).await
}
