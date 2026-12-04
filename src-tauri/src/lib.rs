#![deny(clippy::cognitive_complexity)]

pub mod api;
pub mod commands;
pub mod controls;
pub mod incident;
pub mod intel;
pub mod models;
pub mod ollama;
pub mod pqc;
pub mod scanner;

fn spawn_startup_tasks() {
    let port = api::resolve_port();
    tauri::async_runtime::spawn(async move {
        let _ = api::serve(port).await;
    });
    tauri::async_runtime::spawn(async move {
        ollama::ensure_ollama_daemon().await;
    });
    std::thread::spawn(|| {
        let root = scanner::resolve_repo_root();
        let _ = pqc::ensure_mldsa87_keypair(&root);
        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let today_scan = root.join("scans").join(format!("{today}.txt"));
        if !today_scan.exists() {
            let _ = scanner::execute_host_scan(&root, false);
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .setup(|_app| {
            spawn_startup_tasks();
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_bootstrap,
            commands::get_cached_bootstrap,
            commands::get_scan,
            commands::run_audit_scan,
            commands::approve_finding,
            commands::inspect_path,
            commands::reveal_path,
            commands::set_system_control,
            commands::set_launch_agent,
            commands::update_model_selection,
            commands::unload_ollama_model,
            commands::reanalyze_scan,
            commands::chat_local,
            commands::upgrade_brew,
            commands::sync_datasets,
            commands::run_osv_audit,
            commands::seal_immutable_snapshot,
            commands::trigger_panic,
            commands::sever_process,
            commands::restore_network,
            commands::reverse_engineer_incident,
        ])
        .run(tauri::generate_context!())
        .expect("error while running MacGuardian application");
}
