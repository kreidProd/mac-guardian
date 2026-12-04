use std::net::SocketAddr;

use axum::extract::Path as AxumPath;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use tower_http::cors::CorsLayer;
use tower_http::services::ServeDir;

use crate::commands::{
    approve_finding, build_bootstrap, chat_local, get_scan, inspect_path, reanalyze_scan,
    restore_network, reveal_path, reverse_engineer_incident, run_audit_scan, run_osv_audit,
    seal_immutable_snapshot, set_launch_agent, set_system_control, sever_process, sync_datasets,
    trigger_panic, unload_ollama_model, update_model_selection, upgrade_brew,
};
use crate::models::{ChatRequest, ModelRoles};
use crate::scanner::resolve_repo_root;

pub fn resolve_port() -> u16 {
    std::env::var("MAC_GUARDIAN_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(4321)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScanRunReq {
    #[serde(default)]
    rebaseline: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApproveReq {
    raw_line: String,
    date: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PathReq {
    path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToggleControlReq {
    control_id: String,
    enable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToggleAgentReq {
    plist_path: String,
    enable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ModelSelectReq {
    active_model: Option<String>,
    model_roles: Option<ModelRoles>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ModelNameReq {
    model: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReanalyzeReq {
    date: String,
    model: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrewReq {
    package: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OsvReq {
    target: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PanicReq {
    #[serde(default)]
    contain_network: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SeverReq {
    pid: i32,
    binary_path: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IncidentIdReq {
    incident_id: String,
}

type ApiResult = Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)>;

fn err_resp(msg: String) -> (StatusCode, Json<serde_json::Value>) {
    (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg })))
}

async fn http_bootstrap() -> ApiResult {
    let payload = build_bootstrap().await.map_err(err_resp)?;
    Ok(Json(serde_json::to_value(payload).unwrap_or_default()))
}

async fn http_get_scan(AxumPath(date): AxumPath<String>) -> ApiResult {
    let detail = get_scan(date).map_err(err_resp)?;
    Ok(Json(serde_json::to_value(detail).unwrap_or_default()))
}

async fn http_run_scan(Json(req): Json<ScanRunReq>) -> ApiResult {
    let res = tokio::task::spawn_blocking(move || run_audit_scan(req.rebaseline))
        .await
        .map_err(|e| err_resp(e.to_string()))?
        .map_err(err_resp)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn http_approve(Json(req): Json<ApproveReq>) -> ApiResult {
    let res = approve_finding(req.raw_line, req.date).map_err(err_resp)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn http_inspect(Json(req): Json<PathReq>) -> ApiResult {
    let res = inspect_path(req.path).map_err(err_resp)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn http_reveal(Json(req): Json<PathReq>) -> ApiResult {
    reveal_path(req.path).map_err(err_resp)?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn http_toggle_control(Json(req): Json<ToggleControlReq>) -> ApiResult {
    let res = set_system_control(req.control_id, req.enable).map_err(err_resp)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn http_toggle_agent(Json(req): Json<ToggleAgentReq>) -> ApiResult {
    let res = set_launch_agent(req.plist_path, req.enable).map_err(err_resp)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn http_models(Json(req): Json<ModelSelectReq>) -> ApiResult {
    let res = update_model_selection(req.active_model, req.model_roles).map_err(err_resp)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn http_unload(Json(req): Json<ModelNameReq>) -> ApiResult {
    unload_ollama_model(req.model).await.map_err(err_resp)?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn http_reanalyze(Json(req): Json<ReanalyzeReq>) -> ApiResult {
    let res = reanalyze_scan(req.date, req.model).await.map_err(err_resp)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn http_chat(Json(req): Json<ChatRequest>) -> ApiResult {
    let res = chat_local(req).await.map_err(err_resp)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn http_brew(Json(req): Json<BrewReq>) -> ApiResult {
    let out = tokio::task::spawn_blocking(move || upgrade_brew(req.package))
        .await
        .map_err(|e| err_resp(e.to_string()))?
        .map_err(err_resp)?;
    Ok(Json(serde_json::json!({ "output": out })))
}

async fn http_sync_datasets() -> ApiResult {
    let res = sync_datasets().await.map_err(err_resp)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn http_osv(Json(req): Json<OsvReq>) -> ApiResult {
    let res = run_osv_audit(req.target).await.map_err(err_resp)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn http_snapshot() -> ApiResult {
    let res = seal_immutable_snapshot().map_err(err_resp)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn http_panic(Json(req): Json<PanicReq>) -> ApiResult {
    let res = tokio::task::spawn_blocking(move || trigger_panic(req.contain_network))
        .await
        .map_err(|e| err_resp(e.to_string()))?
        .map_err(err_resp)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn http_sever(Json(req): Json<SeverReq>) -> ApiResult {
    let msg = sever_process(req.pid, req.binary_path).map_err(err_resp)?;
    Ok(Json(serde_json::json!({ "message": msg })))
}

async fn http_restore_net() -> ApiResult {
    let msg = restore_network().map_err(err_resp)?;
    Ok(Json(serde_json::json!({ "message": msg })))
}

async fn http_reverse_eng(Json(req): Json<IncidentIdReq>) -> ApiResult {
    let res = reverse_engineer_incident(req.incident_id).await.map_err(err_resp)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

pub fn router() -> Router {
    let dist_dir = resolve_repo_root().join("dist");
    Router::new()
        .route("/api/bootstrap", get(http_bootstrap))
        .route("/api/scans/:date", get(http_get_scan))
        .route("/api/scan/run", post(http_run_scan))
        .route("/api/scan/approve", post(http_approve))
        .route("/api/path/inspect", post(http_inspect))
        .route("/api/path/reveal", post(http_reveal))
        .route("/api/controls/toggle", post(http_toggle_control))
        .route("/api/agents/toggle", post(http_toggle_agent))
        .route("/api/models/select", post(http_models))
        .route("/api/models/unload", post(http_unload))
        .route("/api/scan/reanalyze", post(http_reanalyze))
        .route("/api/chat", post(http_chat))
        .route("/api/brew/upgrade", post(http_brew))
        .route("/api/intel/sync", post(http_sync_datasets))
        .route("/api/intel/osv", post(http_osv))
        .route("/api/intel/snapshot", post(http_snapshot))
        .route("/api/incident/panic", post(http_panic))
        .route("/api/incident/sever", post(http_sever))
        .route("/api/incident/restore-network", post(http_restore_net))
        .route("/api/incident/reverse-engineer", post(http_reverse_eng))
        .fallback_service(ServeDir::new(dist_dir))
        .layer(CorsLayer::permissive())
}

pub async fn serve(port: u16) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| e.to_string())?;
    axum::serve(listener, router())
        .await
        .map_err(|e| e.to_string())
}
