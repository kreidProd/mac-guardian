use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelIntel {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub recommended_tag: Option<String>,
    pub role: String,
    pub best_for: String,
    pub strengths: String,
    pub ram_footprint: String,
    pub research_focus: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelRoles {
    pub security: String,
    pub code: String,
    pub fast: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardianModelsConfig {
    pub app_name: String,
    pub active_model: String,
    pub model_roles: ModelRoles,
    #[serde(default)]
    pub offline_model_guide: Vec<ModelIntel>,
    #[serde(default)]
    pub online_research_checklist: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledModel {
    pub name: String,
    pub size_gb: f64,
    pub family: String,
    pub parameter_size: String,
    pub quantization: String,
    pub modified_at: String,
    pub loaded: bool,
    pub intel: ModelIntel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    pub date: String,
    pub status: String,
    pub found_count: usize,
    pub check_count: usize,
    pub has_report: bool,
    pub has_raw: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanFinding {
    pub severity: String,
    pub detail: String,
    pub raw_line: String,
    pub extracted_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListenerItem {
    pub process: String,
    pub pid: String,
    pub address: String,
    pub exposure: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundItem {
    pub count: usize,
    pub process: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchAgentItem {
    pub label: String,
    pub plist_path: String,
    pub program_path: String,
    pub signer: String,
    pub scope: String,
    pub loaded: bool,
    pub unsigned: bool,
    pub can_toggle: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemControl {
    pub id: String,
    pub label: String,
    pub category: String,
    pub enabled: bool,
    pub status_text: String,
    pub can_toggle: bool,
    pub action_kind: String,
    pub description: String,
    pub fix_command: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanDetail {
    pub date: String,
    pub status: String,
    pub found_count: usize,
    pub check_count: usize,
    pub updated_at: String,
    pub findings: Vec<ScanFinding>,
    pub ai_notes: String,
    pub report_markdown: String,
    pub raw_scan: String,
    pub listeners: Vec<ListenerItem>,
    pub outbound: Vec<OutboundItem>,
    pub brew_outdated: Vec<String>,
    pub macos_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineMetadata {
    pub hostname: String,
    pub arch: String,
    pub os_version: String,
    pub repo_root: String,
    pub baseline_updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VendorFramework {
    pub vendor: String,
    pub pillar: String,
    pub url: String,
    pub mac_guardian_check: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MitreIoaRule {
    pub id: String,
    pub platform: String,
    pub name: String,
    pub severity: String,
    pub url: String,
    pub patterns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DatasetStatus {
    pub id: String,
    pub label: String,
    pub source_url: String,
    pub present_offline: bool,
    pub record_count: usize,
    pub updated_at: String,
    pub sha256_short: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PosturePillar {
    pub id: String,
    pub title: String,
    pub vendor_model: String,
    pub score: u8,
    pub max_score: u8,
    pub status: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkTopology {
    pub online: bool,
    pub wifi_powered: bool,
    pub primary_interface: String,
    pub local_ip: String,
    pub gateway_ip: String,
    pub gateway_mac: String,
    pub arp_peer_count: usize,
    pub dns_servers: Vec<String>,
    pub wildcard_listeners: Vec<String>,
    pub loopback_listeners: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxContainerSurface {
    pub tools_installed: Vec<String>,
    pub docker_sock_exposed: bool,
    pub selinux_mac_guidance: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageHealth {
    pub total_gib: String,
    pub available_gib: String,
    pub used_percent: String,
    pub immutable_snapshots: usize,
    #[serde(default)]
    pub signed_snapshots: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OsvVulnItem {
    pub id: String,
    pub package_name: String,
    pub installed_version: String,
    pub fixed_version: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OsvScanSummary {
    pub scanned_target: String,
    pub scanned_at: String,
    pub vuln_count: usize,
    pub items: Vec<OsvVulnItem>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CbomAsset {
    pub id: String,
    pub component: String,
    pub detected_algorithm: String,
    pub status: String,
    pub plain_english: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PqcPosture {
    pub overall_status: String,
    pub quantum_safe_count: usize,
    pub total_checked: usize,
    pub mldsa_vault_active: bool,
    pub mldsa_public_key_fingerprint: String,
    pub hybrid_tls_active: bool,
    pub ssh_hybrid_kex_active: bool,
    pub summary_plain_english: String,
    pub assets: Vec<CbomAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntelOverview {
    pub posture_score: u8,
    pub online: bool,
    pub pillars: Vec<PosturePillar>,
    pub datasets: Vec<DatasetStatus>,
    pub vendor_frameworks: Vec<VendorFramework>,
    pub ioa_rules: Vec<MitreIoaRule>,
    pub network: NetworkTopology,
    pub linux_surface: LinuxContainerSurface,
    pub storage: StorageHealth,
    pub osv: OsvScanSummary,
    #[serde(default)]
    pub pqc: PqcPosture,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteHopTrace {
    pub process: String,
    pub pid: i32,
    pub ppid: i32,
    pub binary_path: String,
    pub signer: String,
    pub local_endpoint: String,
    pub gateway_ip: String,
    pub gateway_mac: String,
    pub remote_endpoint: String,
    pub route_scope: String,
    pub risk_level: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnakeHeadCandidate {
    pub pid: i32,
    pub ppid: i32,
    pub process: String,
    pub command_line: String,
    pub binary_path: String,
    pub signer: String,
    pub reason: String,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentReport {
    pub incident_id: String,
    pub created_at: String,
    pub network_contained: bool,
    pub vault_dir: String,
    pub gateway_ip: String,
    pub gateway_mac: String,
    pub snake_heads: Vec<SnakeHeadCandidate>,
    pub route_traces: Vec<RouteHopTrace>,
    pub recent_drops: Vec<String>,
    pub kill_chain_summary: Vec<String>,
    pub immunization_rules: Vec<String>,
    pub ai_reverse_engineering: String,
    #[serde(default)]
    pub pqc_signature: Option<String>,
    #[serde(default)]
    pub pqc_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapPayload {
    pub app_name: String,
    pub machine: MachineMetadata,
    pub active_model: String,
    pub model_roles: ModelRoles,
    pub ollama_online: bool,
    pub models: Vec<InstalledModel>,
    pub offline_model_guide: Vec<ModelIntel>,
    pub online_research_checklist: Vec<String>,
    pub controls: Vec<SystemControl>,
    pub launch_items: Vec<LaunchAgentItem>,
    pub scans: Vec<ScanSummary>,
    pub latest_scan: Option<ScanDetail>,
    pub intel: IntelOverview,
    pub incidents: Vec<IncidentReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathInspection {
    pub path: String,
    pub exists: bool,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub is_mach_o: bool,
    pub signer: String,
    pub modified_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatRequest {
    pub model: Option<String>,
    pub attach_latest_scan: bool,
    pub messages: Vec<ChatMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatResponse {
    pub model: String,
    pub reply: String,
    pub duration_ms: u64,
}
