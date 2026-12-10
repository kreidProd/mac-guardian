use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use chrono::{DateTime, Local, Utc};
use serde::Deserialize;

use crate::controls::read_firewall_enabled;
use crate::models::{
    DatasetStatus, IntelOverview, LinuxContainerSurface, MitreIoaRule, NetworkTopology,
    OsvScanSummary, OsvVulnItem, PosturePillar, PqcPosture, StorageHealth, SystemControl,
    VendorFramework,
};
use crate::pqc::{
    audit_host_pqc, count_signed_snapshots, download_feed_pqc_tls, sign_file_mldsa87,
};
use crate::scanner::{run_cmd, sha256_file};

const CISA_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const FEODO_C2_URL: &str =
    "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json";
const NSA_PQC_URL: &str =
    "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/";

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BaselineRulesFile {
    #[serde(default)]
    vendor_frameworks: Vec<VendorFramework>,
    #[serde(default)]
    mitre_behavioral_ioas: Vec<MitreIoaRule>,
}

pub async fn check_online() -> bool {
    let probe = run_cmd(
        "curl",
        &["-fsSI", "--max-time", "2", "https://www.apple.com/library/test/success.html"],
    );
    if probe.contains("200") {
        return true;
    }
    let (gw, iface) = parse_default_route();
    let ip = run_cmd("ipconfig", &["getifaddr", &iface]);
    gw != "none" && !ip.trim().is_empty()
}

pub fn read_network_topology(online: bool) -> NetworkTopology {
    let (gateway_ip, primary_interface) = parse_default_route();
    let arp_raw = run_cmd("arp", &["-an"]);
    let gateway_mac = find_arp_mac(&arp_raw, &gateway_ip);
    let arp_peer_count = arp_raw.lines().filter(|l| l.contains(" on ")).count();
    let local_ip = run_cmd("ipconfig", &["getifaddr", &primary_interface]);
    let wifi_raw = run_cmd("networksetup", &["-getairportpower", &primary_interface]);
    let wifi_powered = !wifi_raw.to_lowercase().contains("off");
    let dns_servers = parse_dns_servers();
    let (wildcard_listeners, loopback_listeners) = classify_tcp_listeners();

    NetworkTopology {
        online,
        wifi_powered,
        primary_interface,
        local_ip: if local_ip.is_empty() { "offline".to_string() } else { local_ip },
        gateway_ip,
        gateway_mac,
        arp_peer_count,
        dns_servers,
        wildcard_listeners,
        loopback_listeners,
    }
}

pub fn parse_default_route() -> (String, String) {
    let table = run_cmd("netstat", &["-rn", "-f", "inet"]);
    for line in table.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[0] == "default" {
            return (cols[1].to_string(), cols[3].to_string());
        }
    }
    ("none".to_string(), "en0".to_string())
}

pub fn find_arp_mac(arp_raw: &str, ip: &str) -> String {
    if ip.is_empty() || ip == "none" {
        return "unresolved".to_string();
    }
    let needle = format!("({ip}) at ");
    for line in arp_raw.lines() {
        if let Some(idx) = line.find(&needle) {
            let after = &line[idx + needle.len()..];
            if let Some(mac) = after.split_whitespace().next() {
                return mac.to_string();
            }
        }
    }
    "incomplete".to_string()
}

fn parse_dns_servers() -> Vec<String> {
    let raw = run_cmd("scutil", &["--dns"]);
    let mut out = Vec::new();
    for line in raw.lines() {
        if let Some(idx) = line.find("nameserver[") {
            if let Some(ip) = line[idx..].split(':').nth(1) {
                let trimmed = ip.trim().to_string();
                if !trimmed.is_empty() && !out.contains(&trimmed) {
                    out.push(trimmed);
                }
            }
        }
    }
    out.into_iter().take(6).collect()
}

fn classify_tcp_listeners() -> (Vec<String>, Vec<String>) {
    let raw = run_cmd("lsof", &["-nP", "-iTCP", "-sTCP:LISTEN"]);
    let mut wildcard = Vec::new();
    let mut loopback = Vec::new();
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let label = format!("{} ({})", cols[0], cols[8]);
        if cols[8].starts_with('*') || cols[8].starts_with("0.0.0.0") {
            if !wildcard.contains(&label) {
                wildcard.push(label);
            }
        } else if !loopback.contains(&label) {
            loopback.push(label);
        }
    }
    (wildcard.into_iter().take(12).collect(), loopback.into_iter().take(16).collect())
}

pub fn inspect_linux_surface() -> LinuxContainerSurface {
    let candidates = ["docker", "colima", "lima", "podman", "orbctl"];
    let mut tools_installed = Vec::new();
    for tool in candidates {
        let found = run_cmd("which", &[tool]);
        if found.starts_with('/') {
            tools_installed.push(tool.to_string());
        }
    }
    let sock_var = Path::new("/var/run/docker.sock").exists();
    let sock_colima = dirs::home_dir()
        .map(|h| h.join(".colima/default/docker.sock").exists())
        .unwrap_or(false);
    LinuxContainerSurface {
        tools_installed,
        docker_sock_exposed: sock_var || sock_colima,
        selinux_mac_guidance: "Red Hat MAC Principle: Keep Colima/Lima VMs rootless, avoid '-v /:/host' mounts, enforce SELinux/AppArmor inside Linux containers, and bind container ports strictly to localhost.".to_string(),
    }
}

pub fn inspect_storage_health(root: &Path) -> StorageHealth {
    let df = run_cmd("df", &["-h", "/"]);
    let cols: Vec<&str> = df.lines().nth(1).map(|l| l.split_whitespace().collect()).unwrap_or_default();
    let total_gib = cols.get(1).copied().unwrap_or("—").to_string();
    let available_gib = cols.get(3).copied().unwrap_or("—").to_string();
    let used_percent = cols.get(4).copied().unwrap_or("—").to_string();
    let snap_dir = root.join("snapshots");
    let immutable_snapshots = fs::read_dir(&snap_dir)
        .map(|it| {
            it.flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".immutable.txt"))
                .count()
        })
        .unwrap_or(0);
    let signed_snapshots = count_signed_snapshots(&snap_dir);
    StorageHealth {
        total_gib,
        available_gib,
        used_percent,
        immutable_snapshots,
        signed_snapshots,
    }
}

pub fn create_immutable_snapshot(root: &Path) -> Result<StorageHealth, String> {
    let snap_dir = root.join("snapshots");
    fs::create_dir_all(&snap_dir).map_err(|e| e.to_string())?;
    let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let base_src = root.join("baseline.txt");
    let target = snap_dir.join(format!("baseline-{stamp}.immutable.txt"));
    let content = fs::read_to_string(&base_src).unwrap_or_else(|_| "empty baseline\n".to_string());
    fs::write(&target, content).map_err(|e| e.to_string())?;
    let mut perms = fs::metadata(&target).map_err(|e| e.to_string())?.permissions();
    perms.set_mode(0o444);
    fs::set_permissions(&target, perms).map_err(|e| e.to_string())?;
    let _ = sign_file_mldsa87(root, &target);
    Ok(inspect_storage_health(root))
}

fn load_baseline_rules(root: &Path) -> BaselineRulesFile {
    let path = root.join("datasets").join("baseline_rules.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<BaselineRulesFile>(&s).ok())
        .unwrap_or_default()
}

fn summarize_json_dataset(path: &Path, id: &str, label: &str, url: &str, array_key: Option<&str>) -> DatasetStatus {
    let present = path.exists();
    let updated_at = fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .map(|t| DateTime::<Utc>::from(t).to_rfc3339())
        .unwrap_or_default();
    let sha256_short = sha256_file(path)
        .map(|h| h.chars().take(12).collect())
        .unwrap_or_else(|| "not-synced".to_string());
    let record_count = count_json_records(path, array_key);
    DatasetStatus {
        id: id.to_string(),
        label: label.to_string(),
        source_url: url.to_string(),
        present_offline: present,
        record_count,
        updated_at,
        sha256_short,
    }
}

fn count_json_records(path: &Path, array_key: Option<&str>) -> usize {
    let Ok(raw) = fs::read_to_string(path) else {
        return 0;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return 0;
    };
    if let Some(k) = array_key {
        return val.get(k).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
    }
    val.as_array().map(|a| a.len()).unwrap_or(0)
}

pub fn load_cached_osv(root: &Path) -> OsvScanSummary {
    let path = root.join("datasets").join("osv_last_scan.json");
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(parsed) = serde_json::from_str::<OsvScanSummary>(&raw) {
            return parsed;
        }
    }
    OsvScanSummary {
        scanned_target: root.display().to_string(),
        scanned_at: String::new(),
        vuln_count: 0,
        items: Vec::new(),
    }
}

pub fn run_osv_scan(root: &Path, target_override: Option<&str>, offline: bool) -> Result<OsvScanSummary, String> {
    let target = target_override
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| root.to_str().unwrap_or("."));
    let args = if offline {
        vec!["scan", "--offline", "--format", "json", "-r", target]
    } else {
        vec!["scan", "--format", "json", "-r", target]
    };
    let out = run_cmd("osv-scanner", &args);
    let items = parse_osv_output(&out);
    let summary = OsvScanSummary {
        scanned_target: target.to_string(),
        scanned_at: Utc::now().to_rfc3339(),
        vuln_count: items.len(),
        items,
    };
    let ds_dir = root.join("datasets");
    let _ = fs::create_dir_all(&ds_dir);
    if let Ok(json) = serde_json::to_string_pretty(&summary) {
        let _ = fs::write(ds_dir.join("osv_last_scan.json"), format!("{json}\n"));
    }
    Ok(summary)
}

fn parse_osv_output(raw: &str) -> Vec<OsvVulnItem> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(results) = val.get("results").and_then(|r| r.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for res in results {
        collect_osv_packages(res, &mut out);
    }
    out
}

fn collect_osv_packages(res: &serde_json::Value, out: &mut Vec<OsvVulnItem>) {
    let Some(pkgs) = res.get("packages").and_then(|p| p.as_array()) else {
        return;
    };
    for pkg in pkgs {
        let pkg_name = pkg
            .pointer("/package/name")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let pkg_ver = pkg
            .pointer("/package/version")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        if let Some(vulns) = pkg.get("vulnerabilities").and_then(|v| v.as_array()) {
            for v in vulns.iter().take(10) {
                out.push(OsvVulnItem {
                    id: v.get("id").and_then(|x| x.as_str()).unwrap_or("OSV").to_string(),
                    package_name: pkg_name.to_string(),
                    installed_version: pkg_ver.to_string(),
                    fixed_version: "Upgrade lockfile".to_string(),
                    summary: v.get("summary").and_then(|x| x.as_str()).unwrap_or("Advisory match").to_string(),
                });
            }
        }
    }
}

async fn download_feed_file(client: &reqwest::Client, url: &str, dest: &Path) {
    if download_feed_pqc_tls(url, dest) {
        return;
    }
    let Ok(resp) = client.get(url).send().await else {
        return;
    };
    if resp.status().is_success() {
        if let Ok(bytes) = resp.bytes().await {
            let _ = fs::write(dest, &bytes);
        }
    }
}

pub async fn sync_threat_feeds(root: &Path) -> Result<IntelOverview, String> {
    let ds_dir = root.join("datasets");
    fs::create_dir_all(&ds_dir).map_err(|e| e.to_string())?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())?;

    download_feed_file(&client, CISA_KEV_URL, &ds_dir.join("cisa_kev.json")).await;
    download_feed_file(&client, FEODO_C2_URL, &ds_dir.join("feodo_c2_ips.json")).await;
    let _ = run_osv_scan(root, None, false);
    let controls = crate::controls::list_system_controls(root);
    Ok(build_intel_overview(root, &controls, true))
}

pub fn build_intel_overview(root: &Path, controls: &[SystemControl], online: bool) -> IntelOverview {
    let rules_file = load_baseline_rules(root);
    let ds_dir = root.join("datasets");
    let datasets = vec![
        summarize_json_dataset(
            &ds_dir.join("baseline_rules.json"),
            "mitre_ioa",
            "MITRE ATT&CK macOS/Linux IOA & Zero-Trust Rules",
            "https://attack.mitre.org/matrices/enterprise/macos/",
            Some("mitreBehavioralIoas"),
        ),
        summarize_json_dataset(
            &ds_dir.join("nsa_cnsa2_pqc.json"),
            "nsa_cnsa2_pqc",
            "NSA Dec 2026 Advisory & NIST FIPS 203/204 PQC Rules",
            NSA_PQC_URL,
            Some("rules"),
        ),
        summarize_json_dataset(
            &ds_dir.join("cisa_kev.json"),
            "cisa_kev",
            "CISA Known Exploited Vulnerabilities (KEV) Catalog",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            Some("vulnerabilities"),
        ),
        summarize_json_dataset(
            &ds_dir.join("feodo_c2_ips.json"),
            "feodo_c2",
            "Abuse.ch Feodo Tracker Botnet C2 Blocklist",
            "https://feodotracker.abuse.ch/blocklist/",
            None,
        ),
    ];

    let network = read_network_topology(online);
    let linux_surface = inspect_linux_surface();
    let storage = inspect_storage_health(root);
    let osv = load_cached_osv(root);
    let pqc = audit_host_pqc(root);
    let (posture_score, pillars) =
        compute_posture_pillars(controls, &network, &storage, &datasets, &osv, &pqc);

    IntelOverview {
        posture_score,
        online,
        pillars,
        datasets,
        vendor_frameworks: rules_file.vendor_frameworks,
        ioa_rules: rules_file.mitre_behavioral_ioas,
        network,
        linux_surface,
        storage,
        osv,
        pqc,
    }
}

fn score_edr_mac(enabled_ctrls: usize) -> u8 {
    if enabled_ctrls >= 5 {
        20
    } else {
        (enabled_ctrls as u8).saturating_mul(4)
    }
}

fn score_ztna_net(fw_on: bool, wildcard_count: usize) -> u8 {
    if fw_on && wildcard_count == 0 {
        20
    } else if fw_on {
        17
    } else {
        10
    }
}

fn score_intel_osv(data_synced: usize, vuln_count: usize) -> u8 {
    if data_synced >= 3 && vuln_count == 0 {
        20
    } else {
        15
    }
}

fn score_rubrik_vault(storage: &StorageHealth) -> u8 {
    if storage.signed_snapshots > 0 {
        20
    } else if storage.immutable_snapshots > 0 {
        17
    } else {
        12
    }
}

fn score_pqc_cnsa2(pqc: &PqcPosture) -> u8 {
    if pqc.quantum_safe_count >= 3 {
        20
    } else {
        (pqc.quantum_safe_count as u8).saturating_mul(5).max(8)
    }
}

fn compute_posture_pillars(
    controls: &[SystemControl],
    net: &NetworkTopology,
    storage: &StorageHealth,
    datasets: &[DatasetStatus],
    osv: &OsvScanSummary,
    pqc: &PqcPosture,
) -> (u8, Vec<PosturePillar>) {
    let fw_on = read_firewall_enabled();
    let enabled_ctrls = controls.iter().filter(|c| c.enabled).count();
    let data_synced = datasets.iter().filter(|d| d.present_offline).count();

    let mac_score = score_edr_mac(enabled_ctrls);
    let net_score = score_ztna_net(fw_on, net.wildcard_listeners.len());
    let intel_score = score_intel_osv(data_synced, osv.vuln_count);
    let rubrik_score = score_rubrik_vault(storage);
    let pqc_score = score_pqc_cnsa2(pqc);
    let total = mac_score + net_score + intel_score + rubrik_score + pqc_score;

    let pillars = vec![
        PosturePillar {
            id: "edr_mac".to_string(),
            title: "Kernel & Endpoint MAC".to_string(),
            vendor_model: "CrowdStrike + Red Hat SELinux/SIP".to_string(),
            score: mac_score,
            max_score: 20,
            status: if mac_score >= 16 { "HARDENED".to_string() } else { "ACTION NEEDED".to_string() },
            summary: format!("{enabled_ctrls}/{} core host protections armed", controls.len()),
        },
        PosturePillar {
            id: "ztna_net".to_string(),
            title: "Zero-Trust Network Surface".to_string(),
            vendor_model: "Palo Alto + Cloudflare + Zscaler".to_string(),
            score: net_score,
            max_score: 20,
            status: if fw_on { "SEGMENTED".to_string() } else { "FIREWALL OFF".to_string() },
            summary: format!("{} wildcard LAN port(s), {} loopback port(s)", net.wildcard_listeners.len(), net.loopback_listeners.len()),
        },
        PosturePillar {
            id: "kev_osv".to_string(),
            title: "Threat Datasets & OSV Hygiene".to_string(),
            vendor_model: "CISA KEV + OSV.dev + Feodo".to_string(),
            score: intel_score,
            max_score: 20,
            status: if data_synced >= 3 { "SYNCED".to_string() } else { "SYNC RECOMMENDED".to_string() },
            summary: format!("{data_synced}/{} offline feeds cached · {} lockfile CVE(s)", datasets.len(), osv.vuln_count),
        },
        PosturePillar {
            id: "rubrik_immutable".to_string(),
            title: "Immutable Recovery Vault".to_string(),
            vendor_model: "Rubrik 0444 + ML-DSA-87 Seals".to_string(),
            score: rubrik_score,
            max_score: 20,
            status: if storage.signed_snapshots > 0 { "ML-DSA SEALED".to_string() } else { "SNAPSHOT READY".to_string() },
            summary: format!("{}/{} snapshots ML-DSA-87 signed · {} free", storage.signed_snapshots, storage.immutable_snapshots, storage.available_gib),
        },
        PosturePillar {
            id: "pqc_cnsa2".to_string(),
            title: "Post-Quantum Crypto (CNSA 2.0)".to_string(),
            vendor_model: "NSA Dec 2026 · ML-KEM + ML-DSA".to_string(),
            score: pqc_score,
            max_score: 20,
            status: pqc.overall_status.clone(),
            summary: format!("{}/{} host crypto layers quantum-safe", pqc.quantum_safe_count, pqc.total_checked),
        },
    ];
    (total, pillars)
}
