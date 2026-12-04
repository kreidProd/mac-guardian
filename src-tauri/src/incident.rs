use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use chrono::{Local, Utc};
use serde_json::json;

use crate::controls::resolve_binary_signer;
use crate::intel::{find_arp_mac, parse_default_route};
use crate::models::{ChatMessage, ChatRequest, IncidentReport, RouteHopTrace, SnakeHeadCandidate};
use crate::ollama::chat_with_ollama;
use crate::pqc::{sign_file_mldsa87, verify_file_mldsa87};
use crate::scanner::{read_config, run_cmd, sha256_file};

pub fn list_incidents(root: &Path) -> Vec<IncidentReport> {
    let dir = root.join("incidents");
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir() && p.join("incident.json").exists())
        .collect();
    dirs.sort();
    dirs.reverse();
    dirs.into_iter()
        .take(10)
        .filter_map(|p| load_incident_with_pqc(root, &p))
        .collect()
}

fn load_incident_with_pqc(root: &Path, vault_dir: &Path) -> Option<IncidentReport> {
    let json_path = vault_dir.join("incident.json");
    let raw = fs::read_to_string(&json_path).ok()?;
    let mut rep: IncidentReport = serde_json::from_str(&raw).ok()?;
    rep.pqc_verified = verify_file_mldsa87(root, &json_path);
    Some(rep)
}

pub fn execute_panic_lockdown(root: &Path, contain_network: bool) -> Result<IncidentReport, String> {
    let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let incident_id = format!("INC-{stamp}");
    let vault_dir = root.join("incidents").join(&incident_id);
    fs::create_dir_all(&vault_dir).map_err(|e| e.to_string())?;

    let (gateway_ip, iface) = parse_default_route();
    let arp_raw = run_cmd("arp", &["-an"]);
    let gateway_mac = find_arp_mac(&arp_raw, &gateway_ip);
    let lsof_raw = run_cmd("lsof", &["-nP", "-iTCP"]);
    let ps_comm = run_cmd("ps", &["-axo", "pid=,ppid=,comm="]);
    let ps_args = run_cmd("ps", &["-axo", "pid=,args="]);
    let netstat_raw = run_cmd("netstat", &["-rn", "-f", "inet"]);

    seal_evidence_file(root, &vault_dir.join("sockets_lsof.txt"), &lsof_raw);
    seal_evidence_file(root, &vault_dir.join("routes_arp.txt"), &format!("{netstat_raw}\n\n{arp_raw}"));
    seal_evidence_file(root, &vault_dir.join("processes_ps.txt"), &ps_args);

    if contain_network {
        cut_all_network_interfaces(&iface);
    }

    let c2_ips = load_feodo_ips(root);
    let ps_map = parse_ps_lines(&ps_comm, &ps_args);
    let route_traces = build_passive_route_traces(&lsof_raw, &ps_map, &gateway_ip, &gateway_mac, &c2_ips);
    let snake_heads = detect_snake_heads(&ps_map, &route_traces);
    let recent_drops = scan_recent_drops();
    let kill_chain_summary = build_kill_chain_summary(&snake_heads, &route_traces, &gateway_ip, &gateway_mac, contain_network);
    let immunization_rules = build_immunization_rules(&snake_heads, &route_traces);

    let mut report = IncidentReport {
        incident_id,
        created_at: Utc::now().to_rfc3339(),
        network_contained: contain_network,
        vault_dir: vault_dir.display().to_string(),
        gateway_ip,
        gateway_mac,
        snake_heads,
        route_traces,
        recent_drops,
        kill_chain_summary,
        immunization_rules,
        ai_reverse_engineering: String::new(),
        pqc_signature: None,
        pqc_verified: false,
    };
    save_incident_report(root, &vault_dir, &mut report)?;
    Ok(report)
}

fn seal_evidence_file(root: &Path, path: &Path, content: &str) {
    if fs::write(path, content).is_ok() {
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o444);
            let _ = fs::set_permissions(path, perms);
        }
        let _ = sign_file_mldsa87(root, path);
    }
}

fn cut_all_network_interfaces(primary_iface: &str) {
    let _ = run_cmd("networksetup", &["-setairportpower", primary_iface, "off"]);
    let _ = run_cmd("networksetup", &["-setairportpower", "en0", "off"]);
    let _ = run_cmd("networksetup", &["-setairportpower", "en1", "off"]);
    let _ = run_cmd("dscacheutil", &["-flushcache"]);
}

pub fn restore_wifi_network() -> Result<String, String> {
    let out = run_cmd("networksetup", &["-setairportpower", "en0", "on"]);
    Ok(if out.is_empty() {
        "Wi-Fi interface en0 restored.".to_string()
    } else {
        out
    })
}

fn load_feodo_ips(root: &Path) -> BTreeSet<String> {
    let path = root.join("datasets").join("feodo_c2_ips.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return BTreeSet::new();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return BTreeSet::new();
    };
    val.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.get("ip_address").and_then(|s| s.as_str()))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

struct PsEntry {
    pid: i32,
    ppid: i32,
    comm: String,
    args: String,
}

fn parse_ps_lines(ps_comm: &str, ps_args: &str) -> Vec<PsEntry> {
    let mut args_by_pid = BTreeMap::new();
    for line in ps_args.lines() {
        if let Some((pid, arg_line)) = split_pid_and_rest(line) {
            args_by_pid.insert(pid, arg_line);
        }
    }
    ps_comm
        .lines()
        .filter_map(|line| parse_comm_row(line, &args_by_pid))
        .collect()
}

fn split_pid_and_rest(line: &str) -> Option<(i32, String)> {
    let trimmed = line.trim();
    let (p_str, rest) = trimmed.split_once(char::is_whitespace)?;
    let pid = p_str.trim().parse::<i32>().ok()?;
    Some((pid, rest.trim().to_string()))
}

fn parse_comm_row(line: &str, args_by_pid: &BTreeMap<i32, String>) -> Option<PsEntry> {
    let trimmed = line.trim();
    let (pid_s, rest1) = trimmed.split_once(char::is_whitespace)?;
    let (ppid_s, comm_s) = rest1.trim_start().split_once(char::is_whitespace)?;
    let pid = pid_s.parse::<i32>().ok()?;
    let ppid = ppid_s.parse::<i32>().unwrap_or(1);
    let comm = comm_s.trim().to_string();
    let args = args_by_pid.get(&pid).cloned().unwrap_or_else(|| comm.clone());
    Some(PsEntry { pid, ppid, comm, args })
}

fn build_passive_route_traces(
    lsof_raw: &str,
    ps_map: &[PsEntry],
    gateway_ip: &str,
    gateway_mac: &str,
    c2_ips: &BTreeSet<String>,
) -> Vec<RouteHopTrace> {
    let mut traces = Vec::new();
    for line in lsof_raw.lines().skip(1) {
        if let Some(t) = parse_single_socket_trace(line, ps_map, gateway_ip, gateway_mac, c2_ips) {
            traces.push(t);
        }
        if traces.len() >= 30 {
            break;
        }
    }
    traces
}

fn resolve_trace_signer(binary_path: &str, proc_name: &str) -> (String, bool) {
    if binary_path.starts_with('/') {
        let (signer, unsigned) = resolve_binary_signer(binary_path);
        if signer != "Missing Binary" {
            return (signer, unsigned);
        }
        if binary_path.starts_with("/Applications/") || binary_path.starts_with("/System/") {
            return ("macOS App Bundle (Sandboxed Stat)".to_string(), false);
        }
    }
    if !proc_name.starts_with('/') {
        return ("Kernel / Sandboxed Process".to_string(), false);
    }
    ("UNSIGNED / Ad-hoc".to_string(), true)
}

fn parse_single_socket_trace(
    line: &str,
    ps_map: &[PsEntry],
    gateway_ip: &str,
    gateway_mac: &str,
    c2_ips: &BTreeSet<String>,
) -> Option<RouteHopTrace> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 9 {
        return None;
    }
    let pid = cols[1].parse::<i32>().ok()?;
    let name_col = cols[8];
    let (local_ep, remote_ep) = split_socket_endpoints(name_col);
    let ps = ps_map.iter().find(|p| p.pid == pid);
    let binary_path = ps.map(|p| p.comm.clone()).unwrap_or_else(|| cols[0].to_string());
    let ppid = ps.map(|p| p.ppid).unwrap_or(1);
    let (signer, unsigned) = resolve_trace_signer(&binary_path, cols[0]);
    let scope = classify_remote_scope(&remote_ep);
    let remote_ip = remote_ep.split(':').next().unwrap_or("");
    let is_c2 = c2_ips.contains(remote_ip);
    let (risk_level, reason) = score_trace_risk(unsigned, is_c2, &scope, &local_ep);

    Some(RouteHopTrace {
        process: cols[0].to_string(),
        pid,
        ppid,
        binary_path,
        signer,
        local_endpoint: local_ep,
        gateway_ip: gateway_ip.to_string(),
        gateway_mac: gateway_mac.to_string(),
        remote_endpoint: remote_ep,
        route_scope: scope,
        risk_level,
        reason,
    })
}

fn split_socket_endpoints(name_col: &str) -> (String, String) {
    if let Some((l, r)) = name_col.split_once("->") {
        (l.to_string(), r.to_string())
    } else {
        (name_col.to_string(), "LISTEN".to_string())
    }
}

fn classify_remote_scope(remote_ep: &str) -> String {
    if remote_ep == "LISTEN" {
        "BOUND_LISTENER".to_string()
    } else if remote_ep.starts_with("127.") || remote_ep.starts_with("[::1]") {
        "LOOPBACK_LOCAL".to_string()
    } else if remote_ep.starts_with("192.168.") || remote_ep.starts_with("10.") || remote_ep.starts_with("[fe80:") {
        "LAN_PEER_DIRECT".to_string()
    } else {
        "WAN_VIA_ROUTER".to_string()
    }
}

fn score_trace_risk(unsigned: bool, is_c2: bool, scope: &str, local_ep: &str) -> (String, String) {
    if is_c2 {
        ("CRITICAL".to_string(), "Matches Abuse.ch Feodo C2 IP blocklist".to_string())
    } else if unsigned && scope == "WAN_VIA_ROUTER" {
        ("HIGH".to_string(), "Unsigned binary holding active external WAN socket".to_string())
    } else if local_ep.starts_with('*') {
        ("REVIEW".to_string(), "Wildcard listener exposed on LAN interface".to_string())
    } else {
        ("LOW".to_string(), "Signed or loopback-scoped socket".to_string())
    }
}

fn detect_snake_heads(ps_map: &[PsEntry], traces: &[RouteHopTrace]) -> Vec<SnakeHeadCandidate> {
    let mut out = Vec::new();
    let ioa_needles = ["bash -i", "/dev/tcp/", "nc -e", "socat ", "base64 -D", "/tmp/"];
    for p in ps_map {
        if p.pid < 100 || p.args.contains("visual_critic") {
            continue;
        }
        if let Some(hit) = ioa_needles.iter().find(|n| p.args.contains(**n)) {
            let (signer, _) = resolve_trace_signer(&p.comm, &p.comm);
            out.push(SnakeHeadCandidate {
                pid: p.pid,
                ppid: p.ppid,
                process: p.comm.clone(),
                command_line: p.args.chars().take(180).collect(),
                binary_path: p.comm.clone(),
                signer,
                reason: format!("Matched behavioral IOA pattern '{hit}'"),
                severity: "CRITICAL".to_string(),
            });
        }
    }
    for t in traces.iter().filter(|t| t.risk_level == "CRITICAL" || t.risk_level == "HIGH") {
        if !out.iter().any(|s| s.pid == t.pid) {
            out.push(SnakeHeadCandidate {
                pid: t.pid,
                ppid: t.ppid,
                process: t.process.clone(),
                command_line: format!("{} -> {}", t.local_endpoint, t.remote_endpoint),
                binary_path: t.binary_path.clone(),
                signer: t.signer.clone(),
                reason: t.reason.clone(),
                severity: t.risk_level.clone(),
            });
        }
    }
    out
}

fn scan_recent_drops() -> Vec<String> {
    let mut drops = Vec::new();
    let mut dirs = vec![PathBuf::from("/tmp")];
    if let Some(home) = dirs::home_dir() {
        dirs.push(home.join("Downloads"));
    }
    for dir in dirs {
        collect_exec_files(&dir, &mut drops);
    }
    drops.into_iter().take(12).collect()
}

fn collect_exec_files(dir: &Path, drops: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let Ok(meta) = fs::metadata(&p) else { continue };
        if meta.is_file() && (meta.permissions().mode() & 0o111 != 0) {
            drops.push(p.display().to_string());
        }
    }
}

fn build_kill_chain_summary(
    heads: &[SnakeHeadCandidate],
    traces: &[RouteHopTrace],
    gw_ip: &str,
    gw_mac: &str,
    contained: bool,
) -> Vec<String> {
    let wan_count = traces.iter().filter(|t| t.route_scope == "WAN_VIA_ROUTER").count();
    let wildcard_count = traces.iter().filter(|t| t.local_endpoint.starts_with('*')).count();
    vec![
        format!(
            "1. Containment State: {}",
            if contained {
                "Wi-Fi radio severed + DNS cache flushed after sealing ML-DSA-87 post-quantum evidence."
            } else {
                "Forensic Dry-Run captured volatile sockets, ARP, and process lineage with ML-DSA-87 post-quantum signatures."
            }
        ),
        format!(
            "2. Passive Router & Origin Hop (Zero Active Probing): Default gateway {gw_ip} (ARP MAC {gw_mac}) carrying {wan_count} external WAN socket(s) and {wildcard_count} wildcard LAN listener(s)."
        ),
        format!(
            "3. Snake-Head Triage: {} high-priority process candidate(s) flagged across behavioral IOAs and unsigned external sockets.",
            heads.len()
        ),
    ]
}

fn build_immunization_rules(heads: &[SnakeHeadCandidate], traces: &[RouteHopTrace]) -> Vec<String> {
    let mut rules = vec![
        "Keep Post-Quantum SSH Encryption (mlkem768x25519-sha256) and ClickFix Terminal Paste Guard armed in Controls & Agents.".to_string(),
        "Enable macOS Application Firewall + Stealth Mode (`sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on --setstealthmode on`) to close wildcard LAN listeners.".to_string(),
    ];
    if traces.iter().any(|t| t.local_endpoint.contains(":5000") || t.local_endpoint.contains(":7000")) {
        rules.push("Disable AirPlay Receiver in System Settings -> General -> AirDrop & Handoff when on untrusted Wi-Fi to close wildcard ports *:5000 and *:7000.".to_string());
    }
    for h in heads.iter().take(4) {
        rules.push(format!(
            "Sever PID {} ({}) and quarantine binary '{}' with `chmod 000` + SHA-256 block entry.",
            h.pid, h.process, h.binary_path
        ));
    }
    rules
}

fn save_incident_report(root: &Path, vault_dir: &Path, report: &mut IncidentReport) -> Result<(), String> {
    let json_path = vault_dir.join("incident.json");
    if json_path.exists() {
        if let Ok(meta) = fs::metadata(&json_path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o644);
            let _ = fs::set_permissions(&json_path, perms);
        }
    }
    let initial_json = serde_json::to_string_pretty(report).map_err(|e| e.to_string())?;
    fs::write(&json_path, format!("{initial_json}\n")).map_err(|e| e.to_string())?;
    if let Some(sig_tag) = sign_file_mldsa87(root, &json_path) {
        report.pqc_signature = Some(sig_tag);
        report.pqc_verified = true;
        let signed_json = serde_json::to_string_pretty(report).map_err(|e| e.to_string())?;
        fs::write(&json_path, format!("{signed_json}\n")).map_err(|e| e.to_string())?;
        let _ = sign_file_mldsa87(root, &json_path);
        report.pqc_verified = verify_file_mldsa87(root, &json_path);
    }
    Ok(())
}

pub fn sever_snake_head(root: &Path, pid: i32, binary_path: Option<&str>) -> Result<String, String> {
    if pid <= 100 || pid == std::process::id() as i32 {
        return Err("Refusing to terminate protected kernel/system or MacGuardian PID".to_string());
    }
    let _ = run_cmd("kill", &["-9", &pid.to_string()]);
    let mut note = format!("Terminated PID {pid}.");

    if let Some(p_str) = binary_path {
        let p = Path::new(p_str);
        if p.exists() && !p_str.starts_with("/System") && !p_str.starts_with("/usr") {
            record_quarantine_entry(root, p, &mut note);
        }
    }
    Ok(note)
}

fn record_quarantine_entry(root: &Path, target: &Path, note: &mut String) {
    let q_dir = root.join("incidents").join("quarantine");
    let _ = fs::create_dir_all(&q_dir);
    let digest = sha256_file(target).unwrap_or_else(|| "unknown".to_string());
    if let Ok(meta) = fs::metadata(target) {
        let mut perms = meta.permissions();
        perms.set_mode(0o000);
        if fs::set_permissions(target, perms).is_ok() {
            note.push_str(" Stripped execute/read bits (chmod 000).");
        }
    }
    let entry = json!({
        "quarantinedAt": Utc::now().to_rfc3339(),
        "originalPath": target.display().to_string(),
        "sha256": digest,
    });
    let log_path = q_dir.join(format!("{}.json", Local::now().format("%Y%m%d-%H%M%S")));
    let _ = fs::write(log_path, entry.to_string());
}

pub async fn reverse_engineer_incident_ai(root: &Path, incident_id: &str) -> Result<IncidentReport, String> {
    let vault_dir = root.join("incidents").join(incident_id);
    let raw = fs::read_to_string(vault_dir.join("incident.json"))
        .map_err(|_| format!("Incident {incident_id} not found"))?;
    let mut report: IncidentReport = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let cfg = read_config(root);

    let prompt = format!(
        "Perform a passive defensive reverse-engineering analysis of this macOS forensic incident snapshot (NEVER suggest active scanning or counter-hacking; focus strictly on passive route attribution, attack vector recreation, root vulnerability, and permanent host/pf/LaunchAgent immunization rules).\n\nGateway: {} (MAC {})\nSnake Heads: {:?}\nActive Route Traces (sample): {:?}\nRecent Executable Drops: {:?}",
        report.gateway_ip,
        report.gateway_mac,
        report.snake_heads,
        report.route_traces.iter().take(12).collect::<Vec<_>>(),
        report.recent_drops
    );

    let req = ChatRequest {
        model: Some(cfg.model_roles.security),
        attach_latest_scan: false,
        messages: vec![ChatMessage {
            role: "user".to_string(),
            content: prompt,
        }],
    };

    let analysis = match chat_with_ollama(root, req).await {
        Ok(res) => res.reply,
        Err(_) => format!(
            "Deterministic Offline Reverse-Engineering (Ollama daemon asleep):\n- Route Path: Host sockets traverse default router {} (ARP MAC {}). Zero active packets were sent to remote peers.\n- Exposure Vector: Review {} flagged candidate(s) and close wildcard listeners (*:5000/*:7000) via macOS Application Firewall + Stealth Mode.\n- Permanent Prevention: Seal clean state with ML-DSA-87 post-quantum baseline snapshots and keep ClickFix zsh paste guard armed.",
            report.gateway_ip,
            report.gateway_mac,
            report.snake_heads.len()
        ),
    };
    report.ai_reverse_engineering = analysis;
    save_incident_report(root, &vault_dir, &mut report)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_scopes_passively() {
        assert_eq!(classify_remote_scope("LISTEN"), "BOUND_LISTENER");
        assert_eq!(classify_remote_scope("192.168.1.254:443"), "LAN_PEER_DIRECT");
        assert_eq!(classify_remote_scope("18.214.252.60:443"), "WAN_VIA_ROUTER");
    }
}
