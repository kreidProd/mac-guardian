use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, Local, Utc};
use sha2::{Digest, Sha256};

use crate::models::{
    GuardianModelsConfig, ListenerItem, MachineMetadata, ModelRoles, OutboundItem, PathInspection,
    ScanDetail, ScanFinding, ScanSummary,
};

pub fn resolve_repo_root() -> PathBuf {
    if let Ok(val) = std::env::var("MAC_GUARDIAN_ROOT") {
        let p = PathBuf::from(val);
        if p.exists() {
            return p;
        }
    }
    if let Some(home) = dirs::home_dir() {
        let preferred = home.join("dev").join("mac-guardian");
        if preferred.exists() {
            return preferred;
        }
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if cwd.join("models.json").exists() {
        return cwd;
    }
    cwd.parent().map(Path::to_path_buf).unwrap_or(cwd)
}

pub fn run_cmd(bin: &str, args: &[&str]) -> String {
    let path_env = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
    Command::new(bin)
        .args(args)
        .env("PATH", path_env)
        .output()
        .ok()
        .map(|o| {
            let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if out.is_empty() {
                String::from_utf8_lossy(&o.stderr).trim().to_string()
            } else {
                out
            }
        })
        .unwrap_or_default()
}

pub fn read_config(root: &Path) -> GuardianModelsConfig {
    let path = root.join("models.json");
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(cfg) = serde_json::from_str::<GuardianModelsConfig>(&raw) {
            return cfg;
        }
    }
    GuardianModelsConfig {
        app_name: "Mac Guardian".to_string(),
        active_model: "qwen3.8:27b".to_string(),
        model_roles: ModelRoles {
            security: "qwen3.8:27b".to_string(),
            code: "qwen2.5-coder:32b".to_string(),
            fast: "gemma3:12b".to_string(),
        },
        offline_model_guide: Vec::new(),
        online_research_checklist: Vec::new(),
    }
}

pub fn write_config(root: &Path, cfg: &GuardianModelsConfig) -> Result<(), String> {
    let path = root.join("models.json");
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    fs::write(path, format!("{json}\n")).map_err(|e| e.to_string())
}

pub fn get_machine_metadata(root: &Path) -> MachineMetadata {
    let hostname = run_cmd("scutil", &["--get", "LocalHostName"]);
    let sw_prod = run_cmd("sw_vers", &["-productName"]);
    let sw_ver = run_cmd("sw_vers", &["-productVersion"]);
    let sw_bld = run_cmd("sw_vers", &["-buildVersion"]);
    let baseline = root.join("baseline.txt");
    let baseline_updated_at = fs::metadata(baseline)
        .and_then(|m| m.modified())
        .ok()
        .map(|t| DateTime::<Utc>::from(t).to_rfc3339());

    MachineMetadata {
        hostname: if hostname.is_empty() { "Mac".to_string() } else { hostname },
        arch: std::env::consts::ARCH.to_string(),
        os_version: format!("{sw_prod} {sw_ver} ({sw_bld})").trim().to_string(),
        repo_root: root.display().to_string(),
        baseline_updated_at,
    }
}

pub fn list_scan_dates(root: &Path) -> Vec<String> {
    let scans_dir = root.join("scans");
    let Ok(entries) = fs::read_dir(scans_dir) else {
        return Vec::new();
    };
    let mut dates = BTreeSet::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(d) = extract_date_prefix(&name) {
            dates.insert(d);
        }
    }
    dates.into_iter().rev().collect()
}

fn extract_date_prefix(filename: &str) -> Option<String> {
    if filename.len() < 14 {
        return None;
    }
    let prefix = &filename[..10];
    let valid_ext = filename.ends_with(".txt") || filename.ends_with(".report.md");
    let valid_date = prefix.chars().enumerate().all(|(i, c)| match i {
        4 | 7 => c == '-',
        _ => c.is_ascii_digit(),
    });
    if valid_ext && valid_date {
        Some(prefix.to_string())
    } else {
        None
    }
}

fn count_prefixed_lines(text: &str, prefix: &str) -> usize {
    text.lines().filter(|l| l.starts_with(prefix)).count()
}

pub fn summarize_scan(root: &Path, date: &str) -> Option<ScanSummary> {
    let scans_dir = root.join("scans");
    let txt_path = scans_dir.join(format!("{date}.txt"));
    let rep_path = scans_dir.join(format!("{date}.report.md"));
    let has_raw = txt_path.exists();
    let has_report = rep_path.exists();
    if !has_raw && !has_report {
        return None;
    }
    let rep = fs::read_to_string(&rep_path).unwrap_or_default();
    let raw = fs::read_to_string(&txt_path).unwrap_or_default();
    let found_count = count_prefixed_lines(&rep, "[FOUND]");
    let check_count = count_prefixed_lines(&rep, "[CHECK]");
    let status = resolve_scan_status(found_count, check_count, has_report, &raw);
    let stat_target = if has_report { &rep_path } else { &txt_path };
    let updated_at = fs::metadata(stat_target)
        .and_then(|m| m.modified())
        .ok()
        .map(|t| DateTime::<Utc>::from(t).to_rfc3339())
        .unwrap_or_default();

    Some(ScanSummary {
        date: date.to_string(),
        status,
        found_count,
        check_count,
        has_report,
        has_raw,
        updated_at,
    })
}

fn resolve_scan_status(found: usize, check: usize, has_report: bool, raw: &str) -> String {
    if found > 0 || (!has_report && raw.contains("[FOUND]")) {
        "CRITICAL".to_string()
    } else if check > 0 {
        "REVIEW".to_string()
    } else {
        "CLEAN".to_string()
    }
}

fn extract_path_from_finding(detail: &str) -> Option<String> {
    for token in detail.split_whitespace() {
        let trimmed = token.trim_matches(|c| c == '(' || c == ')' || c == ':' || c == ',');
        if trimmed.starts_with('/') && trimmed.len() > 2 {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn parse_findings(report_md: &str) -> Vec<ScanFinding> {
    report_md
        .lines()
        .filter(|l| l.starts_with("[FOUND]") || l.starts_with("[CHECK]"))
        .map(|line| {
            let is_found = line.starts_with("[FOUND]");
            let severity = if is_found { "FOUND" } else { "CHECK" }.to_string();
            let detail = line
                .trim_start_matches("[FOUND]")
                .trim_start_matches("[CHECK]")
                .trim()
                .to_string();
            ScanFinding {
                severity,
                extracted_path: extract_path_from_finding(&detail),
                detail,
                raw_line: line.to_string(),
            }
        })
        .collect()
}

fn parse_listeners(raw: &str) -> Vec<ListenerItem> {
    raw.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let rest = trimmed.strip_prefix("listen:")?.trim();
            let cols: Vec<&str> = rest.split_whitespace().collect();
            if cols.len() < 3 {
                return None;
            }
            let address = cols[2].to_string();
            let exposure = if address.starts_with('*') || address.starts_with("0.0.0.0") {
                "PUBLIC"
            } else {
                "LOCAL"
            };
            Some(ListenerItem {
                process: cols[0].to_string(),
                pid: cols[1].to_string(),
                address,
                exposure: exposure.to_string(),
            })
        })
        .take(35)
        .collect()
}

fn parse_outbound(raw: &str) -> Vec<OutboundItem> {
    raw.lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("outbound by process:")?.trim();
            let mut parts = rest.split_whitespace();
            let count = parts.next()?.parse::<usize>().ok()?;
            let process = parts.next()?.to_string();
            Some(OutboundItem { count, process })
        })
        .take(15)
        .collect()
}

fn extract_ai_notes(report_md: &str) -> String {
    if let Some(idx) = report_md.find("## Plain-English") {
        let after = &report_md[idx..];
        if let Some(nl) = after.find('\n') {
            return after[nl + 1..].trim().to_string();
        }
    }
    String::new()
}

pub fn get_scan_detail(root: &Path, date: &str) -> Option<ScanDetail> {
    let summary = summarize_scan(root, date)?;
    let scans_dir = root.join("scans");
    let report_markdown = fs::read_to_string(scans_dir.join(format!("{date}.report.md"))).unwrap_or_default();
    let raw_scan = fs::read_to_string(scans_dir.join(format!("{date}.txt"))).unwrap_or_default();
    let baseline_raw = fs::read_to_string(root.join("baseline.txt")).unwrap_or_default();
    let parse_src = if raw_scan.is_empty() { &baseline_raw } else { &raw_scan };

    let brew_outdated = parse_src
        .lines()
        .find_map(|l| l.split("Homebrew outdated").nth(1))
        .and_then(|s| s.split(':').nth(1))
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();

    let macos_version = parse_src
        .lines()
        .find_map(|l| l.trim().strip_prefix("macOS:"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "macOS arm64".to_string());

    let listeners = parse_listeners(parse_src);
    let outbound = parse_outbound(parse_src);

    Some(ScanDetail {
        date: summary.date,
        status: summary.status,
        found_count: summary.found_count,
        check_count: summary.check_count,
        updated_at: summary.updated_at,
        findings: parse_findings(&report_markdown),
        ai_notes: extract_ai_notes(&report_markdown),
        report_markdown,
        raw_scan,
        listeners,
        outbound,
        brew_outdated,
        macos_version,
    })
}

pub fn save_updated_report(root: &Path, date: &str, model: &str, ai_notes: &str) -> Result<ScanDetail, String> {
    let detail = get_scan_detail(root, date).ok_or_else(|| "Scan not found".to_string())?;
    let lines: Vec<String> = detail.findings.iter().map(|f| f.raw_line.clone()).collect();
    let body = if lines.is_empty() {
        format!("{date}: clean, nothing new since baseline (model: {model})\n")
    } else {
        format!(
            "# Scan {} — {} FOUND, new items:\n\n{}\n\n## Plain-English (AI via {}, advisory only)\n{}\n",
            date,
            detail.found_count,
            lines.join("\n"),
            model,
            ai_notes.trim()
        )
    };
    let rep_path = root.join("scans").join(format!("{date}.report.md"));
    fs::write(rep_path, body).map_err(|e| e.to_string())?;
    get_scan_detail(root, date).ok_or_else(|| "Failed to reload scan".to_string())
}

pub fn is_mach_o_file(path: &Path) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    matches!(
        magic,
        [0xCF, 0xFA, 0xED, 0xFE]
            | [0xCE, 0xFA, 0xED, 0xFE]
            | [0xFE, 0xED, 0xFA, 0xCF]
            | [0xCA, 0xFE, 0xBA, 0xBE]
            | [0xBE, 0xBA, 0xFE, 0xCA]
    )
}

pub fn sha256_file(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

pub fn inspect_file_path(target: &str) -> PathInspection {
    let p = Path::new(target);
    let meta = fs::metadata(p).ok();
    let exists = meta.is_some();
    let size_bytes = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let modified_at = meta
        .and_then(|m| m.modified().ok())
        .map(|t| DateTime::<Utc>::from(t).to_rfc3339())
        .unwrap_or_default();

    let signer = if exists {
        let cs = run_cmd("codesign", &["-dvv", target]);
        cs.lines()
            .find_map(|l| l.strip_prefix("Authority="))
            .map(str::to_string)
            .unwrap_or_else(|| "Unsigned / Ad-hoc".to_string())
    } else {
        "File no longer on disk".to_string()
    };

    PathInspection {
        path: target.to_string(),
        exists,
        size_bytes,
        sha256: if exists && size_bytes < 200_000_000 { sha256_file(p) } else { None },
        is_mach_o: exists && is_mach_o_file(p),
        signer,
        modified_at,
    }
}

pub fn execute_host_scan(root: &Path, rebaseline: bool) -> Result<ScanDetail, String> {
    let scans_dir = root.join("scans");
    fs::create_dir_all(&scans_dir).map_err(|e| e.to_string())?;
    let today = Local::now().format("%Y-%m-%d").to_string();
    let script = root.join("postclean_scan.sh");
    let raw_colored = run_cmd("zsh", &[script.to_str().unwrap_or("postclean_scan.sh")]);
    let clean_raw = strip_ansi_codes(&raw_colored);

    let today_txt = scans_dir.join(format!("{today}.txt"));
    fs::write(&today_txt, &clean_raw).map_err(|e| e.to_string())?;

    let base_path = root.join("baseline.txt");
    if rebaseline || !base_path.exists() {
        fs::write(&base_path, &clean_raw).map_err(|e| e.to_string())?;
    }

    let base_raw = fs::read_to_string(&base_path).unwrap_or_default();
    let new_lines = compute_delta_lines(&clean_raw, &base_raw);
    let found_cnt = new_lines.iter().filter(|l| l.starts_with("[FOUND]")).count();
    let cfg = read_config(root);
    let rep_path = scans_dir.join(format!("{today}.report.md"));

    if new_lines.is_empty() {
        let msg = format!("{today}: clean, nothing new since baseline (model: {})\n", cfg.active_model);
        fs::write(&rep_path, msg).map_err(|e| e.to_string())?;
    } else {
        let existing_ai = get_scan_detail(root, &today).map(|d| d.ai_notes).unwrap_or_default();
        let body = format!(
            "# Scan {} — {} FOUND, new items:\n\n{}\n\n## Plain-English (AI via {}, advisory only)\n{}\n",
            today,
            found_cnt,
            new_lines.join("\n"),
            cfg.active_model,
            if existing_ai.is_empty() {
                "Click 'Analyze with Local AI' to generate fresh plain-English triage.".to_string()
            } else {
                existing_ai
            }
        );
        fs::write(&rep_path, body).map_err(|e| e.to_string())?;
    }

    get_scan_detail(root, &today).ok_or_else(|| "Scan finished without detail".to_string())
}

pub fn compute_delta_lines(today_raw: &str, baseline_raw: &str) -> Vec<String> {
    let base_set: BTreeSet<&str> = baseline_raw
        .lines()
        .filter(|l| l.starts_with("[FOUND]") || l.starts_with("[CHECK]"))
        .collect();
    today_raw
        .lines()
        .filter(|l| (l.starts_with("[FOUND]") || l.starts_with("[CHECK]")) && !base_set.contains(l))
        .map(str::to_string)
        .collect()
}

pub fn approve_finding_line(root: &Path, raw_line: &str, date: &str) -> Result<ScanDetail, String> {
    let trimmed = raw_line.trim();
    if !trimmed.starts_with("[CHECK]") && !trimmed.starts_with("[FOUND]") {
        return Err("Only [CHECK] or [FOUND] lines can be added to baseline".to_string());
    }
    let base_path = root.join("baseline.txt");
    let mut base = fs::read_to_string(&base_path).unwrap_or_default();
    if !base.lines().any(|l| l.trim() == trimmed) {
        if !base.ends_with('\n') {
            base.push('\n');
        }
        base.push_str(trimmed);
        base.push('\n');
        fs::write(&base_path, &base).map_err(|e| e.to_string())?;
    }

    let scans_dir = root.join("scans");
    let txt_path = scans_dir.join(format!("{date}.txt"));
    let today_raw = fs::read_to_string(&txt_path).unwrap_or_default();
    let remaining = compute_delta_lines(&today_raw, &base);
    let found_cnt = remaining.iter().filter(|l| l.starts_with("[FOUND]")).count();
    let cfg = read_config(root);
    let rep_path = scans_dir.join(format!("{date}.report.md"));

    if remaining.is_empty() {
        fs::write(&rep_path, format!("{date}: clean, nothing new since baseline\n"))
            .map_err(|e| e.to_string())?;
    } else {
        let prev_ai = get_scan_detail(root, date).map(|d| d.ai_notes).unwrap_or_default();
        let body = format!(
            "# Scan {} — {} FOUND, new items:\n\n{}\n\n## Plain-English (AI via {}, advisory only)\n{}\n",
            date,
            found_cnt,
            remaining.join("\n"),
            cfg.active_model,
            prev_ai
        );
        fs::write(&rep_path, body).map_err(|e| e.to_string())?;
    }
    get_scan_detail(root, date).ok_or_else(|| "Updated scan missing".to_string())
}

fn strip_ansi_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_filters_baseline_items() {
        let base = "[CHECK] known item\n[ok] clean\n";
        let today = "[CHECK] known item\n[CHECK] new binary /tmp/test\n";
        let delta = compute_delta_lines(today, base);
        assert_eq!(delta, vec!["[CHECK] new binary /tmp/test".to_string()]);
    }

    #[test]
    fn strips_ansi_sequences() {
        let raw = "\u{1b}[33m[CHECK]\u{1b}[0m firewall disabled";
        assert_eq!(strip_ansi_codes(raw), "[CHECK] firewall disabled");
    }
}
