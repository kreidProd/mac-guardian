use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::models::{LaunchAgentItem, SystemControl};
use crate::pqc::{is_ssh_pqc_kex_enabled, set_ssh_pqc_kex};
use crate::scanner::run_cmd;

const AUDIT_PLIST_LABEL: &str = "com.kreid.macguardian.audit";
const PASTE_GUARD_MARKER: &str = "# mac-guardian-paste-guard";

fn user_launch_agents_dir() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join("Library").join("LaunchAgents"))
}

fn loaded_launchctl_labels() -> BTreeSet<String> {
    let out = run_cmd("launchctl", &["list"]);
    out.lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().nth(2))
        .map(str::to_string)
        .collect()
}

fn check_socketfilterfw_cli() -> bool {
    if std::env::var("GEMINI_WORKSPACE_DIR").is_ok() {
        return false;
    }
    let fw = run_cmd(
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        &["--getglobalstate"],
    );
    let lower = fw.to_lowercase();
    lower.contains("enabled") || fw.contains("State = 1") || fw.contains("State = 2")
}

fn check_spfirewall_profile() -> bool {
    let sp = run_cmd("system_profiler", &["SPFirewallDataType"]);
    let lower = sp.to_lowercase();
    lower.contains("limit incoming") || lower.contains("block all incoming")
}

pub fn read_network_filters_active() -> bool {
    if std::env::var("GEMINI_WORKSPACE_DIR").is_ok() {
        return false;
    }
    let sys_ext = run_cmd("systemextensionsctl", &["list"]);
    let nc_list = run_cmd("scutil", &["--nc", "list"]);
    sys_ext.contains("[activated enabled]") || nc_list.contains("(Connected)")
}

pub fn read_firewall_enabled() -> bool {
    if check_socketfilterfw_cli() || check_spfirewall_profile() || read_network_filters_active() {
        return true;
    }
    let alf = run_cmd(
        "defaults",
        &["read", "/Library/Preferences/com.apple.alf", "globalstate"],
    );
    let trimmed = alf.trim();
    trimmed == "1" || trimmed == "2"
}

fn format_firewall_status(fw_on: bool, filters_on: bool) -> String {
    if fw_on && filters_on {
        "ACTIVE · FILTERS ON".to_string()
    } else if fw_on {
        "ACTIVE".to_string()
    } else {
        "DISABLED".to_string()
    }
}

fn check_scheduled_audit_active(loaded: &BTreeSet<String>) -> bool {
    let auto_plist = user_launch_agents_dir()
        .map(|d| d.join(format!("{AUDIT_PLIST_LABEL}.plist")))
        .unwrap_or_default();
    let legacy_loaded = loaded
        .iter()
        .any(|l| l.contains("security") || l.contains("postclean") || l.contains("macguardian"));
    auto_plist.exists() || legacy_loaded
}

fn check_paste_guard_active() -> bool {
    let zshrc = dirs::home_dir().map(|h| h.join(".zshrc")).unwrap_or_default();
    let zshrc_txt = fs::read_to_string(&zshrc).unwrap_or_default();
    zshrc_txt.contains("paste_guard.zsh")
}

pub fn list_system_controls(root: &Path) -> Vec<SystemControl> {
    let loaded = loaded_launchctl_labels();
    let fw_on = read_firewall_enabled();
    let filters_on = read_network_filters_active();
    let sip_on = run_cmd("csrutil", &["status"]).to_lowercase().contains("enabled");
    let gk_raw = run_cmd("spctl", &["--status"]);
    let gk_on = gk_raw.to_lowercase().contains("enabled") || gk_raw.is_empty();
    let auto_on = check_scheduled_audit_active(&loaded);
    let paste_on = check_paste_guard_active();
    let ssh_pqc_on = is_ssh_pqc_kex_enabled();

    vec![
        SystemControl {
            id: "scheduled_audit".to_string(),
            label: "Scheduled Background Audit".to_string(),
            category: "Automation".to_string(),
            enabled: auto_on,
            status_text: if auto_on { "ACTIVE (DAILY)".to_string() } else { "PAUSED".to_string() },
            can_toggle: true,
            action_kind: "toggle".to_string(),
            description: "Runs deterministic host audit + local Ollama diff triage automatically via launchd.".to_string(),
            fix_command: None,
        },
        SystemControl {
            id: "paste_guard".to_string(),
            label: "ClickFix Terminal Paste Guard".to_string(),
            category: "Defense".to_string(),
            enabled: paste_on,
            status_text: if paste_on { "ARMED".to_string() } else { "OFF".to_string() },
            can_toggle: root.join("paste_guard.zsh").exists(),
            action_kind: "toggle".to_string(),
            description: "Blocks obfuscated curl|sh and base64 clipboard payloads pasted into interactive zsh.".to_string(),
            fix_command: None,
        },
        SystemControl {
            id: "pqc_ssh_kex".to_string(),
            label: "Post-Quantum SSH Encryption (ML-KEM-768)".to_string(),
            category: "Crypto · CNSA 2.0".to_string(),
            enabled: ssh_pqc_on,
            status_text: if ssh_pqc_on { "ML-KEM ARMED".to_string() } else { "LEGACY ECC".to_string() },
            can_toggle: true,
            action_kind: "toggle".to_string(),
            description: "Locks ~/.ssh/config onto NIST FIPS 203 hybrid post-quantum key exchange (mlkem768x25519-sha256) per the Dec 2026 NSA advisory.".to_string(),
            fix_command: Some("brew install openssh".to_string()),
        },
        SystemControl {
            id: "firewall".to_string(),
            label: "macOS Application Firewall & Filters".to_string(),
            category: "Network".to_string(),
            enabled: fw_on,
            status_text: format_firewall_status(fw_on, filters_on),
            can_toggle: true,
            action_kind: "open_settings".to_string(),
            description: "Enforces macOS Application Firewall and Network Extension filter rules against unauthorized LAN traffic.".to_string(),
            fix_command: Some("sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on --setstealthmode on".to_string()),
        },
        SystemControl {
            id: "gatekeeper".to_string(),
            label: "Gatekeeper Notarization Check".to_string(),
            category: "Platform".to_string(),
            enabled: gk_on,
            status_text: if gk_on { "ENABLED".to_string() } else { "DISABLED".to_string() },
            can_toggle: true,
            action_kind: "open_settings".to_string(),
            description: "Verifies Apple Developer ID and notarization before executing downloaded apps.".to_string(),
            fix_command: Some("sudo spctl --master-enable".to_string()),
        },
        SystemControl {
            id: "sip".to_string(),
            label: "System Integrity Protection (SIP)".to_string(),
            category: "Kernel".to_string(),
            enabled: sip_on,
            status_text: if sip_on { "ENABLED".to_string() } else { "REVIEW".to_string() },
            can_toggle: false,
            action_kind: "readonly".to_string(),
            description: "Hardware-rooted Mandatory Access Control locking /System, /usr, and kernel extensions.".to_string(),
            fix_command: None,
        },
    ]
}

pub fn toggle_control(root: &Path, control_id: &str, enable: bool) -> Result<Vec<SystemControl>, String> {
    match control_id {
        "scheduled_audit" => toggle_scheduled_audit(root, enable)?,
        "paste_guard" => toggle_paste_guard(root, enable)?,
        "pqc_ssh_kex" => set_ssh_pqc_kex(enable)?,
        "firewall" => {
            let _ = run_cmd("open", &["x-apple.systempreferences:com.apple.Network-Settings.extension"]);
        }
        "gatekeeper" => {
            let _ = run_cmd("open", &["x-apple.systempreferences:com.apple.preference.security"]);
        }
        _ => return Err(format!("Control '{control_id}' is hardware/recovery managed")),
    }
    Ok(list_system_controls(root))
}

fn toggle_scheduled_audit(root: &Path, enable: bool) -> Result<(), String> {
    let dir = user_launch_agents_dir().ok_or_else(|| "Missing ~/Library/LaunchAgents".to_string())?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let plist_path = dir.join(format!("{AUDIT_PLIST_LABEL}.plist"));

    if enable {
        write_and_load_audit_plist(root, &plist_path)?;
    } else if plist_path.exists() {
        if let Some(s) = plist_path.to_str() {
            let _ = run_cmd("launchctl", &["unload", s]);
        }
        let _ = fs::remove_file(&plist_path);
    }
    Ok(())
}

fn write_and_load_audit_plist(root: &Path, plist_path: &Path) -> Result<(), String> {
    let script = root.join("daily_scan.sh");
    let log = root.join("scans").join("launchd.log");
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/zsh</string>
    <string>{script}</string>
  </array>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key>
    <integer>8</integer>
    <key>Minute</key>
    <integer>15</integer>
  </dict>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
  <key>ProcessType</key>
  <string>Background</string>
</dict>
</plist>
"#,
        label = AUDIT_PLIST_LABEL,
        script = script.display(),
        log = log.display()
    );
    fs::write(plist_path, xml).map_err(|e| e.to_string())?;
    if let Some(s) = plist_path.to_str() {
        let _ = run_cmd("launchctl", &["load", "-w", s]);
    }
    Ok(())
}

fn toggle_paste_guard(root: &Path, enable: bool) -> Result<(), String> {
    let zshrc = dirs::home_dir()
        .map(|h| h.join(".zshrc"))
        .ok_or_else(|| "Home directory unavailable".to_string())?;
    let existing = fs::read_to_string(&zshrc).unwrap_or_default();
    let guard_path = root.join("paste_guard.zsh");
    let snippet = format!("source \"{}\" {}", guard_path.display(), PASTE_GUARD_MARKER);

    if enable && !existing.contains("paste_guard.zsh") {
        let sep = if existing.is_empty() || existing.ends_with('\n') { "" } else { "\n" };
        fs::write(&zshrc, format!("{existing}{sep}{snippet}\n")).map_err(|e| e.to_string())?;
    } else if !enable {
        let filtered: Vec<&str> = existing
            .lines()
            .filter(|l| !l.contains("paste_guard.zsh") && !l.contains(PASTE_GUARD_MARKER))
            .collect();
        fs::write(&zshrc, format!("{}\n", filtered.join("\n"))).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn list_launch_agents() -> Vec<LaunchAgentItem> {
    let loaded = loaded_launchctl_labels();
    let mut items = Vec::new();
    let mut dirs_to_scan: Vec<(PathBuf, &str, bool)> = vec![
        (PathBuf::from("/Library/LaunchAgents"), "system-agent", false),
        (PathBuf::from("/Library/LaunchDaemons"), "system-daemon", false),
    ];
    if let Some(user_dir) = user_launch_agents_dir() {
        dirs_to_scan.insert(0, (user_dir, "user-agent", true));
    }

    for (dir, scope, can_toggle) in dirs_to_scan {
        collect_dir_plists(&dir, scope, can_toggle, &loaded, &mut items);
    }
    items
}

fn collect_dir_plists(
    dir: &Path,
    scope: &str,
    can_toggle: bool,
    loaded: &BTreeSet<String>,
    items: &mut Vec<LaunchAgentItem>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("plist") {
            items.push(inspect_plist(&p, scope, can_toggle, loaded));
        }
    }
}

fn inspect_plist(path: &Path, scope: &str, can_toggle: bool, loaded: &BTreeSet<String>) -> LaunchAgentItem {
    let path_str = path.to_str().unwrap_or_default();
    let label_raw = run_cmd("plutil", &["-extract", "Label", "raw", "-o", "-", path_str]);
    let label = if label_raw.is_empty() || label_raw.contains("Could not extract") {
        path.file_stem().and_then(|s| s.to_str()).unwrap_or("unknown").to_string()
    } else {
        label_raw
    };
    let program_path = extract_plist_program(path_str);
    let (signer, unsigned) = resolve_binary_signer(&program_path);
    LaunchAgentItem {
        loaded: loaded.contains(&label),
        label,
        plist_path: path.display().to_string(),
        program_path,
        signer,
        scope: scope.to_string(),
        unsigned,
        can_toggle,
    }
}

fn extract_plist_program(path_str: &str) -> String {
    let prog1 = run_cmd("plutil", &["-extract", "Program", "raw", "-o", "-", path_str]);
    if !prog1.is_empty() && !prog1.contains("Could not extract") {
        return prog1;
    }
    let prog2 = run_cmd("plutil", &["-extract", "ProgramArguments.0", "raw", "-o", "-", path_str]);
    if prog2.contains("Could not extract") {
        String::new()
    } else {
        prog2
    }
}

pub fn resolve_binary_signer(program_path: &str) -> (String, bool) {
    if program_path.is_empty() {
        return ("BundleProgram".to_string(), false);
    }
    if !Path::new(program_path).exists() {
        return ("Missing Binary".to_string(), true);
    }
    let cs = run_cmd("codesign", &["-dvv", program_path]);
    if let Some(auth) = cs.lines().find_map(|l| l.strip_prefix("Authority=")) {
        (auth.to_string(), false)
    } else {
        ("UNSIGNED / Ad-hoc".to_string(), true)
    }
}

pub fn toggle_user_launch_agent(plist_path: &str, enable: bool) -> Result<Vec<LaunchAgentItem>, String> {
    let user_dir = user_launch_agents_dir().ok_or_else(|| "Missing user LaunchAgents dir".to_string())?;
    let target = PathBuf::from(plist_path);
    if !target.starts_with(&user_dir) {
        return Err("Only user ~/Library/LaunchAgents items can be toggled without root".to_string());
    }
    if !target.exists() {
        return Err("Plist file not found".to_string());
    }
    let subcmd = if enable { "load" } else { "unload" };
    let _ = run_cmd("launchctl", &[subcmd, plist_path]);
    Ok(list_launch_agents())
}

pub fn reveal_in_finder(target_path: &str) -> Result<(), String> {
    if !Path::new(target_path).exists() {
        return Err("Path no longer exists on disk".to_string());
    }
    let _ = run_cmd("open", &["-R", target_path]);
    Ok(())
}

pub fn upgrade_homebrew(package: Option<&str>) -> Result<String, String> {
    let out = match package {
        Some(pkg) if !pkg.trim().is_empty() => run_cmd("brew", &["upgrade", pkg.trim()]),
        _ => run_cmd("brew", &["upgrade"]),
    };
    Ok(out)
}
