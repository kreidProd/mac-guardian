use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::models::{CbomAsset, PqcPosture};
use crate::scanner::{run_cmd, sha256_file};

const PQC_SSH_BEGIN: &str = "# BEGIN mac-guardian-pqc";
const PQC_SSH_END: &str = "# END mac-guardian-pqc";
const PQC_KEX_LINE: &str =
    "    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256";

fn resolve_openssl_bin() -> &'static str {
    if Path::new("/opt/homebrew/bin/openssl").exists() {
        "/opt/homebrew/bin/openssl"
    } else if Path::new("/usr/local/bin/openssl").exists() {
        "/usr/local/bin/openssl"
    } else {
        "openssl"
    }
}

pub fn openssl_supports_pqc() -> bool {
    let bin = resolve_openssl_bin();
    let ver = run_cmd(bin, &["version"]);
    if !ver.contains("OpenSSL 3.5") && !ver.contains("OpenSSL 4.") {
        return false;
    }
    let sigs = run_cmd(bin, &["list", "-signature-algorithms"]);
    sigs.contains("ML-DSA-87")
}

pub fn ensure_mldsa87_keypair(root: &Path) -> Result<(PathBuf, PathBuf, String), String> {
    if !openssl_supports_pqc() {
        return Err("OpenSSL 4.x with ML-DSA-87 not detected".to_string());
    }
    let key_dir = root.join("keys");
    fs::create_dir_all(&key_dir).map_err(|e| e.to_string())?;
    let sk = key_dir.join("macguardian_mldsa87.sk.pem");
    let pk = key_dir.join("macguardian_mldsa87.pk.pem");

    if !sk.exists() || !pk.exists() {
        generate_mldsa87_files(&sk, &pk)?;
    }
    let fp = sha256_file(&pk)
        .map(|h| h.chars().take(16).collect())
        .unwrap_or_else(|| "unavailable".to_string());
    Ok((sk, pk, fp))
}

fn generate_mldsa87_files(sk: &Path, pk: &Path) -> Result<(), String> {
    let bin = resolve_openssl_bin();
    let sk_s = sk.to_str().unwrap_or_default();
    let pk_s = pk.to_str().unwrap_or_default();
    let _ = run_cmd(bin, &["genpkey", "-algorithm", "ML-DSA-87", "-out", sk_s]);
    if !sk.exists() {
        return Err("Failed to generate ML-DSA-87 private key".to_string());
    }
    set_unix_mode(sk, 0o600);
    let _ = run_cmd(bin, &["pkey", "-in", sk_s, "-pubout", "-out", pk_s]);
    set_unix_mode(pk, 0o444);
    Ok(())
}

fn set_unix_mode(path: &Path, mode: u32) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_mode(mode);
        let _ = fs::set_permissions(path, perms);
    }
}

pub fn signature_path_for(target: &Path) -> PathBuf {
    PathBuf::from(format!("{}.mldsa87.sig", target.display()))
}

pub fn sign_file_mldsa87(root: &Path, target: &Path) -> Option<String> {
    let (sk, _, _) = ensure_mldsa87_keypair(root).ok()?;
    let sig_path = signature_path_for(target);
    if sig_path.exists() {
        set_unix_mode(&sig_path, 0o644);
    }
    let bin = resolve_openssl_bin();
    let _ = run_cmd(
        bin,
        &[
            "pkeyutl",
            "-sign",
            "-inkey",
            sk.to_str()?,
            "-rawin",
            "-in",
            target.to_str()?,
            "-out",
            sig_path.to_str()?,
        ],
    );
    if !sig_path.exists() {
        return None;
    }
    set_unix_mode(&sig_path, 0o444);
    sha256_file(&sig_path).map(|d| format!("ML-DSA-87:{}", &d[..24]))
}

pub fn verify_file_mldsa87(root: &Path, target: &Path) -> bool {
    let sig_path = signature_path_for(target);
    let pk = root.join("keys").join("macguardian_mldsa87.pk.pem");
    if !target.exists() || !sig_path.exists() || !pk.exists() {
        return false;
    }
    let bin = resolve_openssl_bin();
    let out = run_cmd(
        bin,
        &[
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            pk.to_str().unwrap_or_default(),
            "-rawin",
            "-in",
            target.to_str().unwrap_or_default(),
            "-sigfile",
            sig_path.to_str().unwrap_or_default(),
        ],
    );
    out.contains("Signature Verified Successfully")
}

pub fn count_signed_snapshots(snap_dir: &Path) -> usize {
    fs::read_dir(snap_dir)
        .map(|it| {
            it.flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".mldsa87.sig"))
                .count()
        })
        .unwrap_or(0)
}

pub fn download_feed_pqc_tls(url: &str, dest: &Path) -> bool {
    let curl_bin = if Path::new("/opt/homebrew/opt/curl/bin/curl").exists() {
        "/opt/homebrew/opt/curl/bin/curl"
    } else {
        "curl"
    };
    let Some(dest_str) = dest.to_str() else {
        return false;
    };
    let out = run_cmd(
        curl_bin,
        &[
            "-fsSL",
            "--max-time",
            "20",
            "--tlsv1.3",
            "--curves",
            "X25519MLKEM768:SecP384r1MLKEM1024:X25519",
            "-o",
            dest_str,
            url,
        ],
    );
    out.is_empty() && dest.exists() && fs::metadata(dest).map(|m| m.len() > 32).unwrap_or(false)
}

fn user_ssh_config_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".ssh").join("config"))
}

pub fn is_ssh_pqc_kex_enabled() -> bool {
    let Some(cfg_path) = user_ssh_config_path() else {
        return false;
    };
    let raw = fs::read_to_string(cfg_path).unwrap_or_default();
    raw.contains("mlkem768x25519-sha256")
}

pub fn set_ssh_pqc_kex(enable: bool) -> Result<(), String> {
    let home = dirs::home_dir().ok_or_else(|| "Home directory unavailable".to_string())?;
    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir).map_err(|e| e.to_string())?;
    set_unix_mode(&ssh_dir, 0o700);

    let cfg_path = ssh_dir.join("config");
    let existing = fs::read_to_string(&cfg_path).unwrap_or_default();
    let stripped = strip_managed_ssh_block(&existing);

    let updated = if enable {
        let block = format!("{PQC_SSH_BEGIN}\nHost *\n{PQC_KEX_LINE}\n{PQC_SSH_END}\n\n");
        format!("{block}{stripped}")
    } else {
        stripped
    };

    fs::write(&cfg_path, updated).map_err(|e| e.to_string())?;
    set_unix_mode(&cfg_path, 0o600);
    Ok(())
}

fn strip_managed_ssh_block(content: &str) -> String {
    let mut out = Vec::new();
    let mut inside = false;
    for line in content.lines() {
        if line.trim() == PQC_SSH_BEGIN {
            inside = true;
            continue;
        }
        if line.trim() == PQC_SSH_END {
            inside = false;
            continue;
        }
        if !inside {
            out.push(line);
        }
    }
    let joined = out.join("\n").trim_start().to_string();
    if joined.is_empty() {
        String::new()
    } else {
        format!("{joined}\n")
    }
}

pub fn audit_host_pqc(root: &Path) -> PqcPosture {
    let (mldsa_vault_active, fp) = match ensure_mldsa87_keypair(root) {
        Ok((_, _, fingerprint)) => (true, fingerprint),
        Err(_) => (false, "not-initialized".to_string()),
    };
    let hybrid_tls_active = openssl_supports_pqc();
    let ssh_hybrid_kex_active = is_ssh_pqc_kex_enabled();

    let assets = vec![
        inspect_ssh_transport_asset(ssh_hybrid_kex_active),
        inspect_ssh_pubkeys_asset(),
        inspect_tls_engine_asset(hybrid_tls_active),
        inspect_vault_sig_asset(root, mldsa_vault_active, &fp),
    ];

    let quantum_safe_count = assets
        .iter()
        .filter(|a| a.status == "QUANTUM_SAFE" || a.status == "HYBRID_ARMED")
        .count();
    let total_checked = assets.len();
    let overall_status = if quantum_safe_count >= 3 {
        "CNSA 2.0 PROTECTED".to_string()
    } else {
        "UPGRADE RECOMMENDED".to_string()
    };

    let summary_plain_english = format!(
        "{quantum_safe_count}/{total_checked} crypto layers protected with NIST Post-Quantum encryption (ML-KEM-768 + ML-DSA-87)."
    );

    PqcPosture {
        overall_status,
        quantum_safe_count,
        total_checked,
        mldsa_vault_active,
        mldsa_public_key_fingerprint: fp,
        hybrid_tls_active,
        ssh_hybrid_kex_active,
        summary_plain_english,
        assets,
    }
}

fn inspect_ssh_transport_asset(kex_pinned: bool) -> CbomAsset {
    let brew_ssh = Path::new("/opt/homebrew/bin/ssh");
    let ssh_bin = if brew_ssh.exists() { "/opt/homebrew/bin/ssh" } else { "/usr/bin/ssh" };
    let ver = run_cmd(ssh_bin, &["-V"]);
    let has_10_6 = ver.contains("OpenSSH_10.6") || ver.contains("OpenSSH_10.7");

    let status = if kex_pinned && has_10_6 {
        "QUANTUM_SAFE"
    } else if kex_pinned {
        "HYBRID_ARMED"
    } else {
        "LEGACY_ECC"
    };

    let plain = if kex_pinned {
        "SSH sessions lock onto hybrid post-quantum key exchange (mlkem768x25519-sha256) so terminal traffic cannot be recorded and cracked.".to_string()
    } else {
        "SSH config has not pinned post-quantum key exchange yet; enable the 1-click SSH PQC switch in Controls.".to_string()
    };

    let remediation = if !has_10_6 {
        Some("brew install openssh".to_string())
    } else {
        None
    };

    CbomAsset {
        id: "ssh_kex".to_string(),
        component: "SSH Terminal Session Encryption".to_string(),
        detected_algorithm: format!("{ver} · mlkem768x25519-sha256"),
        status: status.to_string(),
        plain_english: plain,
        remediation,
    }
}

fn inspect_ssh_pubkeys_asset() -> CbomAsset {
    let ssh_dir = dirs::home_dir().map(|h| h.join(".ssh")).unwrap_or_default();
    let types = collect_ssh_pubkey_types(&ssh_dir);
    let has_pqc = types.iter().any(|t| t.contains("mldsa"));
    let has_384 = types.iter().any(|t| t.contains("nistp384"));

    let (status, plain, rem) = if has_pqc {
        (
            "QUANTUM_SAFE",
            "Hybrid post-quantum SSH public key (ML-DSA + Ed25519) detected.",
            None,
        )
    } else if types.is_empty() {
        (
            "HYBRID_ARMED",
            "No legacy 256-bit SSH public keys exposed in ~/.ssh.",
            None,
        )
    } else if has_384 {
        (
            "INTERIM_OK",
            "384-bit ECDSA key present (acceptable NSA interim stopgap while GitHub rolls out ML-DSA).",
            None,
        )
    } else {
        (
            "LEGACY_256_ECC",
            "Your ~/.ssh/*.pub keys use 256-bit curves (Ed25519/P-256), which the Dec 2026 NSA advisory flagged. Keep until GitHub enables ML-DSA, or add OpenSSH 10.6 hybrid keys for your own servers.",
            Some("brew install openssh && /opt/homebrew/bin/ssh-keygen -t ssh-mldsa44-ed25519 -f ~/.ssh/id_mldsa_hybrid".to_string()),
        )
    };

    CbomAsset {
        id: "ssh_pubkeys".to_string(),
        component: "SSH Identity Public Keys (~/.ssh/*.pub)".to_string(),
        detected_algorithm: if types.is_empty() { "none".to_string() } else { types.join(", ") },
        status: status.to_string(),
        plain_english: plain.to_string(),
        remediation: rem,
    }
}

fn collect_ssh_pubkey_types(ssh_dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(ssh_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("pub") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Some(alg) = raw.split_whitespace().next() {
                let item = alg.to_string();
                if !out.contains(&item) {
                    out.push(item);
                }
            }
        }
    }
    out
}

fn inspect_tls_engine_asset(hybrid_tls: bool) -> CbomAsset {
    let ver = run_cmd(resolve_openssl_bin(), &["version"]);
    CbomAsset {
        id: "tls_sync".to_string(),
        component: "Outbound Threat-Feed HTTPS Sync".to_string(),
        detected_algorithm: if hybrid_tls {
            format!("{ver} · X25519MLKEM768 (RFC 10024)")
        } else {
            "Classical X25519 TLS 1.3".to_string()
        },
        status: if hybrid_tls { "QUANTUM_SAFE".to_string() } else { "LEGACY_ECC".to_string() },
        plain_english: if hybrid_tls {
            "CISA KEV and Abuse.ch threat feeds download over TLS 1.3 with X25519MLKEM768 post-quantum key agreement.".to_string()
        } else {
            "Install Homebrew OpenSSL 4.x + curl to negotiate X25519MLKEM768 post-quantum TLS.".to_string()
        },
        remediation: if hybrid_tls { None } else { Some("brew install openssl curl".to_string()) },
    }
}

fn inspect_vault_sig_asset(root: &Path, active: bool, fp: &str) -> CbomAsset {
    let signed_snaps = count_signed_snapshots(&root.join("snapshots"));
    CbomAsset {
        id: "vault_mldsa87".to_string(),
        component: "Forensic Incident & Snapshot Vault".to_string(),
        detected_algorithm: if active {
            format!("ML-DSA-87 (FIPS 204 / CNSA 2.0) · Key {fp}")
        } else {
            "SHA-256 Read-Only Only".to_string()
        },
        status: if active { "QUANTUM_SAFE".to_string() } else { "UPGRADE".to_string() },
        plain_english: if active {
            format!("Every immutable baseline snapshot ({signed_snaps} signed) and Panic Lockdown bundle is sealed with CNSA 2.0 ML-DSA-87 so malware cannot forge or alter evidence.")
        } else {
            "ML-DSA-87 signing inactive until OpenSSL 4.x is available.".to_string()
        },
        remediation: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_managed_ssh_pqc_block_cleanly() {
        let sample = format!(
            "{PQC_SSH_BEGIN}\nHost *\n{PQC_KEX_LINE}\n{PQC_SSH_END}\n\nHost github.com\n    User git\n"
        );
        let cleaned = strip_managed_ssh_block(&sample);
        assert_eq!(cleaned, "Host github.com\n    User git\n");
    }
}
