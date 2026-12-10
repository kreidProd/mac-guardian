# Mac Guardian (`MacGuardian.app`)

Native **Apple Silicon Rust + Tauri v2** cybersecurity command center, ground-truth threat dataset engine, zero-trust network auditor, offline Ollama copilot, and 1-click emergency lockdown app for macOS.

## Core Capabilities

1. **Ground-Truth Threat Datasets (Online Sync + 100% Offline Cache)**
   - [CISA Known Exploited Vulnerabilities (KEV) Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (`datasets/cisa_kev.json`) for real-world exploited CVEs.
   - [Abuse.ch Feodo Tracker Botnet C2 Blocklist](https://feodotracker.abuse.ch/blocklist/) (`datasets/feodo_c2_ips.json`) for active command-and-control IP attribution.
   - [OSV.dev / OSV-Scanner](https://osv.dev/) (`datasets/osv_last_scan.json`) for Rust, Node.js, Python, and Go lockfile vulnerability checks.
   - [MITRE ATT&CK macOS](https://attack.mitre.org/matrices/enterprise/macos/) & [MITRE ATT&CK Linux](https://attack.mitre.org/matrices/enterprise/linux/) behavioral Indicators of Attack (`datasets/baseline_rules.json`).

2. **Enterprise Defense Architecture Applied Locally**
   - **Behavioral IOAs & Containment** ([CrowdStrike IOA Model](https://www.crowdstrike.com/en-us/cybersecurity-101/threat-intelligence/indicators-of-attack-ioa/)): Monitors process-tree lineage, ClickFix stagers, and unsigned Mach-O binaries with 1-click host containment.
   - **Never Trust, Always Verify** ([Palo Alto Networks Zero Trust](https://www.paloaltonetworks.com/cyberpedia/what-is-a-zero-trust-architecture)): Maps every open TCP listener and WAN socket directly to PID, parent PID, and Apple/Developer ID code signature.
   - **Zero Attack Surface & Loopback Isolation** ([Cloudflare ZTNA](https://www.cloudflare.com/learning/access-management/what-is-ztna/) & [Zscaler Zero Trust Exchange](https://www.zscaler.com/resources/security-terms-glossary/what-is-zero-trust-exchange)): Flags wildcard `*:port` LAN exposure while verifying local AI services (`localhost:11434`) stay strictly loopback-bound.
   - **Immutable Cryptographic Snapshots** ([Rubrik Immutable Recovery](https://www.rubrik.com/content/dam/rubrik/en/resources/white-paper/rwp-recovering-fast-from-ransomware-attacks.pdf)): Seals read-only `0444` baseline snapshots (`snapshots/`) and forensic incident vaults (`incidents/`).
   - **Mandatory Access Control & Linux/Container Hygiene** ([Red Hat SELinux](https://www.redhat.com/en/topics/linux/what-is-selinux) & [OpenSCAP](https://static.open-scap.org/ssg-guides/ssg-cs9-guide-cis.html)): Audits macOS SIP/Gatekeeper alongside Colima, Lima, and Docker Linux VM sockets.
   - **0–100 Posture Score, Smart Firewall & Quarantine** ([Norton Smart Firewall](https://us.norton.com/feature/firewall) & [McAfee Real-Time Protection](https://www.mcafee.com/support/s/article/000002088?language=en_US)): Live readiness score, interactive LaunchAgent/protection switches, and `chmod 000` binary quarantine.

3. **Red Panic Button — Emergency Lockdown, Passive Router Trace & Offline Reverse-Engineering**
   - Seals volatile kernel sockets (`lsof`), routing tables (`netstat -rn`), router ARP MAC (`arp -an`), and process trees (`ps`) into an immutable vault **before** cutting Wi-Fi (`networksetup -setairportpower en0 off`).
   - Reconstructs `Process -> Local Interface -> Router Gateway (IP + MAC) -> Remote Endpoint` **100% passively** (zero active packets sent to remote hosts).
   - Uses local offline Ollama (`qwen3.8:27b` / `qwen2.5-coder:32b` / `gemma3:12b`) to recreate the vector and generate permanent immunization rules.

## Install to `/Applications` & Pin to macOS Dock

```bash
cd ~/dev/mac-guardian
./scripts/install_mac.sh
```

## CLI Commands (`mac-guardian-cli`)

```bash
# Standard daily delta scan
./src-tauri/target/release/mac-guardian-cli

# Safe forensic sweep & passive router hop trace (keeps Wi-Fi ON)
./src-tauri/target/release/mac-guardian-cli --panic-drill

# Full emergency containment (seals forensics + cuts Wi-Fi)
./src-tauri/target/release/mac-guardian-cli --panic-contain

# Lockfile vulnerability audit via OSV-Scanner
./src-tauri/target/release/mac-guardian-cli --osv

# Seal a read-only Rubrik-style immutable baseline snapshot
./src-tauri/target/release/mac-guardian-cli --snapshot
```
