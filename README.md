# Mac Guardian — Offline Cybersecurity SOC & Local Ollama Console

Mac Guardian is a 100% offline-capable macOS security auditor, update monitor, and local Ollama model command center built with **Next.js 15 (App Router + Node.js Route Handlers)** and deterministic `zsh` host scanners.

## Architecture

1. **Deterministic Host Scanner (`postclean_scan.sh` + `daily_scan.sh`)**
   - Audits persistence locations (`LaunchAgents`, `LaunchDaemons`), unsigned binaries, recent Mach-O drops, login items, shell startup files, listening TCP ports, outbound sockets, browser extensions, SIP, Gatekeeper, Application Firewall, FileVault, SSH key permissions, and Homebrew/macOS update status.
   - Diffs findings against `baseline.txt` and pipes only new `[FOUND]` / `[CHECK]` deltas into your active local Ollama model (`models.json`).
   - Backward-compatible symlink maintained at `~/dev/security -> ~/dev/mac-guardian` so existing `launchd` jobs continue seamlessly.

2. **Air-Gapped Node.js Backend (`src/lib/scans.ts` + `src/app/api/*`)**
   - Reads historical scan logs (`scans/*.txt`, `scans/*.report.md`), parses posture and listening sockets, discovers disk-cached Ollama manifests (`~/.ollama/models/manifests`), and persists your active model + team role slots (`security`, `code`, `fast`) to `models.json`.

3. **Offline SOC & Model Command UI (`http://localhost:4321`)**
   - **SOC Audit Feed:** Inspects all historical scans (`2026-11-13` onward), posture badges, baseline deltas, active TCP listeners, and local AI advisories.
   - **Offline Model Switcher:** Switches `daily_scan.sh` and console models across Qwen, Gemma, DeepSeek, or Llama, assigns team role slots, and includes a built-in zero-internet capability & RAM guide for 48 GB Apple Silicon.
   - **Offline Console:** Zero-cost local chat for security triage and hardening scripts (with 1-click scan log attachment).
   - **Model Recon Radar:** Checklist + copyable `ollama pull` commands for staying ahead when back online (paired with your monthly 1st-of-month automated model research job).

## Quick Start (100% Offline)

```zsh
cd ~/dev/mac-guardian
./start_guardian.sh
```

Then open `http://localhost:4321` in your browser.

## CLI Commands

- **Run a manual scan now:** `zsh ~/dev/mac-guardian/daily_scan.sh`
- **Re-baseline after verifying legitimate app updates:** `zsh ~/dev/mac-guardian/daily_scan.sh --rebaseline`
