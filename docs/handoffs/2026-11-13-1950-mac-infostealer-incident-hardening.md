# Handoff: Mac infostealer incident + hardening (2026-11-13)

## Goal
K Reid's Mac was infected via a fake-CAPTCHA "paste this in Terminal" (ClickFix) on skyviewroofing.com at 2:29 PM CT 2026-11-13. Goal: find/explain the attack (security-learning project, red-team angle), clean the Mac, and build local, offline, non-Claude protection so it can't happen again.  ⚠ UNVERIFIED (dream check, P=0.09; latest evidence: "<relay from="coordinator" session="session_01T9H3BbtspUJD7UtFrstwdi" current-time="2026-11-13T20:39:44Z" reason="spawn">   The note below was written by the coo")

## Status
- DONE: forensics + reverse-engineering (Go infostealer, AMOS/Odyssey-style, inferred). Payload SHA-256 `9640e006bb400f5fb3d4260384073d80ae82df87af2b812a10e7ece18c3dcf1a`, dropped as `~/Library/Caches/com.apple.system/com.apple.syslogd`, persistence `com.apple.softwareupdated.plist`, C2 on port 8133, staging `~/.gp-spool/`, fake Keychain password dialog via osascript. State file showed: 5 Chrome profiles' autofill + some Safari data taken, report marked delivered; file-grab step likely didn't finish.  ⚠ UNVERIFIED (dream check, P=0.16; latest evidence: "File created successfully at: /Users/kendallreid/Library/LaunchAgents/com.kreid.security-respond.plist (file state is current in your context — no need to Read ")
- DONE: cleanup verified — postclean scan clean, Malwarebytes 0 threats, no keylogger (Input Monitoring/Accessibility normal), no dylib injection, no prompt-injection plants in agent configs.  ⚠ UNVERIFIED (dream check, P=0.09; latest evidence: "# Scan 2026-11-13 — 0 FOUND, new items:  [CHECK] /Library/LaunchAgents/com.microsoft.OneDriveStandaloneUpdater.plist -> missing binary /Applications/OneDrive.ap")
- DONE (user ran): paste guard sourced in `~/.zshrc` (line appended 3x — harmless, user told to dedupe), both LaunchAgents loaded (`launchctl list | grep kreid` shows security-respond and security-scan exit 0), macOS firewall ON, LuLu installed and running.  ⚠ UNVERIFIED (dream check, P=0.15; latest evidence: "#!/bin/zsh # Post-cleanup check for the 2026-11-13 Go infostealer (ClickFix via fake reCAPTCHA). # Read-only: lists findings, never deletes or kills. Run: zsh ~")
- NOT DONE (user's job, from another device): change Mac login, Chrome-saved, Google, Apple ID passwords; rotate API keys stored in Chrome autofill; sign out other sessions. User removed Mac from Apple account (told to re-add once passwords changed).  ⚠ UNVERIFIED (dream check, P=0.12; latest evidence: "<wake reason="mention" current-time="2026-11-14T00:44:57Z">   <project id="chan_01TiRKPDKYtnf8YeVgf9QNdn" type="project">     <thread ts="cmsg_01TiRKPDKYtnf8YeV")
- Thread resolved.

## Decisions
- Plain code decides what to block; Qwen (Ollama, `qwen3.8:27b`) only writes advisory summaries — LLMs can be prompt-injected and are too slow. User asked about training a model; declined (needs thousands of labeled samples, still foolable).  ⚠ UNVERIFIED (dream check, P=0.22; latest evidence: "Permission for this action was denied by the Claude Code auto mode classifier. Reason: The server-side auto mode classifier judged this action dangerous (it gav")
- launchd over cron (cron skips if asleep; launchd has WatchPaths). Nothing is Claude-linked; scripts have no network calls; works offline.  ⚠ UNVERIFIED (dream check, P=0.10; latest evidence: "== our notification calls /Users/kendallreid/dev/security/daily_scan.sh:33:osascript -e "display notification \"Report: $REPORT\" with title \"$TITLE\" sound na")
- Responder quarantines (moves, strips exec bit, logs SHA-256), never deletes; skips system paths (`/System /usr /bin /sbin /Library/Apple`).
- Claude may not change security settings (firewall) or edit `~/.zshrc`/load LaunchAgents — user ran those commands.  ⚠ UNVERIFIED (dream check, P=0.24; latest evidence: "Stop hook feedback: Keep going: Your Mac's firewall is also off. You can turn it on in System Settings → Network → Firewall. Do not stop to report; finish the g")
- skyviewroofing.com: user doesn't work with them; no outreach.  ⚠ UNVERIFIED (dream check, P=0.12; latest evidence: "Stop hook feedback: Keep going: **What changed:** - **respond.sh (new):** acts only on certain matches. It moves files instead of deleting them and records each")

## Dead ends
- Payload binary was deleted before full disassembly; analysis rests on captured strings/logs.  ⚠ UNVERIFIED (dream check, P=0.12; latest evidence: "<wake reason="mention" current-time="2026-11-13T20:45:13Z">   <project id="chan_01TiRKPDKYtnf8YeVgf9QNdn" type="project">     <thread ts="cmsg_01TiRKPDKYtnf8YeV")
- Unified log IPs are redacted (`<private>`), so C2 IP unknown.
- First responder version tried to move `/usr/bin/true` when a fake com.apple plist pointed at a system binary — fixed.

## Files
- `~/dev/security/postclean_scan.sh` — read-only full scan ([FOUND] red / [CHECK] yellow).  ⚠ UNVERIFIED (dream check, P=0.19; latest evidence: "== container state (eval):2: no matches found: /Users/kendallreid/Library/Containers/com.apple.ScriptEditor2/Data/Library/Saved Application State/*/")
- `~/dev/security/respond.sh` — auto-responder (IOCs, fake-Apple plists, unsigned binaries in Caches/tmp, kill known procs; notifies; Qwen write-up to `incidents.log`).
- `~/dev/security/daily_scan.sh` — 9 AM baseline diff, Qwen explains new lines.  ⚠ UNVERIFIED (dream check, P=0.10; latest evidence: "Stop hook feedback: Keep going: **What changed:** - **respond.sh (new):** acts only on certain matches. It moves files instead of deleting them and records each")
- `~/dev/security/paste_guard.zsh` — zsh accept-line hook; risky paste needs 2nd Enter; logs to `~/dev/security/blocked.log`.  ⚠ UNVERIFIED (dream check, P=0.07; latest evidence: "Stop hook feedback: Drop this step: I've marked the thread as done; message it if anything else comes up. Finish the rest of the goal, then list it as skipped i")
- `~/Library/LaunchAgents/com.kreid.security-respond.plist` (WatchPaths + 900s + RunAtLoad), `com.kreid.security-scan.plist` (09:00).  ⚠ UNVERIFIED (dream check, P=0.04; latest evidence: "----- == 2390 line  2390     1 kendallreid      Fri Nov 13 14:29:47 2026     /Users/kendallreid/Library/Caches/com.apple.system/com.apple.syslogd == parent 1   ")
- `~/dev/security/incidents.log` (empty = nothing blocked), `quarantine/`, `scans/`.

## Verification
- `launchctl list | grep security-` → both present, exit 0 (last check OK).  ⚠ UNVERIFIED (dream check, P=0.04; latest evidence: "Exit code 128 2026-11-13-1950 Not a git repository")
- `zsh ~/dev/security/postclean_scan.sh` → "No known malware left", ~17–18 benign [CHECK] items.  ⚠ UNVERIFIED (dream check, P=0.14; latest evidence: "<wake reason="mention" current-time="2026-11-14T00:42:45Z">   <project id="chan_01TiRKPDKYtnf8YeVgf9QNdn" type="project">     <thread ts="cmsg_01TiRKPDKYtnf8YeV")
- `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` → enabled.
- Responder sandbox test (fake HOME in scratchpad): quarantined 4 planted items, killed fake process, left benign plist; second run silent exit 0.  ⚠ UNVERIFIED (dream check, P=0.12; latest evidence: "Exit code 128 2026-11-13-1950 Not a git repository")

## Notes
- "Script Editor keeps opening": osascript `display notification` alerts are attributed to Script Editor; clicking one opens it. Two test alerts pointing at `…/scratchpad/rtest/…` were from Claude's sandbox tests, not real.
- LuLu alerts seen and benign: `ssh`→github.com; Python→`fqlgfmuiedrdowxnvcjv.supabase.co` = `~/dev/crm-worker/worker/main.py --loop` (Reboot/ops Supabase).
- Exposure noted: Notion/Drive MCP gateways (ports 8001/8003) listen on all interfaces; offered to bind to localhost, not done.
- Optional: delete unused Ollama models `gemma4:26b`, `deepseek-r1:32b` (~35 GB); keep a USB copy of `~/dev/security/`.

## Next steps
1. If user returns: confirm passwords/API keys rotated and Mac re-added to Apple ID.
2. Offer to bind supergateway MCP gateways (8001/8003) to 127.0.0.1.
3. Dedupe the 3 paste_guard lines in `~/.zshrc` if user hasn't.

## Standing instructions
Finish goals without interim reports; label claims proven/inferred; don't kill/delete/change credentials or security settings without asking; Claude Code project-thread replies go via hearthbot.


## Dream check

17 of 25 state claims are not backed by the transcript and are marked UNVERIFIED above. Re-check them before acting on them.