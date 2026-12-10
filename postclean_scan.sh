#!/bin/zsh
# Mac Guardian — Deterministic macOS Security & Update Scanner
# Read-only: lists findings, never deletes or kills. Run: zsh ~/dev/mac-guardian/postclean_scan.sh
setopt null_glob
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
RED=$'\e[31m'; GRN=$'\e[32m'; YEL=$'\e[33m'; OFF=$'\e[0m'
hits=0; warns=0
bad()  { print -r -- "${RED}[FOUND]${OFF} $*"; ((hits++)); }
warn() { print -r -- "${YEL}[CHECK]${OFF} $*"; ((warns++)); }
ok()   { print -r -- "${GRN}[ok]${OFF} $*"; }
hdr()  { print -- "\n== $* =="; }
T="${TMPDIR:-/tmp}"

hdr "1. Known files from this infection"
for p in \
  ~/Library/Caches/com.apple.system ~/Library/Caches/com.apple.softwareupdate \
  ~/Library/LaunchAgents/com.apple.softwareupdated.plist \
  ~/.gp.lock ~/.gp.state.json ~/.gp.state.json.lock ~/.gp-spool \
  $T/gopayload* $T/.gp-* $T/dlg_*.fifo /tmp/gopayload* /tmp/.gp-* \
  /private/var/folders/*/*/T/gopayload* /private/var/folders/*/*/T/.gp-* /private/var/folders/*/*/T/dlg_*.fifo
do [[ -e $p ]] && bad "$p"; done
((hits)) || ok "none of the known dropped files remain"

hdr "2. Running processes"
p=$(ps -axo pid,ppid,command | grep -E 'com\.apple\.syslogd|swift-dialog-helper|gopayload|\.gp-fg-exec|--clipper|SoftwareUpdate --|/payload( |$)|FileGrabber' | grep -v grep)
[[ -n $p ]] && { bad "malware process running:"; print -r -- "$p"; } || ok "no known malware processes"
p=$(ps -axo pid,command | awk '$2 ~ /^\/(Users|private\/var\/folders|tmp|private\/tmp)\//' | grep -vE 'node_modules|\.vscode|Claude|claude|/Applications/|\.app/Contents|homebrew|\.cache/ms-playwright|\.local/bin|\.cargo|\.bun|\.nvm|pyenv|\.venv')
[[ -n $p ]] && { warn "processes running from home/temp dirs (review each):"; print -r -- "$p"; } || ok "nothing unusual running from home/temp"
ps -axo pid,command | grep -E 'osascript|curl .*\| *(ba|z)?sh|base64 -[dD]' | grep -v grep | sed 's/^/  /' | grep . && warn "osascript/curl|sh/base64 running (above)" || ok "no osascript / pipe-to-shell running"

hdr "3. Launch persistence (everything not signed by Apple)"
for f in ~/Library/LaunchAgents/*.plist /Library/LaunchAgents/*.plist /Library/LaunchDaemons/*.plist; do
  prog=$(plutil -extract Program raw -o - "$f" 2>/dev/null || plutil -extract ProgramArguments.0 raw -o - "$f" 2>/dev/null)
  label=${f:t}
  if [[ $label == com.apple.* ]]; then bad "$f claims to be Apple but lives outside /System -> $prog"; continue; fi
  if [[ -n $prog && ! -e $prog ]]; then warn "$f -> missing binary $prog (leftover, safe to remove)"; continue; fi
  [[ -z $prog ]] && { print -r -- "  $label (no Program key; uses BundleProgram)"; continue; }
  auth=$(codesign -dvv "$prog" 2>&1 | awk -F= '/^Authority/{print $2; exit}')
  [[ -z $auth ]] && warn "$f -> $prog (UNSIGNED / ad-hoc)" || print -r -- "  $label -> $prog [$auth]"
done
launchctl list | awk 'NR>1 && $3 !~ /^(com\.apple\.|application\.)/ {print "  loaded:", $3}' | head -60
launchctl list | grep -E 'softwareupdated|syslogd' | grep -v '^-.*0.*com.apple.softwareupdate$' && warn "check loaded jobs above named softwareupdated/syslogd"

hdr "4. Login items, cron, shell startup files"
osascript -e 'tell application "System Events" to get the name of every login item' 2>/dev/null | sed 's/^/  login items: /'
crontab -l 2>/dev/null | grep -v '^#' | grep . && warn "user crontab entries above" || ok "no user crontab"
for f in ~/.zshrc ~/.zprofile ~/.zshenv ~/.zlogin ~/.bash_profile ~/.bashrc ~/.profile; do
  [[ -f $f ]] && grep -nE 'curl|wget|base64|osascript|nohup|/tmp/|Caches/com\.apple|gopayload|\| *(ba|z)?sh' "$f" | sed "s|^|  $f:|"
done | grep . && warn "shell startup lines above run network/decode commands, confirm they're yours" || ok "shell startup files clean"

hdr "5. Files dropped in the last 7 days in hiding spots"
find ~/Library/Caches ~/Library/Application\ Support /Users/Shared /tmp /private/var/tmp $T -maxdepth 3 -type f -perm -u+x -mtime -7 2>/dev/null \
  | while read -r f; do file -b "$f" | grep -q 'Mach-O' && warn "new executable: $f ($(codesign -dvv "$f" 2>&1 | awk -F= '/^Authority/{print $2;exit}'))"; done
find ~ -maxdepth 1 -name '.*' -newermt "$(date -v-7d +%F)" -type f 2>/dev/null | grep -vE '\.(zsh_history|DS_Store|viminfo|lesshst|python_history|node_repl_history|CFUserTextEncoding)$' | sed 's/^/  new dotfile: /'

hdr "6. Network: who is listening / talking out"
lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print "  listen:", $1, $2, $9}' | sort -u
lsof -nP -iTCP -sTCP:ESTABLISHED 2>/dev/null | awk 'NR>1{print $1}' | sort | uniq -c | sort -rn | head -20 | sed 's/^/  outbound by process: /'

hdr "7. Browser extensions installed in the last 7 days"
for d in ~/Library/Application\ Support/{Google/Chrome,BraveSoftware/Brave-Browser,Microsoft\ Edge,Arc/User\ Data}/*/Extensions/*; do
  [[ -n $(find "$d" -maxdepth 0 -mtime -7 2>/dev/null) ]] && warn "new extension: $d"
done

hdr "8. Platform protections"
csrutil status 2>&1 | sed 's/^/  /'
spctl --status 2>&1 | sed 's/^/  Gatekeeper: /'
fw_state=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>&1)
print -r -- "  $fw_state"
[[ "$fw_state" == *"disabled"* || "$fw_state" == *"State = 0"* ]] && warn "macOS Application Firewall is disabled"
fdesetup status 2>&1 | sed 's/^/  /'

hdr "9. SSH & Secrets Hygiene"
if [[ -d ~/.ssh ]]; then
  bad_keys=0
  for k in ~/.ssh/id_* ~/.ssh/*.pem; do
    [[ -f "$k" && "$k" != *.pub ]] || continue
    perm=$(stat -f '%Lp' "$k" 2>/dev/null)
    if [[ -n "$perm" && "$perm" != "600" && "$perm" != "400" ]]; then
      warn "overly permissive SSH key ($perm): $k"
      ((bad_keys++))
    fi
  done
  ((bad_keys)) || ok "SSH private key permissions look tight"
else
  ok "no ~/.ssh directory found"
fi

hdr "10. Package & OS Update Status"
if command -v brew >/dev/null 2>&1; then
  outdated=$(brew outdated --quiet 2>/dev/null)
  if [[ -n "$outdated" ]]; then
    count=$(print -r -- "$outdated" | wc -l | tr -d ' ')
    print -r -- "  Homebrew outdated ($count): $(print -r -- "$outdated" | tr '\n' ' ')"
  else
    ok "Homebrew packages up to date"
  fi
else
  print -r -- "  Homebrew not on PATH"
fi
print -r -- "  macOS: $(sw_vers -productName) $(sw_vers -productVersion) ($(sw_vers -buildVersion))"

hdr "11. Post-Quantum Cryptography (NSA Dec 2026 / CNSA 2.0)"
if [[ -f ~/.ssh/config ]] && grep -q "mlkem768x25519-sha256" ~/.ssh/config; then
  ok "SSH config pins hybrid post-quantum KEX (mlkem768x25519-sha256)"
else
  warn "SSH config missing post-quantum KexAlgorithms mlkem768x25519-sha256"
fi
if [[ -x /opt/homebrew/bin/openssl ]] && /opt/homebrew/bin/openssl list -signature-algorithms 2>/dev/null | grep -q "ML-DSA-87"; then
  ok "OpenSSL 4.x supports NIST FIPS 203 ML-KEM & FIPS 204 ML-DSA-87"
else
  warn "OpenSSL 4.x with ML-DSA-87 not detected on Homebrew PATH"
fi

hdr "RESULT"
if ((hits)); then print "${RED}$hits known-infection item(s) remain. Do not trust this Mac yet.${OFF}"
elif ((warns)); then print "${YEL}No known malware left. $warns item(s) to eyeball above.${OFF}"
else print "${GRN}Clean on every check.${OFF}"; fi
