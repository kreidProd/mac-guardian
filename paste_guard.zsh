# Paste guard: stops "fake CAPTCHA" (ClickFix) style commands before they run.
# Sourced from ~/.zshrc. Risky command → first Enter warns, second Enter runs.
_pg_risky='(base64[[:space:]]+-(d|D|-decode)|\|[[:space:]]*(ba|z)?sh([[:space:]]|$)|curl[^|]*\|[^|]*(sh|bash|zsh|python)|osascript|xattr[[:space:]]+-(c|d|r)|chmod[[:space:]]+\+x[^;&|]*(/tmp|Caches)|fc[[:space:]]+-p|I am not a robot|[Vv]erification ID)'
typeset -g _pg_armed=""

_pg_accept_line() {
  if [[ -n $BUFFER && $BUFFER =~ $_pg_risky && $_pg_armed != "$BUFFER" ]]; then
    _pg_armed=$BUFFER
    print -r -- "$(date '+%F %T') WARNED  ${BUFFER:0:300}" >> ~/dev/security/blocked.log
    zle -M $'\e[1;31mPASTE GUARD:\e[0m this looks like a download-and-run command (the fake-CAPTCHA trick).
No real website asks you to paste into Terminal. Press Enter again only if YOU wrote it; Ctrl-C to cancel.'
    return
  fi
  [[ -n $_pg_armed && $_pg_armed == "$BUFFER" ]] && print -r -- "$(date '+%F %T') OVERRIDE ${BUFFER:0:300}" >> ~/dev/security/blocked.log
  _pg_armed=""
  zle .accept-line
}
zle -N accept-line _pg_accept_line
