#!/usr/bin/env bash
set -euo pipefail

export PATH="/opt/homebrew/bin:$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
APP_SRC="${REPO_ROOT}/src-tauri/target/release/bundle/macos/MacGuardian.app"
APP_DST="/Applications/MacGuardian.app"
CLI_BIN_SRC="${REPO_ROOT}/src-tauri/target/release/mac-guardian-cli"
CLI_BIN_DST="${APP_DST}/Contents/MacOS/mac-guardian-cli"

if [[ ! -d "${APP_SRC}" ]]; then
  echo "Release bundle not found at ${APP_SRC}. Building now..."
  (cd "${REPO_ROOT}" && ./node_modules/.bin/tauri build --bundles app)
fi

echo "Stopping any running MacGuardian instance..."
osascript -e 'tell application "MacGuardian" to quit' 2>/dev/null || true
killall -9 macguardian MacGuardian local_api 2>/dev/null || true
sleep 0.5

echo "Installing MacGuardian.app to ${APP_DST}..."
rm -rf "${APP_DST}"
cp -R "${APP_SRC}" "${APP_DST}"

if [[ -f "${CLI_BIN_SRC}" ]]; then
  cp "${CLI_BIN_SRC}" "${CLI_BIN_DST}"
  chmod +x "${CLI_BIN_DST}"
fi

xattr -cr "${APP_DST}" 2>/dev/null || true
codesign --force --deep -s - "${APP_DST}"

# Pin MacGuardian.app to macOS Dock if not already pinned
if ! defaults read com.apple.dock persistent-apps 2>/dev/null | grep -q "MacGuardian.app"; then
  echo "Pinning MacGuardian.app to your macOS Dock..."
  defaults write com.apple.dock persistent-apps -array-add "<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>file://${APP_DST}/</string><key>_CFURLStringType</key><integer>15</integer></dict></dict></dict>"
  killall Dock 2>/dev/null || true
fi

echo "Launching fresh MacGuardian.app..."
open -n "${APP_DST}"
echo "Installed and launched ${APP_DST}!"
