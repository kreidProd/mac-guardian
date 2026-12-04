#!/bin/zsh
set -eu
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
DIR=${0:A:h}
cd "$DIR"

if [[ -d "$DIR/.next" ]]; then
  exec /opt/homebrew/bin/node ./node_modules/next/dist/bin/next start --port 4321
else
  exec /opt/homebrew/bin/node ./node_modules/next/dist/bin/next dev --port 4321
fi
