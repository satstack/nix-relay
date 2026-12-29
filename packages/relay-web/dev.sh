#!/usr/bin/env bash
# relay-web's `npm run dev`: Tailwind rebuilds the CSS as you edit, the server
# re-reads templates on every request (-dev), watchexec rebuilds and restarts
# it when Go code, the config or a markdown page changes, and the browser
# reloads itself after any of these.
#
#   ./dev.sh             # dev.json, created from dev.example.json the first time
#   ./dev.sh my.json
#
# Tools come from the flake's devShell (go, tailwindcss_4, watchexec) when
# they aren't already on PATH.
set -euo pipefail
script=$(realpath "$0")
cd "$(dirname "$script")"

if ! command -v go >/dev/null || ! command -v tailwindcss >/dev/null || ! command -v watchexec >/dev/null; then
  exec nix develop ../..#relay-web --command "$script" "$@"
fi

config=${1:-dev.json}
if [ ! -f "$config" ]; then
  cp dev.example.json "$config"
  echo "created $config from dev.example.json"
fi
export CGO_ENABLED=0

# Once in the foreground so the server starts styled, then watching.
tailwindcss -i web/input.css -o static/app.css
tailwindcss -i web/input.css -o static/app.css --watch=always &
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT

# A built binary rather than `go run`, so watchexec's SIGTERM reaches the
# server itself and the port is free for the next start.
# watchexec runs the command through sh; `exec` replaces sh with the server.
watchexec --restart --watch . --watch ../relay-policy/snapshot --watch ../relay-policy/tiers --exts go,json,md --ignore '.dev/**' --ignore 'static/**' --ignore 'templates/**' -- \
  "go build -o .dev/relay-web . && exec .dev/relay-web -dev . -config '$config'"
