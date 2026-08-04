#!/bin/sh
# Run the scan inside a network-isolated sandbox for defense-in-depth.
#
# scan.sh is already read-only and never executes the target, so it is safe on
# its own. This wrapper adds isolation (no network, read-only mount, no secrets)
# in case a crafted file could ever exploit a parser — belt and suspenders for
# code you don't trust at all.
#
# Uses docker if available; otherwise falls back to a local read-only run and
# says so. Pass the same args as scan.sh: sandbox-scan.sh <path> [--deep]
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
TARGET=${1:-}
[ -n "$TARGET" ] && [ -d "$TARGET" ] || { echo "usage: sandbox-scan.sh <path> [--deep]"; exit 2; }
TARGET=$(cd "$TARGET" && pwd)
shift || true
EXTRA="$*"

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  # --network none unless --deep (provenance needs the registry)
  NET="--network none"
  case "$EXTRA" in *--deep*) NET="" ;; esac
  echo "[sandbox] docker: read-only mounts, $([ -z "$NET" ] && echo 'network ON (deep)' || echo 'network OFF')"
  exec docker run --rm $NET \
    -v "$TARGET":/target:ro \
    -v "$HERE":/scanner:ro \
    --workdir /scanner \
    alpine:3.20 sh -c 'apk add --no-cache jq nodejs python3 >/dev/null 2>&1; /scanner/scan.sh /target '"$EXTRA"
else
  echo "[sandbox] docker not available — running locally (scan is read-only and never"
  echo "          executes the target, so this is safe; for full isolation install docker)."
  exec "$HERE/scan.sh" "$TARGET" $EXTRA
fi
