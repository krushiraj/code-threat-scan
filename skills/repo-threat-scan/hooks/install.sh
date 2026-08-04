#!/bin/sh
# Install the repo-threat-scan PreToolUse guard into Claude Code settings.
# Idempotent. Merges into ~/.claude/settings.json (creates it if missing).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
GUARD="$HERE/pretooluse-guard.sh"
chmod +x "$GUARD" "$HERE/../scan.sh" 2>/dev/null || true

SETTINGS="${CLAUDE_SETTINGS:-$HOME/.claude/settings.json}"
mkdir -p "$(dirname "$SETTINGS")"
[ -f "$SETTINGS" ] || echo '{}' > "$SETTINGS"

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required to merge settings automatically."
  echo "Manually add this to $SETTINGS (see settings.snippet.json):"
  echo "  PreToolUse -> matcher \"Bash\" -> command: $GUARD"
  exit 1
fi

tmp=$(mktemp)
jq --arg cmd "$GUARD" '
  .hooks =  (.hooks // {})
  | .hooks.PreToolUse = (.hooks.PreToolUse // [])
  # remove any prior repo-threat-scan entry, then add ours
  | .hooks.PreToolUse = ([ .hooks.PreToolUse[] | select((.hooks // [] | map(.command) | any(test("pretooluse-guard.sh"))) | not) ])
  | .hooks.PreToolUse += [ { "matcher": "Bash", "hooks": [ { "type": "command", "command": $cmd } ] } ]
' "$SETTINGS" > "$tmp" && mv "$tmp" "$SETTINGS"

echo "Installed repo-threat-scan PreToolUse guard into $SETTINGS"
echo "It will auto-scan targets before install/build/run and block on hard malware signatures."
echo "Restart Claude Code (or start a new session) for the hook to take effect."
