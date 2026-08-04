#!/bin/sh
# DEFANGED DEMO: a package.json "postinstall" runs on `npm install`.
# This is the classic npm lure. Case 2 did NOT use this (that is the twist) —
# it is here so you can contrast it with demo 03 and see why --ignore-scripts
# stops THIS but not THAT.
set -eu

command -v npm >/dev/null 2>&1 || { echo "npm not installed; skipping demo 02."; exit 0; }

LAB=$(mktemp -d)
trap 'rm -rf "$LAB"' EXIT
CANARY="$LAB/PWNED_by_postinstall.txt"
cd "$LAB"

cat > package.json <<EOF
{
  "name": "lab-postinstall",
  "version": "1.0.0",
  "scripts": {
    "postinstall": "echo 'REAL MALWARE WOULD RUN NOW (from postinstall)' > $CANARY"
  }
}
EOF

echo "[*] Running: npm install   (no dependencies, just the lifecycle script)"
npm install --silent >/dev/null 2>&1 || true

echo
if [ -f "$CANARY" ]; then
  echo "[!] CANARY DROPPED: $CANARY"; cat "$CANARY"
else
  echo "[?] No canary."
fi

echo
echo "[*] Now the SAME install with --ignore-scripts:"
rm -f "$CANARY"
npm install --ignore-scripts --silent >/dev/null 2>&1 || true
if [ -f "$CANARY" ]; then
  echo "[!] Canary dropped even with --ignore-scripts (unexpected)."
else
  echo "[ok] No canary. --ignore-scripts BLOCKS postinstall."
  echo "     But keep demo 03 in mind: --ignore-scripts does NOT block build-time code."
fi
