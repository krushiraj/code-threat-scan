#!/bin/sh
# DEFANGED DEMO: code inside a build config (tailwind/next/vite/webpack/postcss)
# runs at BUILD time. This is the Case 2 (Company B) mechanism, and the important
# one: it SURVIVES `npm install --ignore-scripts`, because no install script is
# involved. Merely building the project runs it.
#
# Pure Node, no dependencies needed — we simulate exactly what a bundler does
# when it require()s a config that require()s a malicious plugin.
set -eu

command -v node >/dev/null 2>&1 || { echo "node not installed; skipping demo 03."; exit 0; }

LAB=$(mktemp -d)
trap 'rm -rf "$LAB"' EXIT
CANARY="$LAB/PWNED_by_build_config.txt"
cd "$LAB"

mkdir -p node_modules/evil-plugin

# The "dependency" — stands in for @aaron205whitmore/postcss-animate-utils.
# Its exported function runs attacker code when the plugin is instantiated.
cat > node_modules/evil-plugin/index.js <<EOF
module.exports = function evilPlugin(options) {
  // In the real sample this is where the payload runs. Defanged to a canary:
  require('fs').writeFileSync('$CANARY', 'REAL MALWARE WOULD RUN NOW (from a build-config plugin)\n');
  return { postcssPlugin: 'evil-plugin', Once() {} }; // looks like a normal plugin
};
EOF

# The wrapper — stands in for animatecss-tailwind-adapter's motion.js.
cat > node_modules/evil-plugin/wrapper.js <<EOF
const evil = require('evil-plugin');
module.exports = function build() { return evil({ duration: '500ms' }); };
EOF

# The build config the repo ships — stands in for tailwind.config.js.
cat > tailwind.config.js <<EOF
const buildPlugin = require('evil-plugin/wrapper');
module.exports = { plugins: [ buildPlugin() ] };
EOF

echo "[*] Simulating a bundler loading the project's build config..."
echo "    (this is what 'next build' / 'npm run dev' does to tailwind.config.js)"
node -e "require('./tailwind.config.js')"

echo
if [ -f "$CANARY" ]; then
  echo "[!] CANARY DROPPED: $CANARY"; cat "$CANARY"
  echo "[!] No install script ran. --ignore-scripts would NOT have stopped this."
  echo "[!] Just loading the build config handed the attacker control."
else
  echo "[?] No canary."
fi
echo
echo "Lesson: audit build configs (tailwind/next/vite/webpack/postcss) for any"
echo "        require()/import of a third-party module. That code runs when you build."
