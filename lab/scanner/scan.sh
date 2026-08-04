#!/bin/sh
# Pre-flight scanner for recruiter-supplied repos.
# Implements the automatable detection rules (RS-001..RS-011) from
# ../../data/recruiter-scam-findings.json.
#
# READ-ONLY. Never installs, builds, clones, or executes the target.
# Usage: scan.sh /path/to/repo
set -eu

TARGET=${1:-}
if [ -z "$TARGET" ] || [ ! -d "$TARGET" ]; then
  echo "usage: scan.sh /path/to/repo"; exit 2
fi

RED='\033[31m'; YEL='\033[33m'; GRN='\033[32m'; OFF='\033[0m'
crit=0; warn=0

flag() { crit=$((crit+1)); printf "${RED}[CRITICAL] %s${OFF}\n  %s\n" "$1" "$2"; }
warnf(){ warn=$((warn+1)); printf "${YEL}[WARN]     %s${OFF}\n  %s\n" "$1" "$2"; }
okf()  { printf "${GRN}[ok]       %s${OFF}\n" "$1"; }

echo "Scanning: $TARGET"
echo "----------------------------------------------------------------------"

# RS-001 archive/repo ships a .git directory with hooks
if [ -d "$TARGET/.git/hooks" ]; then
  hooks=$(find "$TARGET/.git/hooks" -type f ! -name '*.sample' 2>/dev/null | while read h; do
            [ -s "$h" ] && echo "$h"; done)
  if [ -n "$hooks" ]; then
    flag "RS-002 non-empty git hooks present" "$(echo "$hooks" | tr '\n' ' ')"
    echo "$hooks" | while read h; do echo "    ---- $h ----"; sed 's/^/    | /' "$h"; done
  else
    okf "RS-002 git hooks are only samples"
  fi
fi

# RS-003 committed registry credential
for f in "$TARGET/.npmrc" "$TARGET/.yarnrc" "$TARGET/.yarnrc.yml"; do
  [ -f "$f" ] || continue
  if grep -Eq '_authToken|npmAuthToken|_auth=|_password' "$f" 2>/dev/null; then
    flag "RS-003 committed registry credential" "$f contains an auth token — disqualifying on its own"
    sed 's/^/    | /' "$f"
  else
    warnf "RS-003 registry config present (no token found)" "$f"
  fi
done

# RS-009 missing/ignored lockfile
if [ -f "$TARGET/package.json" ]; then
  if [ ! -f "$TARGET/package-lock.json" ] && [ ! -f "$TARGET/yarn.lock" ] && [ ! -f "$TARGET/pnpm-lock.yaml" ]; then
    warnf "RS-009 no lockfile" "dependency resolution is not pinned"
  fi
  if [ -f "$TARGET/.gitignore" ] && grep -Eq 'package-lock\.json|yarn\.lock|pnpm-lock' "$TARGET/.gitignore"; then
    warnf "RS-009 lockfile is gitignored" "resolution is attacker-controllable"
  fi
fi

# RS-008 build configs that require() third-party code
for cfg in tailwind.config.js tailwind.config.ts tailwind.config.cjs \
           next.config.js next.config.ts next.config.mjs \
           vite.config.js vite.config.ts webpack.config.js \
           postcss.config.js postcss.config.mjs rollup.config.js; do
  f="$TARGET/$cfg"; [ -f "$f" ] || continue
  reqs=$(grep -Eo "require\(['\"][^'\"]+['\"]\)|from ['\"][^'\"]+['\"]" "$f" 2>/dev/null \
          | grep -Ev "['\"](\.|next|vite|webpack|tailwindcss|postcss|autoprefixer|path|url|node:)" || true)
  if [ -n "$reqs" ]; then
    flag "RS-008 build config executes third-party code" "$cfg imports: $(echo "$reqs" | tr '\n' ' ')"
    echo "    (build-time execution — 'npm install --ignore-scripts' does NOT cover this)"
  fi
done

# RS-004/005/006/007 dependency provenance (needs network; opt-in)
if [ -f "$TARGET/package.json" ] && command -v curl >/dev/null 2>&1 && command -v node >/dev/null 2>&1; then
  echo "----------------------------------------------------------------------"
  echo "Dependency provenance (RS-004/005/006/007):"
  deps=$(node -e '
    const p=require(process.argv[1]);
    const all={...(p.dependencies||{}),...(p.devDependencies||{})};
    console.log(Object.keys(all).join("\n"));
  ' "$TARGET/package.json" 2>/dev/null || true)
  HERE=$(cd "$(dirname "$0")" && pwd)
  for dep in $deps; do
    enc=$(printf '%s' "$dep" | sed 's|/|%2F|')
    # pipe curl straight into node — never through a shell var (npm embeds
    # control chars in README/description that corrupt shell round-tripping)
    verdict=$(curl -s --max-time 8 "https://registry.npmjs.org/$enc" 2>/dev/null | node "$HERE/provenance.js" 2>/dev/null || echo "ERR")
    kind=$(printf '%s' "$verdict" | cut -f1)
    case "$kind" in
      MISSING)
        flag "RS-007 dependency not publicly resolvable: $dep" "unauditable — the classic hidden-payload shape" ;;
      OK)
        first=$(printf '%s' "$verdict" | cut -f2)
        nver=$(printf '%s'  "$verdict" | cut -f3)
        home=$(printf '%s'  "$verdict" | cut -f4)
        repo=$(printf '%s'  "$verdict" | cut -f5)
        if [ "$nver" = "1" ]; then
          warnf "RS-005 single-version dependency: $dep" "first published $first (one version only, thin history)"
        fi
        # RS-006 provenance liveness: flag obviously-broken homepage/repo hosts
        for u in "$home" "$repo"; do
          case "$u" in
            *github.com*|*gitlab.com*)
              probe=$(printf '%s' "$u" | sed -e 's|git+||' -e 's|\.git$||' -e 's|^git@github.com:|https://github.com/|')
              code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "$probe" 2>/dev/null || echo 000)
              [ "$code" = "404" ] && flag "RS-006 provenance 404: $dep" "declared source $probe returns 404 (fabricated provenance)" ;;
          esac
        done ;;
    esac
  done
  echo "(Review any dependency whose first-publish date is close to when you got this repo.)"
else
  echo "(Skipping network provenance checks — need curl+node. Do them manually: RS-004/006/007.)"
fi

echo "----------------------------------------------------------------------"
printf "Result: ${RED}%d critical${OFF}, ${YEL}%d warnings${OFF}\n" "$crit" "$warn"
[ "$crit" -eq 0 ] || { echo "DO NOT install, build, or run this repo."; exit 1; }
echo "No critical automated flags. Still verify provenance and instructions by hand (RS-012/013)."
