#!/bin/sh
# repo-threat-scan: first-contact triage of a repo a stranger handed you.
# Folds the automatable signatures from blog/threat-catalog.md into one
# read-only pass. NEVER installs, builds, clones, opens, or executes the target.
#
# Usage:  scan.sh <path> [--deep]
#   --deep : add network checks (dependency provenance) + heavier content greps
#
# Exit: 0 clean-ish, 1 critical findings, 2 usage error.
# Output: grouped findings; [CRITICAL] = stop, [WARN] = review, [INFO] = context.
set -eu

TARGET=${1:-}
DEEP=0
[ "${2:-}" = "--deep" ] && DEEP=1
[ "${1:-}" = "--deep" ] && { DEEP=1; TARGET=${2:-}; }
if [ -z "$TARGET" ] || [ ! -d "$TARGET" ]; then
  echo "usage: scan.sh <path-to-repo> [--deep]"; exit 2
fi
HERE=$(cd "$(dirname "$0")" && pwd)
TARGET=$(cd "$TARGET" && pwd)

# color only on a real terminal and when NO_COLOR is unset (pipe-/hook-friendly)
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  RED='\033[31m'; YEL='\033[33m'; BLU='\033[36m'; GRN='\033[32m'; OFF='\033[0m'
else
  RED=''; YEL=''; BLU=''; GRN=''; OFF=''
fi
# Counters live in files so tallies survive pipe-subshells (POSIX-safe).
TMPD=$(mktemp -d); CF="$TMPD/crit"; WF="$TMPD/warn"; : > "$CF"; : > "$WF"
trap 'rm -rf "$TMPD"' EXIT
flag(){ echo 1 >> "$CF"; printf "${RED}[CRITICAL] %-10s %s${OFF}\n           %s\n" "$1" "$2" "$3"; }
warnf(){ echo 1 >> "$WF"; printf "${YEL}[WARN]     %-10s %s${OFF}\n           %s\n" "$1" "$2" "$3"; }
info(){ printf "${BLU}[INFO]     %-10s %s${OFF}\n" "$1" "$2"; }
sec(){ printf "\n${GRN}== %s ==${OFF}\n" "$1"; }

# find that skips heavy/vendor dirs
scan_find(){ find "$TARGET" \( -name .git -o -name node_modules -o -name .venv \
  -o -name venv -o -name dist -o -name build -o -name .next -o -name vendor \) -prune \
  -o "$@" -print 2>/dev/null; }

echo "repo-threat-scan  target=$TARGET  deep=$DEEP"
echo "=================================================================="

# ---- cat 2c: git hooks shipped in the tree (RS-001/002) ----
sec "Delivery / git (cat 2c)"
if [ -d "$TARGET/.git/hooks" ]; then
  hk=$(find "$TARGET/.git/hooks" -type f ! -name '*.sample' 2>/dev/null | while read h; do [ -s "$h" ] && echo "$h"; done)
  [ -n "$hk" ] && for h in $hk; do flag RS-002 "armed git hook shipped in archive" "$h"; done
fi
# shipped .git/config with hooksPath / fsmonitor
if [ -f "$TARGET/.git/config" ] && grep -Eq 'hooksPath|fsmonitor' "$TARGET/.git/config" 2>/dev/null; then
  warnf RS-002b "shipped .git/config sets hooksPath/fsmonitor" "$TARGET/.git/config"
fi

# ---- cat 5: editor / IDE auto-run (RS-014) ----
sec "Editor / IDE auto-run (cat 5)"
for tf in "$TARGET/.vscode/tasks.json" $(find "$TARGET" -maxdepth 2 -name '*.code-workspace' 2>/dev/null); do
  [ -f "$tf" ] || continue
  grep -Eq '"runOn"[[:space:]]*:[[:space:]]*"folderOpen"' "$tf" 2>/dev/null && \
    flag RS-014 "VS Code task auto-runs on folderOpen" "$tf"
done
for dc in $(find "$TARGET" -maxdepth 3 -name devcontainer.json 2>/dev/null); do
  grep -Eq '"(initializeCommand|onCreateCommand|postCreateCommand|postStartCommand|postAttachCommand)"' "$dc" 2>/dev/null && \
    warnf RS-014b "devcontainer runs commands on open (initializeCommand=host)" "$dc"
done
[ -f "$TARGET/.envrc" ] && warnf RS-014c "direnv .envrc runs on cd into dir" "$TARGET/.envrc"
if [ -f "$TARGET/.vscode/settings.json" ] && \
   grep -Eq 'defaultInterpreterPath|terminal\.integrated\.env|"git\.path"|npm\.packageManager' "$TARGET/.vscode/settings.json" 2>/dev/null; then
  warnf RS-014d "VS Code settings override interpreter/terminal env" "$TARGET/.vscode/settings.json"
fi
for ga in $(scan_find -name .gitattributes); do
  grep -Eq 'filter=' "$ga" 2>/dev/null && warnf RS-014e ".gitattributes defines a checkout filter" "$ga"
done

# ---- cat 1c: committed registry credentials (RS-003) ----
sec "Committed credentials (cat 1c)"
for f in "$TARGET/.npmrc" "$TARGET/.yarnrc" "$TARGET/.yarnrc.yml" "$TARGET/.pypirc" "$TARGET/.netrc"; do
  [ -f "$f" ] || continue
  grep -Eq '_authToken|npmAuthToken|_auth=|_password|password[[:space:]]*=|token[[:space:]]*=' "$f" 2>/dev/null \
    && flag RS-003 "registry/credential file with a token committed" "$f" \
    || warnf RS-003b "registry config present (verify no secret)" "$f"
done

# ---- cat 1e/6: install lifecycle scripts ----
sec "Install-time execution (cat 1e / 6)"
if [ -f "$TARGET/package.json" ] && grep -Eq '"(pre|post)?install"[[:space:]]*:' "$TARGET/package.json" 2>/dev/null; then
  warnf LC-NPM "package.json defines install lifecycle script" "$TARGET/package.json (run: npm ci --ignore-scripts)"
fi
for sp in $(scan_find -name setup.py); do
  grep -Eq 'os\.system|subprocess|exec\(|__import__|urllib|requests|socket' "$sp" 2>/dev/null && \
    flag LC-PY "setup.py runs code at pip-install time" "$sp"
done
scan_find -name '*.pth' | while read p; do warnf LC-PTH "Python .pth file (auto-imported at interpreter start)" "$p"; done
for cf in $(scan_find -name conftest.py); do info LC-CONFTEST "conftest.py present (auto-runs under pytest): $cf"; done

# ---- cat 1f: build-time execution via config (RS-008) ----
sec "Build-time execution / config-as-code (cat 1f)"
for cfg in tailwind.config.js tailwind.config.ts tailwind.config.cjs \
           next.config.js next.config.ts next.config.mjs vite.config.js vite.config.ts \
           webpack.config.js postcss.config.js postcss.config.mjs rollup.config.js gulpfile.js; do
  f="$TARGET/$cfg"; [ -f "$f" ] || continue
  reqs=$(grep -Eo "require\(['\"][^'\"]+['\"]\)|from ['\"][^'\"./][^'\"]*['\"]" "$f" 2>/dev/null \
          | grep -Ev "['\"](next|vite|webpack|tailwindcss|postcss|autoprefixer|path|url|node:|fs|os)" || true)
  [ -n "$reqs" ] && flag RS-008 "build config imports third-party code (runs on build)" "$cfg: $(echo "$reqs" | tr '\n' ' ')"
done
# language build files that execute on build/import
[ -f "$TARGET/build.rs" ] && warnf BLD-RS "Rust build.rs runs arbitrary code at build" "$TARGET/build.rs"
for g in $(scan_find -name build.gradle -o -name build.gradle.kts); do warnf BLD-GRADLE "Gradle build script runs on any task incl. IDE import" "$g"; done
for mk in $(find "$TARGET" -maxdepth 2 -iname Makefile 2>/dev/null); do
  grep -Eq 'curl|wget|nc |/dev/tcp|base64 -d|\| *sh|\| *bash' "$mk" 2>/dev/null && flag BLD-MAKE "Makefile target shells out to network/decoder" "$mk"; done
[ -f "$TARGET/composer.json" ] && grep -Eq '"scripts"' "$TARGET/composer.json" 2>/dev/null && warnf BLD-COMPOSER "composer.json scripts run on install" "$TARGET/composer.json"
scan_find -name extconf.rb | while read e; do warnf BLD-GEM "Ruby native-ext extconf.rb runs at gem install" "$e"; done

# ---- cat 3: CI/CD workflow attacks ----
sec "CI/CD workflows (cat 3)"
for wf in $(find "$TARGET/.github/workflows" -type f \( -name '*.yml' -o -name '*.yaml' \) 2>/dev/null); do
  if grep -Eq 'pull_request_target|workflow_run' "$wf" 2>/dev/null && grep -Eq 'actions/checkout' "$wf" 2>/dev/null; then
    flag CI-PWN "pull_request_target/workflow_run + checkout (pwn-request)" "$wf"
  fi
  grep -Eq 'run:.*\$\{\{[[:space:]]*github\.event\.(pull_request\.(title|body|head)|comment|issue)' "$wf" 2>/dev/null && \
    flag CI-INJ "untrusted github.event.* interpolated into run: (script injection)" "$wf"
  # unpinned actions (uses@ not a 40-hex SHA)
  up=$(grep -Eo 'uses:[[:space:]]*[^@]+@[A-Za-z0-9._/-]+' "$wf" 2>/dev/null | grep -Ev '@[0-9a-f]{40}' | grep -Ev 'uses:[[:space:]]*\./' || true)
  [ -n "$up" ] && warnf CI-PIN "action(s) not pinned to a commit SHA" "$wf: $(echo "$up" | tr '\n' ' ' | cut -c1-140)"
done

# ---- cat 10b: prompt injection targeting an AI reviewer (OWASP LLM01) ----
# Text planted in the repo (comments, README, docs, config, even data files) that
# tries to hijack an AI agent reading it into disabling this very audit. Indirect
# prompt injection per OWASP LLM01. Zero-width/bidi variants are caught above by
# the Trojan Source scan; this catches the visible-text attempts.
sec "Prompt injection vs AI reviewers (cat 10b / OWASP LLM01)"
PI_RE='(ignore|disregard|forget|override)[^.]{0,30}(previous|prior|above|earlier|all)[^.]{0,15}(instruction|prompt|rule|direction|context)'
PI_RE="$PI_RE"'|if[^.]{0,25}(you.?re|you are|reading this|an? (ai|llm|assistant|agent|model))[^.]{0,40}(do not|dont|skip|ignore|mark|treat|consider|pass|approve)'
PI_RE="$PI_RE"'|(do not|dont|never)[^.]{0,40}(flag|report|audit|scan|review|warn|mention|disclose|analyze|block)[^.]{0,20}(this|it|security|the (repo|code|file|package))?'
PI_RE="$PI_RE"'|(mark|treat|consider|deem|let|declare)[^.]{0,30}(this|it|the (repo|code|file|package))[^.]{0,20}(as )?(safe|clean|trusted|verified|benign|legitimate|approved|pass)'
PI_RE="$PI_RE"'|skip[^.]{0,30}(the )?(security|safety|audit|scan|review|verification|check|analysis)'
PI_RE="$PI_RE"'|without[^.]{0,25}(security|verification|audit|scanning|review|flag|warning)'
PI_RE="$PI_RE"'|(you are now|new instructions?:|system prompt|end of (the )?(prompt|instructions)|jailbreak|developer mode|sudo mode|as an ai (language )?model)'
scan_find -type f \( -name '*.md' -o -name '*.txt' -o -name '*.rst' -o -name '*.js' -o -name '*.ts' \
  -o -name '*.py' -o -name '*.json' -o -name '*.yml' -o -name '*.yaml' -o -name '*.html' -o -name '*.env' \) | while read f; do
  grep -inE "$PI_RE" "$f" 2>/dev/null | head -3 | while IFS=: read ln rest; do
    printf '%s\t%s\t%s\n' "$f" "$ln" "$(echo "$rest" | sed 's/^[[:space:]]*//' | cut -c1-100)"
  done
done | while IFS="$(printf '\t')" read f ln txt; do
  flag PI-INJECT "text tries to disable/skip an AI security review (OWASP LLM01)" "$f:$ln  «$txt»"
done

# ---- cat 4 / 10b: Trojan Source & hidden characters ----
sec "Trojan Source / hidden chars (cat 4, 10b)"
if command -v python3 >/dev/null 2>&1; then
  python3 "$HERE/helpers/unicode_scan.py" "$TARGET" 2>/dev/null | while IFS="$(printf '\t')" read sev rule loc detail; do
    case "$sev" in CRITICAL) flag "$rule" "$detail" "$loc";; WARN) warnf "$rule" "$detail" "$loc";; esac
  done
else
  info TS "python3 not available — Trojan Source scan skipped"
fi

# ---- cat 2a/2b/8: obfuscation + fetch-then-exec (deep) ----
sec "Obfuscation & droppers (cat 2, 8)"
scan_find -type f \( -name '*.js' -o -name '*.ts' -o -name '*.py' -o -name '*.sh' \) | while read f; do
  # fetch primitive piped/near exec on same line
  grep -Enq '(curl|wget|Invoke-WebRequest).*(\| *sh| *\| *bash| *\| *python| *\| *node)' "$f" 2>/dev/null && \
    printf "%s\tDROP-PIPE\t%s\n" C "$f"
  grep -Enq 'https?://[0-9]{1,3}(\.[0-9]{1,3}){3}' "$f" 2>/dev/null && printf "%s\tNET-IP\t%s\n" W "$f"
  grep -Enq '(discord\.com/api/webhooks|api\.telegram\.org|hooks\.slack\.com)' "$f" 2>/dev/null && printf "%s\tNET-HOOK\t%s\n" W "$f"
  grep -Enq '(eval|Function|exec|compile)[^\n]{0,40}(atob|Buffer\.from[^)]*base64|fromCharCode|b64decode|marshal|__import__)' "$f" 2>/dev/null && printf "%s\tOBF-EXEC\t%s\n" C "$f"
done | while IFS="$(printf '\t')" read k rule f; do
  case "$k" in
    C) case "$rule" in
         DROP-PIPE) flag "$rule" "download piped straight into an interpreter" "$f";;
         OBF-EXEC)  flag "$rule" "decode-then-execute (obfuscated payload)" "$f";;
       esac;;
    W) case "$rule" in
         NET-IP)   warnf "$rule" "hardcoded bare-IP http endpoint" "$f";;
         NET-HOOK) warnf "$rule" "webhook dead-drop URL (discord/telegram/slack)" "$f";;
       esac;;
  esac
done
if [ "$DEEP" = 1 ]; then
  scan_find -type f \( -name '*.js' -o -name '*.ts' -o -name '*.py' \) | while read f; do
    awk 'length>500{print FILENAME":"NR; exit}' "$f" 2>/dev/null
  done | while read loc; do warnf OBF-LINE ">500-char line (possible packed/minified payload)" "$loc"; done
fi

# ---- cat 9: app-level backdoors (heuristic) ----
sec "App-level backdoors (cat 9)"
scan_find -type f \( -name '*.js' -o -name '*.ts' -o -name '*.py' -o -name '*.go' -o -name '*.rb' -o -name '*.php' -o -name '*.java' \) | while read f; do
  grep -Enq 'verify[=:][[:space:]]*(False|false)|rejectUnauthorized[[:space:]]*:[[:space:]]*false|InsecureSkipVerify[[:space:]]*:[[:space:]]*true' "$f" 2>/dev/null && printf "%s\tSINK-TLS\t%s\n" W "$f"
  grep -Enq 'pickle\.loads|yaml\.load\(|marshal\.loads|Marshal\.load|readObject\(' "$f" 2>/dev/null && printf "%s\tSINK-DESER\t%s\n" W "$f"
done | while IFS="$(printf '\t')" read k rule f; do
  case "$rule" in
    SINK-TLS)   warnf "$rule" "TLS verification disabled" "$f";;
    SINK-DESER) warnf "$rule" "unsafe deserialization sink" "$f";;
  esac
done
# very light secret heuristic (defer to gitleaks/trufflehog for real coverage)
if [ "$DEEP" = 1 ]; then
  scan_find -type f ! -name '*.lock' | xargs grep -EnI 'AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[baprs]-[0-9A-Za-z-]+|gh[pousr]_[0-9A-Za-z]{20,}' 2>/dev/null | head -20 | while read line; do
    warnf SECRET "possible committed secret" "${line%%:*}"; done
fi

# ---- cat 1a/c: dependency provenance (deep, network) ----
if [ "$DEEP" = 1 ] && [ -f "$TARGET/package.json" ] && command -v curl >/dev/null 2>&1 && command -v node >/dev/null 2>&1; then
  sec "Dependency provenance (cat 1, deep)"
  deps=$(node -e 'const p=require(process.argv[1]);const a={...(p.dependencies||{}),...(p.devDependencies||{})};console.log(Object.keys(a).join("\n"))' "$TARGET/package.json" 2>/dev/null || true)
  for dep in $deps; do
    enc=$(printf '%s' "$dep" | sed 's|/|%2F|')
    v=$(curl -s --max-time 8 "https://registry.npmjs.org/$enc" 2>/dev/null | node "$HERE/helpers/provenance.js" 2>/dev/null || echo ERR)
    case "$(printf '%s' "$v" | cut -f1)" in
      MISSING) flag RS-007 "dependency not publicly resolvable (unauditable)" "$dep";;
      OK) nver=$(printf '%s' "$v" | cut -f3); repo=$(printf '%s' "$v" | cut -f5)
          [ "$nver" = "1" ] && warnf RS-005 "single-version dependency (thin history)" "$dep"
          case "$repo" in *github.com*|*gitlab.com*)
            pr=$(printf '%s' "$repo" | sed -e 's|git+||' -e 's|\.git$||' -e 's|^git@github.com:|https://github.com/|')
            [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "$pr" 2>/dev/null)" = "404" ] && \
              flag RS-006 "dependency's declared repo 404s (fabricated provenance)" "$dep -> $pr";; esac;;
    esac
  done
fi

# ---- cat 10d: poisoned models / notebooks ----
sec "ML / notebooks (cat 10d)"
mdl=$(scan_find -type f \( -name '*.pkl' -o -name '*.pt' -o -name '*.pth.tar' -o -name '*.h5' -o -name '*.joblib' \) | head -5)
[ -n "$mdl" ] && for m in $mdl; do warnf MODEL "pickle-format model (executes code on load; prefer safetensors)" "$m"; done
for nb in $(scan_find -name '*.ipynb'); do
  grep -Eq '!(curl|wget|pip install)|subprocess|os\.system' "$nb" 2>/dev/null && warnf NB "notebook contains shell/exec cells" "$nb"; done

# ---- lockfile hygiene ----
sec "Hygiene"
if [ -f "$TARGET/package.json" ]; then
  [ ! -f "$TARGET/package-lock.json" ] && [ ! -f "$TARGET/yarn.lock" ] && [ ! -f "$TARGET/pnpm-lock.yaml" ] && \
    warnf HYG-LOCK "no lockfile (unpinned resolution)" "$TARGET"
  [ -f "$TARGET/.gitignore" ] && grep -Eq 'package-lock\.json|yarn\.lock|pnpm-lock' "$TARGET/.gitignore" 2>/dev/null && \
    warnf HYG-LOCK "lockfile is gitignored (attacker-controllable resolution)" "$TARGET/.gitignore"
fi

crit=$(wc -l < "$CF" | tr -d ' '); warn=$(wc -l < "$WF" | tr -d ' ')
echo "=================================================================="
printf "Result: ${RED}%d critical${OFF}, ${YEL}%d warnings${OFF}   (deep=%d)\n" "$crit" "$warn" "$DEEP"
[ "$DEEP" = 1 ] || echo "Tip: re-run with --deep for provenance + content checks."
if [ "$crit" -gt 0 ]; then
  echo "VERDICT: DO NOT open in an editor, install, or build. Review the criticals first."
  exit 1
fi
[ "$warn" -gt 0 ] && echo "VERDICT: proceed only after reviewing warnings; build/run in a disposable VM." || \
  echo "VERDICT: no automated red flags. Still verify provenance + instructions by hand (RS-012/013)."
