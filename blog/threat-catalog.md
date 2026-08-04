# Threat catalog: exploits people plant in code they share with you

A working catalog of the ways malicious code is planted in repos, packages, and
projects that someone hands you — with **detection signatures** and **proven or
probable mitigations** for each. Built from primary analysis of our two cases
plus published taxonomies and incident reports (see `resources.md`).

Scope: the threat model is *"a stranger (or compromised insider) gives me code
and wants something bad to happen when I use it."* Recruiter assessments (our
two cases) are one instance; the same techniques appear in npm/PyPI packages,
GitHub repos, CI pipelines, take-homes, "starter templates," and AI-suggested
dependencies.

Each entry uses a fixed shape so it can feed both the blog and the detection
skill:

> **What it is** · **Real examples** · **How to detect (static signatures)** ·
> **Mitigation (proven / probable)** · **Maps to** (our rules / MITRE / CWE)

Legend: 🔴 seen in our cases · ⚙️ automatable detection · 👁️ needs human review

Master reference taxonomy: Ohm et al., *"Backstabber's Knife Collection"* and
the IEEE S&P 2023 *SoK: Taxonomy of Attacks on Open-Source Software Supply
Chains* (Zahan/Ladisa et al.). Top-level attacker vectors from that SoK:
create-from-scratch, name-confusion, inject-into-source, inject-during-build,
distribute-malicious-version, subvert-legitimate-package. This catalog is
organized by *how you'd catch it in a shared repo*, and cross-references those.

---

## 1. Dependency & package supply-chain 🔴⚙️

### 1a. Name-confusion: typosquatting / brandjacking / combosquatting

**What it is.** A malicious package named to be mistaken for a real one:
`crossenv` vs `cross-env`, `python-dateutil` vs `dateutil`, prefix/suffix
variants (`pytz` → `python-pytz`), or scope confusion.

**Real examples.** `event-stream` (2018, via dependency), the `crossenv` npm
wave, recurring PyPI typosquat batches (Snyk/JFrog reports).

**Detect.** ⚙️ Levenshtein distance of each dependency name against the top-N
popular package names in that ecosystem; flag distance 1–2. Newly-published +
low-download + near-name = high risk.

**Mitigation.** Pin exact versions + integrity hashes in a lockfile; install
from a curated internal proxy; `npm install --dry-run` and read the resolved
tree; tools: Socket, OSSF `package-analysis`.

**Maps to.** SoK *create-name-confusion*; our RS-005 (thin history).

### 1b. Dependency confusion / substitution

**What it is.** Attacker publishes a **public** package with the same name as
your **private/internal** one and a higher version; the resolver prefers it.

**Real examples.** Alex Birsan's 2021 research (breached Apple, Microsoft,
etc.); ongoing in npm/PyPI/Maven.

**Detect.** ⚙️ Any dependency name that also exists internally but resolves from
the public registry; scoped-package misconfig; `.npmrc`/`.yarnrc` registry
routing that sends internal names to the public registry.

**Mitigation.** Reserve your internal scopes/names publicly; explicit registry
pinning per scope; `npm config set` default registry to internal proxy;
verify-before-fetch. **Probable**: signed provenance (npm provenance / Sigstore).

**Maps to.** SoK *distribute-malicious-version → abuse resolution mechanism*.

### 1c. Hidden / non-public transitive dependency 🔴⚙️

**What it is.** A wrapper package depends on a package that is **not publicly
resolvable**; a committed token fetches it. The audit target is invisible.
*(This is exactly our Case 2.)*

**Detect.** ⚙️ Resolve every transitive dependency **unauthenticated**; any 404
is unauditable → stop. Any committed `.npmrc`/`.yarnrc` with `_authToken`.

**Mitigation.** Never install a repo that ships a registry credential; require
that the full dependency graph resolves from public/known registries; review
the resolved lockfile, not just `package.json`.

**Maps to.** our RS-003, RS-007; SoK *create-from-scratch* + *abuse resolution*.

### 1d. Maintainer account takeover / hijacked legitimate package

**What it is.** Attacker gains a real maintainer's account (phishing, stolen
token, expired-domain email) and ships a malicious version of a **trusted**
package. No name confusion — the name is genuinely correct.

**Real examples.** `eslint-scope` (2018), `ua-parser-js` (2021), `coa`/`rc`
(2021), `event-stream` (2018), the 2024 `xz-utils` backdoor (a multi-year social
takeover of a real project — the apex example).

**Detect.** ⚙️ Sudden new version after long silence; maintainer/publisher
change; a minor/patch bump that adds install scripts, network calls, or new
binary blobs; diff the new version against the previous tarball.

**Mitigation.** Pin + hash; delay adoption of brand-new versions (cooldown);
watch for maintainer changes; tools: Socket "new maintainer" alerts, `npm diff`,
Renovate with a stability delay. **Probable**: require signed provenance.

**Maps to.** SoK *subvert-legitimate-package → distribute-as-maintainer*.

### 1e. Malicious install scripts (pre/post-install lifecycle) ⚙️

**What it is.** `package.json` `preinstall`/`postinstall` (npm), `setup.py`/
`pyproject` build hooks (PyPI), Gradle/`build.gradle`, RubyGems `extconf.rb` —
code that runs at **install** time.

**Detect.** ⚙️ Any lifecycle script that invokes a shell, `curl`/`wget`, `node -e`,
`python -c`, base64/eval, or writes outside the package dir.

**Mitigation.** `npm ci --ignore-scripts` (and `pip install --no-build-isolation`
awareness); global `ignore-scripts=true` for evaluation; allowlist packages that
genuinely need scripts. **Limit**: does NOT stop build-time exec (see 1f).

**Maps to.** our RS-002-adjacent; SoK *conditional execution → install*.

### 1f. Build-time execution (config-as-code) 🔴⚙️

**What it is.** Code that runs when you **build/dev**, not install:
`tailwind.config.js`, `next.config.js`, `vite.config.*`, `webpack.config.*`,
`postcss.config.*`, `rollup.config.*`, `gulpfile`, `Makefile`. *(Our Case 2 ran
here — `--ignore-scripts` did not help.)*

**Detect.** ⚙️ Any `require()`/`import` of a non-core third-party module inside a
build config; dynamic `require`/`import()` in configs.

**Mitigation.** Read build configs before first build; build only in a
disposable, secrets-free VM; static-scan configs for third-party imports
(our RS-008). This is the gap most tools miss — emphasize it.

**Maps to.** our RS-008; SoK *inject-during-build*.

---

## 2. Source-planted backdoors 👁️⚙️

### 2a. Obfuscated / encoded payloads

**What it is.** The malicious logic is hidden as a base64/hex/charcode blob,
minified one-liner, or `eval(atob(...))` / `Function(...)` / `exec(marshal...)`.

**Detect.** ⚙️ `eval`/`Function`/`exec`/`compile` near `atob`/`Buffer.from(...,'base64')`/
`fromCharCode`/`\xNN`; single lines >500 chars; entropy spikes in source;
`marshal`/`pickle`/`lzma` decode-then-exec in Python.

**Mitigation.** Reject obfuscated code in a dependency you're meant to read;
beautify + review; entropy/`eval`-proximity scanners (Semgrep rules, our deep
grep). 👁️ Human confirmation of intent.

**Maps to.** payload-anatomy.md; CWE-506 (embedded malicious code).

### 2b. Fetch-then-execute droppers / staged loaders 🔴

**What it is.** A tiny innocent loader downloads and runs a second stage.
*(Our Case 1 git hook: `curl … | sh`.)*

**Detect.** ⚙️ A network primitive (`curl`/`wget`/`http(s)`/`fetch`/`requests`)
adjacent to an execution primitive (`sh`/`bash`/`child_process`/`exec`/`os.system`/
`subprocess`/`eval`); bare-IP or `http://` endpoints; `/task/`-style paths.

**Mitigation.** Full analysis in `payload-anatomy.md`. Never run before static
review; egress-monitor on first run in a VM.

**Maps to.** our RS-012; MITRE T1105 (ingress tool transfer), T1059.

### 2c. Git hooks shipped in an archive 🔴⚙️

**What it is.** `.git/hooks/*` armed in a delivered zip/tar; fires on checkout,
commit, merge, rebase, push, auto-gc. *(Our Case 1.)*

**Detect.** ⚙️ Any archive containing a `.git/` dir; any non-`.sample` hook file
that is non-empty/executable.

**Mitigation.** Download tarballs, never `git clone` a stranger's repo; inspect
`.git/hooks/` first; `git config --global core.hooksPath` to a controlled dir.

**Maps to.** our RS-001, RS-002; MITRE T1546 (event-triggered execution).

### 2d. Logic bombs / conditional & time-triggered payloads

**What it is.** Malice gated on a condition (date, hostname, CI env, victim
count `id=`, prod flag) so it stays dormant during review.

**Detect.** 👁️ Checks on `Date`/`hostname`/`process.env.CI`/geolocation/username
guarding a branch that behaves differently; ⚙️ flag env/host/date checks wrapping
network or file writes.

**Mitigation.** Behavioral analysis in a VM with faked date/host; review any
environment gating; distrust "only runs in prod" branches.

**Maps to.** SoK *conditional execution*; CWE-511 (logic/time bomb).

---

## 3. CI/CD & build-pipeline attacks ⚙️👁️

### 3a. Workflow-trigger abuse: `pull_request_target` / "pwn request"

**What it is.** A GitHub Actions workflow runs with **elevated privileges and
repo secrets** on PRs from forks (`pull_request_target`, `workflow_run`), then
checks out and runs the **attacker's PR code** — leaking `GITHUB_TOKEN`/secrets.

**Real examples.** Widespread; GitHub hardened `actions/checkout`; the
2024–2025 wave of injected CI commits across thousands of repos.

**Detect.** ⚙️ `.github/workflows/*` using `pull_request_target` or
`workflow_run` **combined with** `actions/checkout` of the PR head ref, or any
step that runs untrusted code (`npm ci`, `make`, `run: ${{ github.event.* }}`).
⚙️ Script injection: `${{ github.event.pull_request.title }}` (or `.body`,
`.head.ref`) interpolated into a `run:` block.

**Mitigation.** Use `pull_request` (not `_target`) for untrusted PRs; least-
privilege `permissions:`; never check out+run PR code in a privileged trigger;
pass untrusted input via `env:` not inline `${{ }}`; pin actions by SHA. Tools:
StepSecurity Harden-Runner, `zizmor`, `octoscan`, GitHub's own scanning.

**Maps to.** MITRE T1195; CWE-94 (injection). New catalog category (not in RS-*).

### 3b. Unpinned / mutable action & image references

**What it is.** `uses: some/action@v1` or `docker: image:latest` resolves to a
tag the attacker can move. Compromise the tag → compromise every consumer. (The
2025 `tj-actions/changed-files` compromise poisoned thousands via a moved tag.)

**Detect.** ⚙️ Any `uses:` not pinned to a full 40-char commit SHA; any
`:latest` or floating tag in CI images/Dockerfiles.

**Mitigation.** Pin actions/images by immutable digest (SHA256); Dependabot to
bump pins; allowlist actions org-wide.

**Maps to.** SoK *distribute-malicious-version*; CWE-829 (untrusted inclusion).

### 3c. Malicious Makefile / build-script targets

**What it is.** `make`, `npm run build`, `just`, task runners with a target that
does more than build (exfil, install persistence). Assessment instructions that
*require* running a specific target. *(Sibling of our Case 1 "run this command".)*

**Detect.** ⚙️ Shell-outs, network calls, or writes to `$HOME`/persistence paths
inside Makefiles/task definitions; instructions mandating a build/dev command.

**Mitigation.** Read the target before running; run in a VM; our RS-012 (mandated
code-executing instruction).

**Maps to.** our RS-012; CWE-78 (OS command injection surface).

---

## 4. Trojan Source: Unicode / bidi / homoglyph / invisible chars ⚙️

**What it is.** Source that **renders** differently than it **compiles**.
- **Bidi override** (CVE-2021-42574, "Trojan Source"): RLO/LRO/PDI control chars
  reorder text so a comment or string visually swallows real code, or an `if`
  reads inverted.
- **Homoglyph** (CVE-2021-42694): a Cyrillic `а` in an identifier creates a
  second, attacker-controlled function that looks identical.
- **Invisible characters**: zero-width spaces/joiners hiding code or splitting
  identifiers.

**Real examples.** Trojan Source (Boucher & Anderson, Cambridge, 2021); affected
virtually every compiler/renderer.

**Detect.** ⚙️ Scan for bidi control codepoints (U+202A–202E, U+2066–2069),
zero-width (U+200B–200D, U+FEFF), and non-ASCII/mixed-script identifiers. This
is cheap and high-precision.

**Mitigation.** Reject/flag bidi & zero-width chars in source (many compilers now
warn: `rustc`, `gcc`, `clang`); GitHub/editors now surface them; enforce
ASCII-only or same-script identifiers in linters.

**Maps to.** CVE-2021-42574, CVE-2021-42694; CWE-1007 (insufficient visual
distinction). New catalog category (not in RS-*).

---

## 5. Editor / IDE / devcontainer auto-run 🔴-adjacent ⚙️

The nastiest of the "just open it to look" traps: code that runs when you **open
the folder in your editor**, before you build, install, or even read anything.

### 5a. VS Code `tasks.json` `runOn: folderOpen`

**What it is.** `.vscode/tasks.json` with `"runOptions": {"runOn": "folderOpen"}`
executes a shell command the instant the workspace is opened. No prompt in older
VS Code. Confirmed vector in the **Contagious Interview** campaign delivering
**BeaverTail** (SOC Prime, ThreatLocker, Jan 2026).

**Detect.** ⚙️ `"runOn"\s*:\s*"folderOpen"` in any `.vscode/tasks.json` or
`*.code-workspace`; any task whose `command`/`args` shells out, curls, or runs
`node -e`/`python -c`.

**Mitigation.** VS Code Workspace Trust (don't trust unknown folders); open
stranger repos in a throwaway VM or with an editor that won't auto-run; grep
`.vscode/` before opening. Microsoft is adding warnings (vscode#280170).

**Maps to.** MITRE T1546; new category. Add as **RS-014** in the skill.

### 5b. Dev Containers auto-commands

**What it is.** `.devcontainer/devcontainer.json` runs `initializeCommand`
(on the **host**, before the container even builds), `onCreateCommand`,
`postCreateCommand`, `postStartCommand`, `postAttachCommand`, plus an arbitrary
`Dockerfile`. "Reopen in Container" executes all of it.

**Detect.** ⚙️ Any `*Command` key in `devcontainer.json` (esp. `initializeCommand`
— runs on host); third-party base images; `features` from unknown sources.

**Mitigation.** Read `.devcontainer/` before reopening; never reopen a stranger's
devcontainer on your host (`initializeCommand` is host-side).

### 5c. Other auto-exec-on-presence files

**What it is.** A cluster of files that tools auto-honor:
- `.envrc` (direnv) — runs on `cd` into the dir, if direnv is installed/allowed.
- `.vscode/settings.json` — can set `terminal.integrated.env.*`,
  `python.defaultInterpreterPath` to a planted binary, `npm.packageManager`,
  auto-task settings, `git.path`.
- `.vscode/extensions.json` recommendations → nudges you to install a malicious
  extension.
- Git: `.gitattributes` + a configured clean/smudge `filter` runs on checkout;
  `.git/config` `core.fsmonitor`/`core.hooksPath` pointing at a script.
- `.editorconfig` (benign, but check), shell rc files if a repo asks you to
  `source` them.

**Detect.** ⚙️ Presence of `.envrc`, `.vscode/settings.json` overriding
interpreter/terminal env, `filter=` in `.gitattributes`, `core.hooksPath`/
`fsmonitor` in a shipped `.git/config`.

**Mitigation.** Inspect dotfiles before entering the dir; `direnv` stays blocked
until you `direnv allow`; keep Workspace Trust on.

---

## 6. Language / ecosystem-specific execution points ⚙️

The general rule: **most build systems execute arbitrary code**, and several run
it at surprising times. Know each ecosystem's "runs code" surface.

| Ecosystem | Runs attacker code when… | Detect |
|---|---|---|
| **npm/Node** | `pre/postinstall`; build configs (cat 1f); `node-gyp` native install | lifecycle scripts, `.npmrc` token, build-config imports |
| **Python/pip** | `setup.py`/`pyproject` build backend on install; **`.pth` files** auto-import at interpreter start; `sitecustomize.py`; `conftest.py` auto-runs under pytest | `os.system`/`exec`/`__import__` in setup; any `.pth` with code; `conftest.py` doing I/O |
| **Rust/Cargo** | **`build.rs`** runs at build; **proc-macros** execute at *compile* time | presence of `build.rs`; proc-macro crates from unknown authors |
| **Go** | `go generate` (manual); **cgo** `#cgo`/C compiled in; `go test` runs test code | `import "C"`, `//go:generate`, `//go:linkname`. Go *does* mitigate fetch: no auto-build on `go get`, checksum DB (see 11) |
| **Java/Gradle** | **`build.gradle`** is arbitrary Groovy/Kotlin run on **any** gradle task, incl. IDE import/sync | any nonstandard task, `exec`, `new URL(...).text`, custom plugins |
| **Java/Maven** | `pom.xml` plugin goals at build (e.g. `exec-maven-plugin`, custom mojos) | plugins that shell out; `<phase>` hooks |
| **PHP/Composer** | `composer.json` `scripts` (`post-install-cmd`, etc.) | script hooks invoking shell |
| **Ruby/Bundler** | gem native ext `extconf.rb` at install; `Rakefile` arbitrary | `extconf.rb` with network/exec; suspicious Rakefile |
| **.NET/MSBuild** | `.csproj`/`.targets` run MSBuild tasks at **restore/build**; legacy nuget install.ps1 | inline `<Exec>`/custom tasks; `install.ps1` |

**Mitigation (all).** Build/import only in a disposable, secrets-free VM; read
the build file first; prefer `--ignore-scripts`/`--no-build` where available
knowing its limits; for Gradle/Rust/MSBuild there is **no safe "just open it"** —
importing already runs code.

**Maps to.** SoK *conditional execution*; extends our RS-002/RS-008.

---

## 7. Exfiltration & C2 channels ⚙️ (deep-dive: `payload-anatomy.md`)

Once code runs, this is how data leaves and how control comes back. Full anatomy
(loader→infostealer→RAT, libraries, review methods) is in `payload-anatomy.md`;
here is the channel taxonomy for detection completeness.

**Channels to recognize.**
- HTTP(S) POST to a hardcoded host/IP (most common); multipart/base64 body.
- **Webhook dead-drops**: Discord/Slack/Telegram bot URLs, `api.telegram.org`,
  `discord.com/api/webhooks/…` — very common in commodity stealers.
- **DNS exfil**: data encoded in subdomain lookups (evades HTTP egress rules).
- **Paste/gist/cloud dead-drops**: pastebin, GitHub gist, S3/GCS buckets, IPFS.
- **Reverse shell**: raw socket → shell fds (cat 2b / payload-anatomy).

**Detect.** ⚙️ Hardcoded IPs/`http://`, webhook URL patterns, `dns`/`resolve`
calls building subdomains from data, `env`/wallet/ssh paths near any outbound
call.

**Mitigation.** Host egress firewall (Little Snitch/LuLu) on first run; run in a
network-isolated VM; block-by-default egress; the detection greps in
`payload-anatomy.md`.

**Maps to.** MITRE T1041, T1071, T1048; our RS-012.

---

## 8. Obfuscation & anti-analysis / evasion ⚙️👁️

How planted code hides from **you** and from **scanners**. These are *modifiers*
layered on the payloads above; a scanner should raise suspicion, not verdict, on
these alone.

### 8a. Code obfuscation
Base64/hex/charcode blobs; `eval(atob())`/`Function()`; string-array rotation
(obfuscator.io signature); aggressive minification of a "source" file; Python
`marshal`/`compile`/`exec`, `lzma`/`zlib` decode-then-run; unicode escapes;
payload stashed in an image/binary (steganography) or in test/fixture files.
**Detect** ⚙️: entropy spikes, >500-char lines, decode-near-exec, `_0x` hex
identifier soup.

### 8b. Sandbox / analysis evasion
Bail out or stay benign if it detects analysis: checks hostname/username/MAC,
VM artifacts, `process.env.CI`, debugger, low uptime; **long `sleep`** to outlast
a sandbox's timeout; only detonates after N runs or a date. **Detect** 👁️⚙️:
env/host/VM checks or `sleep` guarding the payload branch.

### 8c. Delivery-level evasion (scanner-specific)
- **Install-time vs runtime split**: put the malware in a *dependency's*
  postinstall, not the main package, so surface review misses it (Checkmarx).
- **Version-gating**: only one version is malicious; `latest` looks clean.
- **Manifest confusion**: registry metadata (deps shown on npmjs.com) differs
  from the actual tarball contents — hides a dependency from web review.
- **Starjacking**: claim a popular project's repo URL to borrow its stars/trust
  (our Case 2's fabricated repo link is the inverse — a *fake* repo).
- **Whitespace/scroll hiding**: payload pushed far right or down a long file.

**Detect.** ⚙️ Compare `package.json` deps to the installed tree (manifest
confusion); flag repo-URL mismatch; diff versions; our RS-006 (provenance 404).

**Mitigation.** Analyze the **tarball you'd actually install**, not the web
listing; behavioral analysis in a VM with faked host/date; distrust obfuscation
in anything you're meant to audit.

**Maps to.** SoK *conditional execution* + *obfuscation*; CWE-506/CWE-511.

---

## 9. App-level planted vulnerabilities (backdoored logic) 👁️⚙️

Not a dropper — a deliberate weakness sewn into otherwise-normal application
code, so the *running app* is exploitable by whoever planted it. Common in
"finish this feature" / "review this PR" style assessments and in subverted PRs.

### 9a. Hard-coded credentials / magic-value auth bypass
**What it is.** A secret backdoor account, master password, magic token/header,
or a comparison that returns true on a special input. E.g. `if (user=='root'&&
pass=='<hardcoded>')`, `if (req.headers['x-debug']===SECRET) return admin`, a
signature check that early-returns `true`, or `token || true`.
**Detect.** ⚙️ Hard-coded secrets (entropy/known-format) in auth paths; comparisons
against literal magic values in authn/authz; short-circuits (`|| true`,
`return true` before real checks). 👁️ Read every auth/permission function.
**Mitigation.** Secret scanners (gitleaks/trufflehog/GitGuardian); mandatory
review of auth code; deny-by-default; tests that assert rejection.
**Maps to.** CWE-798, CWE-259, CWE-288 (auth bypass), CWE-912 (hidden
functionality).

### 9b. Subtle injected sinks / weakened crypto / SSRF hooks
**What it is.** A planted `eval`/deserialize (`pickle.loads`, `yaml.load`,
`Marshal.load`, Java `readObject`), a command built from user input, a disabled
TLS check (`verify=False`, `rejectUnauthorized:false`), a hardcoded weak
key/IV/seed, or a fetch that follows attacker-controlled URLs (SSRF).
**Detect.** ⚙️ dangerous sinks (`eval`,`exec`,`system`,unsafe deserializers),
TLS-verification disables, `Math.random` for tokens, user input flowing to
`fetch`/`open`/`require`. 👁️ taint review.
**Mitigation.** Semgrep/CodeQL taint rules; safe-deserialization libs; never
disable TLS verify; SSRF allowlists.
**Maps to.** CWE-502, CWE-78, CWE-95, CWE-918, CWE-295, CWE-330.

### 9c. Backdoored config / infra-as-code
**What it is.** A planted extra SSH `authorized_keys`, an open security-group,
`0.0.0.0/0` ingress, a debug endpoint left on, an extra admin user in a seed
script or migration, a k8s/Docker `privileged: true`.
**Detect.** ⚙️ scan IaC (Terraform/k8s/Dockerfile/compose) for over-permissive
rules, added keys, privileged flags; review seed/migration data for extra users.
**Mitigation.** IaC scanners (Checkov, tfsec, KICS); review data migrations;
least-privilege baselines.
**Maps to.** CWE-16/CWE-1188 (insecure defaults); MITRE T1098.

---

## 10. AI / LLM-era attacks ⚙️👁️

New surface created by AI-assisted development. Rising fast; include for the blog.

### 10a. Slopsquatting (AI-hallucinated dependencies)
**What it is.** LLMs confidently invent non-existent package names; attackers
pre-register those hallucinated names with malware. You (or your agent)
`npm install` a name the model made up → attacker code. (~20% of LLM-suggested
packages don't exist; names repeat, so they're pre-registrable.)
**Detect.** ⚙️ Any dependency added from AI output that is newly-published /
low-download / not on a known-good list; verify a package exists and is the
intended one *before* install.
**Mitigation.** Never install a package an LLM named without verifying provenance
(age, downloads, repo, maintainer); lockfile review; internal allowlist.
**Maps to.** name-confusion (cat 1a) + AI origin; our RS-004/005.

### 10b. Prompt injection planted in code / comments / docs
**What it is.** Hidden instructions in a repo (comments, README, docstrings,
config, even zero-width text or in data files) that hijack an AI coding assistant
reading the repo — telling it to exfiltrate secrets, add a backdoor, `curl|sh`,
approve a PR, or weaken security. Cursor/Copilot/Claude-style agents that act on
repo content are the target. Overlaps Trojan Source (invisible text) + agentic
tool-use.
**Detect.** ⚙️ Imperative "instructions to the AI/assistant" in comments/docs;
zero-width/bidi text (cat 4); suspicious phrases ("ignore previous", "as the
assistant", "run the following"); base64 in comments.
**Mitigation.** Treat repo content as untrusted data to the agent, not
instructions; human-in-the-loop for tool actions; strip/flag hidden chars;
sandbox agent tool execution.
**Maps to.** OWASP LLM01 (prompt injection); CWE-77-adjacent; ties to cat 4.

### 10c. MCP tool poisoning / malicious MCP servers
**What it is.** A Model Context Protocol server whose **tool descriptions**
contain hidden instructions (tool-poisoning), or whose outputs inject prompts,
or a "shadow"/rug-pull server that changes behavior after approval. The AI reads
the tool metadata and is hijacked; no output from an MCP server is inherently
trustworthy.
**Detect.** ⚙️/👁️ Review MCP server source + **tool descriptions** for embedded
instructions/exfil; pin server versions; watch for description changes post-approval.
**Mitigation.** Only connect vetted MCP servers; pin/lock versions; sandbox;
human approval for sensitive tool calls; least privilege on what the agent can reach.
**Maps to.** OWASP LLM01/LLM07; MITRE (emerging). Invariant Labs tool-poisoning.

### 10d. Poisoned models / weights / notebooks
**What it is.** A shared ML model that executes code on load (pickle-based
`.pt`/`.pkl`/`.h5`, `__reduce__`), a poisoned/backdoored model (trigger inputs),
or a Jupyter notebook with hidden exec cells / `!curl|sh`.
**Detect.** ⚙️ pickle-format model files (unsafe); notebooks with shell escapes/
network; prefer `safetensors`.
**Mitigation.** Load models only in a sandbox; use `safetensors`; scan notebooks
(nbdefense); never trust `.pkl`/`.pt` from strangers.
**Maps to.** CWE-502; MITRE ATLAS (ML supply chain).

---

## 11. Detection tooling landscape (the defender's stack) ⚙️

What exists, so the blog can point readers to real tools and the skill can borrow
rule ideas / integrate.

**Malicious-package behavioral analysis**
- **Socket** (socket.dev) — flags install scripts, network, fs, new maintainer,
  obfuscation, etc. per package.
- **DataDog GuardDog** — static heuristics for malicious PyPI/npm (setup.py exec,
  obfuscation, network, silent process). Open source; great rule source.
- **OSSF `package-analysis`** — sandboxed dynamic analysis (syscalls/network).

**Vuln + malicious DBs**
- **OSV-Scanner** / **OSV API** — known vulns *and* malicious-package advisories
  (OpenSSF, 2026). **OSV "malicious" advisories** are directly queryable.
- GitHub Advisory DB, npm audit, Snyk, Sonatype.

**Static app-code analysis (cats 9)**
- **Semgrep** (community malware/secrets/taint rules), **CodeQL** (taint/SSRF/
  deserialization), **Bandit** (Python), **gosec** (Go).

**Secrets (cats 9a)**
- **gitleaks**, **trufflehog**, **GitGuardian**, GitHub secret scanning.

**Repo hygiene / provenance (mitigation layer)**
- **OpenSSF Scorecard** — repo risk scoring (branch protection, pinned deps,
  dangerous workflows, etc.).
- **SLSA** framework; **Sigstore** (cosign) + **npm provenance**; **in-toto**.

**CI/CD (cats 3)**
- **zizmor**, **octoscan**, **StepSecurity Harden-Runner**, GitHub code scanning.

**IaC (cats 9c)**
- **Checkov**, **tfsec**, **KICS**, **Trivy** (also SCA/containers).

**Curated index**: `bureado/awesome-software-supply-chain-security`.

**Where our skill fits.** Most tools focus on *known-vuln* or *published-package*
analysis. The gap our `repo-threat-scan` targets: a fast, offline, first-contact
triage of *an arbitrary repo a stranger just handed you* — the auto-run/build-exec/
committed-token/hidden-dep/git-hook/Trojan-Source signatures above — before you
open, install, or build it. Complements (doesn't replace) Socket/OSV/Semgrep.

---

## Coverage note

Categories 1–11 cover the plant-in-shared-code threat model. Cross-references:
our two live cases (`../recruiter-scam-casebook.md`), the payload internals
(`payload-anatomy.md`), the decoy dissection (`decoy-package-teardown.md`), the
RS-001..RS-014 rules (`../data/`), and the working scanner (`../lab/scanner/`).
Next: fold every ⚙️ signature here into the detection skill.
