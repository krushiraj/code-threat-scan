# Mitigations: surviving fake-recruiter code assessments

Layered defences, from "you have five minutes and a suspicious repo" up to
ecosystem-level fixes. Grounded in the two confirmed cases
(`recruiter-scam-casebook.md`) and the teardown (`decoy-package-teardown.md`).

The one framing to keep: **the attacker's goal is to get code running on your
machine. Every mitigation is about denying or containing execution.**

---

## Tier 0 — before anything touches your machine (individual, 5 minutes)

The highest-leverage checks. Most are one command.

1. **Never `git clone` a recruiter repo. Download a tarball/zip.** A clone lets
   you inspect before checkout; a shipped archive can carry armed `.git/hooks`.
   For GitHub: `gh api repos/OWNER/REPO/tarball/BRANCH > repo.tgz` then
   `tar tzf repo.tgz` to list without extracting.
2. **Run the scanner** (`lab/scanner/scan.sh`) or do its checks by hand:
   - `.git/hooks/*` non-sample files present? → **stop.**
   - `.npmrc` / `.yarnrc` containing `_authToken`? → **stop.** No legitimate
     assessment ships a registry credential.
   - Build configs (`tailwind/next/vite/webpack/postcss.config.*`) that
     `require()`/`import` a third-party module? → **treat as executable.**
   - Lockfile missing or gitignored? → resolution is attacker-controlled.
3. **Vet every dependency's provenance** (one registry request each):
   - First-published date near the day you received the repo → red flag.
   - Single version with an inflated number (e.g. jumps in at 2.0.6) → red flag.
   - Declared homepage/repo that 404s → fabricated → red flag.
   - Any dependency that 404s unauthenticated → unauditable → **stop.**
4. **Verify the org, not the person.** GitHub org creation date and public-repo
   count; npm publisher email domain; whether the company domain matches the
   recruiter's email. A days-old org with zero public repos is a tell.
5. **Treat LinkedIn "works here" badges as worthless.** They are self-reported.
   In Case 1 that badge single-handedly overrode four correct red flags.

If anything in tiers 0.1–0.3 trips, you are done. Do not "just try it in a VM to
be sure" — decline and report.

## Tier 1 — if you must actually run it (individual, contained execution)

Only after Tier 0 is clean, and only if you genuinely need to. Assume the repo
is hostile anyway.

- **Disposable VM or container with no secrets and no network to your LAN.** Not
  your daily driver. No SSH keys, no cloud creds, no wallets, no browser
  profile mounted. Snapshot before, revert after.
- **`npm ci --ignore-scripts`** to install — but understand its limit:
  `--ignore-scripts` blocks `pre/postinstall` **only.** It does **not** stop
  build-time execution (`next build`, `vite`, a `tailwind.config.js` plugin).
  Case 2 runs entirely at build time; `--ignore-scripts` would not have helped.
  Demo `lab/03-build-config` proves this.
- **Egress monitoring.** Watch outbound connections during install *and* build.
  A CSS plugin phoning a bare IP is the whole game.
- **Never run build/dev on the host to "preview" it.** That is exactly the
  trigger.
- **Rotate anything the VM could have seen** if you deviate from the above.

## Tier 2 — standing personal hygiene

- Keep wallets, SSH keys, and cloud creds off any machine you use to evaluate
  assessments. Physical or VM separation.
- A dedicated, secret-free "assessment" VM you revert after each use.
- Package-manager defaults: set `ignore-scripts=true` in your global `.npmrc`
  for evaluation environments (accepting you must opt in per real project).
- Browser wallet extensions in a separate browser profile from any dev work.

## Tier 3 — tooling (what to build; this is your security project)

The automatable detection rules (`data/recruiter-scam-findings.json`,
`RS-001..RS-011`) are already implemented in `lab/scanner/scan.sh`. Productize:

- **A pre-flight CLI/CI action**: point it at a repo, get a critical/warn report,
  exit non-zero on critical. (The scanner is the seed.)
- **Build-config static analysis** (RS-008) is the differentiator. Most tools
  stop at install scripts. Flag any third-party `require()`/`import` reachable
  from `tailwind/next/vite/webpack/rollup/postcss.config.*`, and any dynamic
  `require`/`import()` inside them.
- **Provenance scoring** (RS-004/005/006/007): package age, version count,
  homepage/repo liveness, public resolvability — as a composite risk score.
- **Recruiter-repo mode**: strictest defaults, no network install, report-only.
- **IOC feed**: ingest `data/iocs.csv`; warn on known-bad packages/orgs/IPs.

## Tier 4 — ecosystem (what the platforms should do)

- **npm**: flag/quarantine packages that (a) depend on a non-public package while
  shipping install instructions that expect a token, or (b) are brand-new,
  single-version, with 404 provenance. Detect and auto-revoke tokens committed
  to public/shared repos (already done for some patterns; widen it).
- **GitHub**: friction or a warning when a days-old, zero-public-repo org adds
  outside collaborators to a private repo, or ships `.npmrc` tokens.
- **Registries generally**: surface "first published" and "version count"
  prominently; make provenance (Sigstore attestation) the default, so a package
  with a fabricated repo is visibly unverified.

## Tier 5 — awareness (evangelism)

This is where the blog earns its keep. The message that generalises:

- The delivery mechanism changes (git hooks → npm → whatever is next). **Teach
  the setup, not the mechanism**: unsolicited recruiter, real company's name,
  days-old infrastructure, polished assessment, a mandatory step that runs code.
- Kill the two dangerous myths:
  1. "It's from a real company / verified person, so it's safe." Names and
     badges are cheap to borrow.
  2. "`--ignore-scripts` makes installs safe." It does not cover build-time
     execution.
- Give job seekers a script they can actually run before an assessment
  (the scanner) and a safe way to *see* the risk (the lab).

---

## Quick reference card

```
BEFORE running any recruiter code, STOP if ANY of these are true:
  [ ] archive contains .git/hooks with non-sample files
  [ ] .npmrc / .yarnrc contains an auth token
  [ ] a dependency 404s without authentication
  [ ] a build config require()s / imports a third-party module
  [ ] a dependency was first published near the day you got the repo
  [ ] a dependency's declared homepage or repo 404s
  [ ] the hosting org is days old with no public footprint

Remember:
  - download tarballs, never `git clone`
  - `--ignore-scripts` does NOT stop build-time execution
  - LinkedIn "works here" badges prove nothing
  - verify the role via the company's real careers page, out of band
```
