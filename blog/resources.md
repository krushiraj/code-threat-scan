# Resources: annotated sources for the threat catalog

Authoritative references, tools, and incident writeups backing `threat-catalog.md`.
Annotated so the blog can cite precisely and the skill can borrow rule ideas.

## Taxonomies & academic

- **SoK: Taxonomy of Attacks on Open-Source Software Supply Chains** — IEEE S&P
  2023 (Ladisa, Plate, Ponta, et al.). 107 attack vectors across 6 top-level
  categories; the canonical framework. https://ieeexplore.ieee.org/document/10190345
  (open PDF via arXiv 2204.04008).
- **Backstabber's Knife Collection** — Ohm, Plate, Sykosch, Meier (DIMVA 2020).
  Analysis of 174 real malicious npm/PyPI/RubyGems packages; install-time vs
  runtime, obfuscation, targeted data. Dataset:
  https://dasfreak.github.io/Backstabbers-Knife-Collection/
- **Risk Explorer for Software Supply Chains** — Endor Labs/SAP interactive
  taxonomy viz. https://sap.github.io/risk-explorer-for-software-supply-chains/
- **Software supply chain: A taxonomy of attacks, mitigations and risk** —
  Gokkaya et al., 2026 survey (ScienceDirect S2214212625003606).

## Ecosystem / vendor writeups

- Endor Labs — "Exploring Risk: Understanding Software Supply Chain Attacks"
  (readable SoK walkthrough). https://www.endorlabs.com/learn/exploring-risk-understanding-software-supply-chain-attacks
- JFrog — "Malicious packages: security threats in your software supply chain."
- Snyk — recurring PyPI/npm typosquat malware reports.
- Checkmarx — supply-chain attack vectors, real examples, mitigation.

## CI/CD

- StepSecurity — "GitHub Actions Pwn Request Vulnerability" (concrete
  `pull_request_target` exploit + mitigations).
  https://www.stepsecurity.io/blog/github-actions-pwn-request-vulnerability
- Datadog Security Labs — "The case for GitHub Actions security after recent
  supply chain attacks." https://securitylabs.datadoghq.com/articles/case-for-github-actions-security/
- GitHub — hardening `actions/checkout` against pwn-request patterns.
- Tools: `zizmor`, `octoscan`, StepSecurity Harden-Runner.

## Trojan Source / Unicode

- Boucher & Anderson (Cambridge) — "Trojan Source: Invisible Vulnerabilities"
  (CVE-2021-42574 bidi, CVE-2021-42694 homoglyph). https://trojansource.codes
- Red Hat RHSB-2021-007; NVD CVE-2021-42574.

## AI/LLM-era

- Trend/Endor/Aikido/Contrast/Fossa — "Slopsquatting": LLMs hallucinate package
  names attackers pre-register. https://www.endorlabs.com/learn/slopsquatting-when-ai-agents-hallucinate-malicious-packages
- (to expand: prompt injection in code/comments, poisoned models, MCP tool risks)

## Detection tooling (to expand in category 11)

- **Socket** — behavioral package analysis (install scripts, network, new
  maintainer). https://socket.dev
- **OSSF package-analysis** / **OSV-Scanner** — sandboxed dynamic + vuln DB.
- **Semgrep** — static rules (many community malware/secrets rules).
- **OpenSSF Scorecard** — repo hygiene scoring.
- **Sigstore / npm provenance / SLSA** — provenance & build integrity (mitigation
  layer).
- **GitGuardian / trufflehog / gitleaks** — committed-secret detection.

## Our own primary material (this repo)

- `../recruiter-scam-casebook.md` — two confirmed cases.
- `decoy-package-teardown.md`, `payload-anatomy.md` — Case 2 package + payload.
- `../data/recruiter-scam-findings.json` — RS-001..RS-013 detection rules.
- `../lab/scanner/` — working implementation of the automatable rules.

## Incident references (real hijacks, for the blog's "this is not theoretical")

- `event-stream` (2018), `eslint-scope` (2018), `ua-parser-js` (2021),
  `coa`/`rc` (2021), Birsan dependency-confusion (2021),
  `xz-utils` backdoor (2024, CVE-2024-3094), `tj-actions/changed-files` (2025).

## Editor/IDE auto-run (added iter2)

- SOC Prime — "Contagious Interview: tracking the VS Code tasks infection vector"
  (tasks.json → BeaverTail). https://socprime.com/active-threats/contagious-interview-tracking-the-vs-code-tasks-infection-vector/
- ThreatLocker — "Malicious VS Code tasks.json abuse enables multi-stage
  infostealer deployment."
- DevClass — "VS Code tasks config file abused to run malicious code" (2026-01).
- microsoft/vscode#280170 — request to warn on folderOpen tasks.

## Language-specific & static detection (added iter2)

- DataDog Security Labs — **GuardDog**: static heuristics for malicious PyPI
  packages (setup.py exec, obfuscation, network, silent-process).
  https://securitylabs.datadoghq.com/articles/guarddog-identify-malicious-pypi-packages/
  Tool: https://github.com/DataDog/guarddog (also does npm now).
- Unit 42 — "Six Malicious Python Packages in PyPI."
- Sonatype — "Top 8 Malicious Attacks Recently Found on PyPI."
- lirantal/pypi-security-best-practices.
- Go: go.dev/blog/supply-chain (checksum DB, GONOSUMCHECK, no auto-build on get);
  arXiv 2407.04442 "Identifying Software Supply Chain Attack Vectors in Go."
- Checkmarx — "New Technique Used by Attackers in NPM to Avoid Detection"
  (install-time/runtime split, manifest confusion).
- Socket — "The Landscape of Malicious Open Source Packages: 2025 Mid-Year."

## App-level backdoors, AI-era, tooling (added iter3)

App-level (cat 9):
- CWE-798 (hard-coded credentials), CWE-259, CWE-288 (auth bypass), CWE-912
  (hidden functionality), CWE-502 (unsafe deserialization), CWE-918 (SSRF).
- "From Source Code Disclosure to a Hardcoded Backdoor" (auth-bypass walkthrough).

AI/LLM-era (cat 10):
- HiddenLayer — "How Hidden Prompt Injections Can Hijack AI Code Assistants
  (Cursor)." https://www.hiddenlayer.com/research/
- Knostic — "Prompt Injection Meets the IDE."
- arXiv 2509.22040 — "Prompt Injection Attacks on Agentic AI Coding Assistants."
- Invariant Labs — "MCP Security Notification: Tool Poisoning Attacks."
  https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks
- CyberArk — "Poison everywhere: No output from your MCP server is safe."
- OWASP LLM Top 10 (LLM01 prompt injection, LLM07 tool/plugin).
- MITRE ATLAS (ML supply chain / poisoned models); prefer `safetensors` over pickle.

Tooling (cat 11):
- OpenSSF — "Detecting Malicious Packages Using the OSV API" (2026).
  https://openssf.org/blog/2026/05/20/detecting-malicious-packages-using-the-osv-api/
- OpenSSF Scorecard — https://scorecard.dev/
- bureado/awesome-software-supply-chain-security (curated index).
- Socket, DataDog GuardDog, OSSF package-analysis, Semgrep, CodeQL, Bandit,
  gosec, gitleaks/trufflehog/GitGuardian, Checkov/tfsec/KICS/Trivy, zizmor/
  octoscan/Harden-Runner, SLSA, Sigstore/cosign, in-toto.
