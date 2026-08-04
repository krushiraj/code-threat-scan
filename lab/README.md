# Safe lab: how recruiter-assessment malware executes

These demos let you *see* the exact execution mechanisms from both cases, without
any risk. Every demo is **defanged**: instead of stealing anything or contacting
a network, it writes a harmless canary file named `PWNED_*` and prints a line. If
a canary appears, real malware would have run **at that same moment**.

This is deliberately the opposite of a weapon. It answers "what would happen?"
by proving *when* attacker code gets control — which is the whole lesson — while
doing nothing harmful.

## What is NOT here (on purpose)

No credential harvesting, no file exfiltration, no network beacon, no obfuscation
or detection-evasion. If you want to understand what real payloads *target*, read
`../blog/decoy-package-teardown.md` ("What we could NOT determine") and
`../blog/mitigations.md`. Understanding the target list is defensive; shipping
working code to hit it is not, so this lab stops at the trigger.

## The three triggers

| Dir | Mechanism | Real-world case | Fires on |
| --- | --- | --- | --- |
| `01-git-hook/` | `.git/hooks/*` shipped in an archive | Case 1 (Company A) | `git checkout`, commit, merge, rebase, push, auto-gc |
| `02-postinstall/` | `package.json` `postinstall` | classic npm lure | `npm install` |
| `03-build-config/` | code in `tailwind.config.js` etc. | Case 2 (Company B) | `npm run dev`, `next build` — **survives `--ignore-scripts`** |

## Run them

Each directory has its own `run.sh` that sets up the demo in a throwaway temp
dir, triggers it, shows the canary, and cleans up. They are self-contained and
safe:

```sh
cd 01-git-hook   && ./run.sh
cd 02-postinstall && ./run.sh
cd 03-build-config && ./run.sh
```

## The scanner

`scanner/scan.sh` implements the automatable detection rules from
`../data/recruiter-scam-findings.json` (RS-001..RS-011). Point it at any
recruiter-supplied repo *before* you run anything:

```sh
scanner/scan.sh /path/to/suspicious-repo
```

It is read-only. It never installs, builds, or executes the target.
