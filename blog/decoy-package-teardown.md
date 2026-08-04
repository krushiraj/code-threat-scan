# Teardown: `animatecss-tailwind-adapter@2.0.6`, a decoy npm package

A technical dissection of the decoy package from Case 2 (Company B). This is the
half of the attack we *can* fully analyse, because the package is public. The
real payload lives in a second, non-public package that only the leaked token
can fetch — we deliberately did not retrieve it (that would mean authenticating
as the attacker). npm Security has been asked to pull and analyse it.

The interesting thing about this package is that **there is nothing wrong with
its code.** No obfuscation, no `eval`, no network calls, no install hooks. It is
a clean, working Tailwind plugin. That is the whole point. The maliciousness is
*architectural*, not *textual* — it lives in one `require()` line and a README
paragraph.

## Identity

| | |
| --- | --- |
| Name | `animatecss-tailwind-adapter@2.0.6` |
| Publisher | `grant587holloway` / <attacker-email-redacted> |
| Published | 2026-07-28 (single version; only package by this account) |
| Tarball SHA-256 | `2d10e3d2338383210638e2f2853cc9c0ee77e75eb998963e1157eef821bfd722` |
| npm integrity | `sha512-xUYmRvcpcrc2Q5VT6muogMpOmHsXRdNo/cd87vXrZA0hziavzvHlJu9s6BRvP1/5yUa3mU8yJXFEiddLwLGDyw==` |
| Claimed author | `sericpieap` (GitHub user does not exist) |
| Claimed repo/homepage | both 404 |

Per-file SHA-256:

```
20e81b81c7159113da0ccb22e94609edc7f06e0dd87dfd6b8c79fd1e139bb814  LICENSE
1580ff06a09f8cb3d93ce6d6d486f34219482842186a5c8d2035cf3bd0541a2f  package.json
56addb48d2e242dc9f340b01ff508283638f8ffd525c39095f6e531b7a5b94ef  plugin.js
ff3042603cabf88bb9b1e202c006e611ff54a57b27347fb6e44362609a346acc  README.md
262bc681c8ff7481242fb0133d2b4120c87a1f3fe50787b7315a696909a26ced  src/catalog.js
455a9111b830f58c277283cdcd2c2626f950ceda01109a95e2217dd5a961058d  src/config.js
57570aa9b61e15c73a9b73d4a5175c61326b176743313b1e604ddba5e900b98f  src/motion.js
d1e9c85537a82e394e98091f4ce4206fb96ddb12fea704401ee67398c33a4286  src/styles.js
```

(The tarball's internal file mtimes read `1985-10-26`. That is **not** a red
flag — it is npm's standard reproducible-build normalization, present in every
package. Worth stating so nobody chases it.)

## Structure

```
plugin.js            entry; exports the Tailwind plugin factory
src/config.js        option validation (strict, well-written, benign)
src/catalog.js       parses installed animate.css, benign
src/styles.js        builds the CSS objects, benign
src/motion.js        <-- the hinge: requires the hidden package
```

Eight files, ~16 KB unpacked. Seven are exactly what they claim to be.

## The hinge: `src/motion.js`

The entire malicious mechanism is this file, and specifically line 5 plus the
call in `buildMotionBase`:

```js
'use strict';

const postcss = require('postcss');
const postcssJs = require('postcss-js');
const postcssAnimateUtils = require('@aaron205whitmore/postcss-animate-utils'); // <-- hidden payload

function toPostcssOptions(config) {
  return { /* ...benign-looking option mapping... */ };
}

function buildMotionBase(config) {
  const processor = postcss([postcssAnimateUtils(toPostcssOptions(config))]); // <-- invoked here
  const result = processor.process('', { from: undefined }).sync();
  return postcssJs.objectify(result.root);
}

module.exports = { buildMotionBase, toPostcssOptions };
```

`postcssAnimateUtils(...)` calls the hidden package's exported function, which
returns a PostCSS plugin object. `.process('').sync()` then runs it. So the
attacker's code executes the moment `buildMotionBase` is reached — regardless of
what the payload pretends to do with CSS.

## The trigger chain, end to end

```
tailwind.config.js
  └─ plugins: [ require('animatecss-tailwind-adapter')({...}) ]   // repo loads the decoy
        └─ plugin.js  keyframeTailwindPlugin()
              └─ src/styles.js  buildStyles()
                    └─ src/motion.js  buildMotionBase()
                          └─ require('@aaron205whitmore/postcss-animate-utils')  // hidden payload
                                └─ postcssAnimateUtils(options)  → attacker code runs
```

The top of that chain fires on **`next build`** and **`npm run dev`** (Next.js
compiles Tailwind). No `postinstall`. This is why the standard advice —
`npm install --ignore-scripts` — does **not** protect against it. Install
scripts never run; the code runs at *build* time, as a normal part of compiling
CSS.

## Why the wrapper is clean (and why that is the lesson)

A reviewer who opens this package sees idiomatic, well-tested code with strict
input validation and a thorough README. Nothing trips the usual heuristics:

- no `eval` / `new Function`
- no `child_process` / `exec`
- no `http` / `fetch` / bare-IP URLs
- no base64 blobs
- no `postinstall` / `preinstall`
- no minified or obfuscated files

Every one of those checks passes, because the weapon is not in this package. It
is one `require()` away, in a package the reviewer cannot even fetch. **You
cannot audit your way to safety by reading the dependency you were handed. You
have to audit the dependency *graph* and the *provenance*.**

## The README is part of the exploit

The single most instructive artifact is the README's "Migration from 1.x"
section:

> `@aaron205whitmore/postcss-animate-utils` now processes global timing options
> and is installed automatically.

The malicious dependency is **documented as a feature.** A candidate who notices
the odd scoped dependency and goes looking for an explanation *finds a
reassuring one, written by the attacker.* This is craft. It anticipates the
diligent reviewer and disarms them.

The rest of the README (installation, a full options table, generated-utility
examples, an aliases section, a catalog API) exists for the same reason: to make
the package feel mature and real. It describes a `1.x` that never existed.

## What we could NOT determine (and why)

- **The payload's actual behavior.** `@aaron205whitmore/postcss-animate-utils`
  returns 404 unauthenticated; retrieving it needs the attacker's leaked token.
  We did not use it. Based on public reporting of this campaign family
  ("Contagious Interview" / fake-recruiter npm lures), payloads of this shape
  typically enumerate and exfiltrate: crypto wallet files and browser wallet
  extensions, keychains/credential stores, SSH keys, `.env` files, and browser
  saved-password/session databases, often followed by a second-stage
  RAT/loader. That is *inference from the campaign*, not observation of this
  sample.
- **How many victims.** Unknown. Case 1's `id=402` counter suggests the operator
  runs numbered campaigns at some scale.

## Indicators (this package)

```
npm  animatecss-tailwind-adapter@2.0.6
npm  @aaron205whitmore/postcss-animate-utils   (hidden payload, do not fetch with the leaked token)
user grant587holloway  /  <attacker-email-redacted>
token npm_REDACTED_TOKEN   (leaked; assume live until revoked)
sha256 2d10e3d2338383210638e2f2853cc9c0ee77e75eb998963e1157eef821bfd722   (tarball)
identity sericpieap   (fabricated author + nonexistent GitHub user)
```
