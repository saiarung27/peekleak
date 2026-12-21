# Design

## Goals, in order

1. **No false sense of safety, no false alarms.** A vibe coder told "critical" will rotate a key or panic. A tool that cries wolf gets ignored, and one that misses obvious leaks is worse than nothing. Both error rates are measured, not assumed.
2. **Never make things worse.** Read-only, budgeted, never prints a full secret, never fetches from hosts the user didn't point at.
3. **One command, a few seconds, no setup.** Zero runtime dependencies so `npx` is fast and the supply chain is just Node.

## Pipeline

```
URL ─► crawl ─► extract literals ─► decode variants ─► rules + validators ─► merge ─► report
         │                                                                   ▲
         ├─► probes for exposed files (soft-404 aware) ──────────────────────┤
         ├─► find Supabase / Firebase projects ──────────────────────────────┤
         └─► [owner proven] deep checks: backend access, key liveness ───────┘
```

### Crawl (`src/crawl.js`)

Starts from the page, collects `<script src>`, `modulepreload` links and inline scripts. From each script it finds further same-site chunks: static and dynamic `import`, Vite's `__vite__mapDeps` arrays, Next.js `/_next/static/` paths and webpack chunk maps. For every script it looks for a source map (the `sourceMappingURL` comment, the `SourceMap` header, then `<file>.map`), including inline data URIs, and scans `sourcesContent`, skipping files under `node_modules` so library code doesn't drown the signal. Same-site means the same host or one of its subdomains; anything else is listed in the report but not fetched.

### Browser crawl (`src/browse.js`, `src/cdp.js`, `src/egress.js`)

Many AI-built apps fetch their config and data only after JavaScript runs, and load feature chunks by paths built at run time, so no static crawler can see them. After the static crawl, peekleak starts a local Chrome/Chromium/Edge (headless, fresh profile) and drives it over the DevTools protocol through a pipe, with no library: messages are NUL-terminated JSON on file descriptors 3 and 4.

Every request is paused with the Fetch domain. Reads (`GET`, `HEAD`, `OPTIONS`) continue; writes are recorded (method, URL, body size, top-level JSON keys) and failed; images, fonts and media are skipped; a top-level navigation off the site is failed. Response bodies of scripts, documents and XHR/fetch calls are read with `Network.getResponseBody`. After each page settles (no requests in flight for 700 ms, or 15 s), the rendered DOM is captured and same-site links are queued, skipping logout/delete-style paths, up to 8 pages.

Chrome's only network route is `src/egress.js`, an HTTP proxy inside peekleak (CONNECT for https and wss, absolute-form for http). It resolves names with the same guarded lookup as everything else, connects to the checked address, counts bytes against the scan budget and requires a random per-scan credential, which the browser supplies when the proxy asks (`Fetch.authRequired`). Chrome is started so it cannot go around it: `--proxy-bypass-list=<-loopback>`, `--host-resolver-rules=MAP * ~NOTFOUND`, QUIC off, WebRTC limited to proxied UDP.

What the browser saw feeds three things: its scripts, documents and same-site or backend responses go through the same detectors as everything else (with source maps fetched for new scripts); `src/observed.js` turns Supabase and Firestore REST responses into "rows sent to every visitor" findings (counts and column names only); and `src/api.js` builds the API map.

### Build folders (`src/dir.js`)

The same detectors run offline over a build output. `publicRoots()` decides which part a host serves: the whole folder for static builds, `.next/static` and `public/` for Next.js, `.output/public` for Nuxt, `client/` when `client/` and `server/` sit side by side (SvelteKit, React Router, Astro SSR), `.vercel/output/static`. Symlinks are not followed.

### Literal extraction and decoding (`src/normalize.js`)

Running provider regexes over raw minified code works for plain keys but misses keys that bundlers or developers split and encode. So the scanner first pulls every string literal (single, double and template quotes) out of the file in one linear pass, unescapes JS escapes, and then produces bounded decoded variants:

- concatenated literals (`"sk-pro" + "j-abc…"`);
- `["a","b"].join("")` arrays;
- base64 and base64url that decode to printable text;
- reversed strings;
- `String.fromCharCode(…)` lists;
- percent-encoding.

Each variant is scanned with the same rules, and a hit records how it was hidden. Context checks (for example "is this Google key used for Gemini?") always look at the original file around the literal's position, not at the decoded fragment.

What isn't attempted: executing code, XOR or custom ciphers, and following values across files. Execution would find more, but it means running attacker-controlled code, and it would make results depend on timing and environment.

### Rules and validators (`src/rules.js`)

Every rule is anchored on a provider's own format, never on "long random string":

- prefix and length (`sk-ant-api03-…`, `gsk_…`, `xai-…`, `sk-or-v1-…`);
- embedded markers (OpenAI's `T3BlbkFJ`);
- checksums (GitHub tokens end in a base62 CRC32 of the body, so a random lookalike fails);
- decoding (Supabase keys are JWTs; the role claim decides between `service_role` = critical and `anon` = info);
- structure (private keys need a plausible base64 body, not just a header line; database URLs need a real host and a password that isn't a placeholder like `password` or `${DB_PASS}`).

Formats without a distinctive prefix (DeepSeek's `sk-` + 32 hex, Mailgun's `key-` + 32 hex, Twilio SIDs) only fire when the provider's name appears nearby. The `env-secret-var` rule is the only name-based rule: it fires on build-time variables (`VITE_`, `NEXT_PUBLIC_`, …) whose names say secret/token/password, excludes names that are public by convention (`PUBLISHABLE`, `ANON`, `SITE_KEY`, …), and requires the value to look random (Shannon entropy ≥ 3.2 bits/char).

A shared placeholder filter drops `xxxx`, `your-key-here`, `<API_KEY>`, repeated characters and similar documentation values. Severity is a property of the finding, not just the rule: a Google key is `high` next to Gemini code, `low` next to Maps or Firebase code, and `medium` otherwise.

### Merging

The same secret often appears in a chunk, its source map and an exposed `.env`. Findings are keyed by rule and a SHA-256 fingerprint of the value, so one key is one finding with its other locations attached. When two rules match the same text (an OpenAI project key also matches the generic env-var rule), the more specific rule wins.

### Exposed files (`src/probes.js`)

40 paths. Before probing, the scanner requests three random missing paths (plain, dotfile and `.zip`) and remembers what the site returns, so a single-page app that answers everything with `index.html` (status 200) isn't reported as exposing `/.env`. Each probe also has a content check (`.git/HEAD` must look like a ref, `.env` must have `KEY=value` lines, archives must start with zip or gzip magic bytes, SQL dumps must contain SQL). Only the first 64 KB is requested. A public `.env` that contains recognised secrets is critical and its secrets are reported individually.

### Ownership (`src/verify.js`)

A random token per origin, stored locally. Proof is the line `peekleak-verify=<token>` at `/.well-known/peekleak-verify.txt` (exact origin, no redirects) or in a TXT record at `_peekleak.<host>`. DNS proof isn't offered for IP addresses or localhost. Proof is checked again on every deep run; nothing is cached.

### Deep checks (`src/deep.js`)

Each check is the smallest request that answers "can a stranger do this?":

- Supabase tables come from the project's OpenAPI description (what PostgREST exposes to the anon role) plus `.from("…")` names in the code. Each gets one `HEAD` with `Prefer: count=exact`: a count means readable; zero rows is reported separately because it can mean "empty" or "protected".
- Firestore collection names come from the code (`collection(db, "…")`, `.collection("…")`); reads request one document's name only.
- A deep confirmation (Gemini enabled, key still live) replaces the passive finding for the same key instead of adding a second line.

All endpoints can be redirected (`PEEKLEAK_ENDPOINTS`) so tests and the demo run against a local mock and never touch real services.

### Keys, suppressions and baselines (`src/triage.js`)

A finding's key is `rule:fingerprint` for secrets, otherwise `rule:path` with the origin, query and build hashes removed (`/assets/index-*.js`), so it is stable across rebuilds and preview hosts. Suppressions match a key, a fingerprint, or a rule plus a path glob, and need a reason. Baselines are lists of keys.

### Exposed `.git` (`src/gitdump.js`)

HEAD, the branch ref (or `packed-refs`), then commits, trees and blobs from loose objects (`objects/xx/…`, zlib) or, when one is missing, from the packs listed in `objects/info/packs` (index v2 for offsets, offset and reference deltas applied with bounds checks). Up to 50 commits and 3,000 objects within the request budget.

## Measuring accuracy (`bench/`)

`bench/web.js` scans 22 labelled local apps end to end, static and with the browser; see `bench/WEB_RESULTS.md`. The rest of this section is about the secret-detection benchmark.


- **Positives.** 26 key types, each generated in its provider's documented format (with valid checksums and JWT structure where applicable), embedded in 14 realistic hiding styles: 2,028 planted secrets plus 156 XOR-encrypted ones that are expected to be missed. Each positive file must produce exactly the expected finding; any extra finding counts as a false positive.
- **Real negatives.** 26 pinned npm packages (31,310 files, 560 MB) chosen because they are the code AI-built apps actually ship or depend on: React, Next.js, the Firebase, Supabase, OpenAI, Anthropic, Google GenAI and AWS SDKs, TypeScript, Monaco, MUI and others. Any finding above `info` is a false positive.
- **Hard negatives.** Hand-written near-misses: documentation placeholders, redacted keys in UI text, publishable keys, JWTs that aren't Supabase keys, hashes, UUIDs and subresource-integrity strings, webpack chunk hashes, base64 images, random IDs in public env vars, database URLs with placeholder passwords, a private-key header with no key, hex blobs that start like keys, and text that looks like Slack or Telegram tokens.

Thresholds in CI: precision and recall at or above 99%.

The main bias: positives are generated, so recall measures robustness to hiding, not coverage of real-world key formats. A labelled set of real leaks would be better, but collecting one means handling live secrets.

## Tests

94 tests, about 5 seconds, all against local servers:

- rule tests for every provider, with negatives for each;
- obfuscation tests for each decoding pass;
- end-to-end tests against a Vite-like sample app (leaky and clean variants) and a mock Supabase/Firebase/Gemini/OpenAI backend that records every request, so "read-only" and "no rows downloaded" are asserted, not hoped;
- safety tests: pathological inputs with time limits, thousands of random mutations, hostile source maps, and a property test that no output format ever contains a planted secret;
- CLI and web UI tests, including the real binary, exit codes, and host/origin/token checks;
- network safety tests: private, reserved and IPv4-embedded IPv6 addresses refused, DNS answers that turn private mid-scan refused before any connection, redirects into private addresses, CONNECT proxies and `NO_PROXY`, decompression bombs, slow and broken servers, and terminal escape sequences in scanned content.

Outside the unit tests, `scripts/pack-check.js` inspects what `npm publish` would upload and `scripts/e2e-packed.js` installs the packed tarball into a clean prefix and runs the installed command and `npx` against the sample app. CI runs both on Linux, Windows and macOS.
