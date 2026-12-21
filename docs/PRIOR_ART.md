# Prior art

Checked on 2026-12-21, before building the v0.2 upgrades. The question for each upgrade: does a good tool already do this, and if so, should peekleak build it, integrate with it, or leave it alone?

The short version: **none of the six upgrades is new on its own.** Headless crawling, Supabase/Firebase probing, source recovery, API checks, GitHub Actions and SARIF all exist in other tools. What we did not find is one tool that does them together, from a single URL, for the apps AI builders ship, while staying strictly read-only, learning only counts, and publishing its accuracy. That combination is where peekleak can lead. Where a mature tool is clearly better at a single job, peekleak says so and points to it.

## 1. Headless browser crawl

| Tool | What it does | Notes |
|---|---|---|
| [Katana](https://github.com/projectdiscovery/katana) (ProjectDiscovery, MIT) | Crawler with a headless mode, XHR capture (`-xhr`) and a secrets knowledge base (`-kb-secrets`, optional live validation) | The strongest general crawler. Not tuned for SPA backends (Supabase, Firestore) and doesn't reason about what a key can reach. |
| [ZAP baseline scan](https://www.zaproxy.org/docs/docker/baseline-scan/) + action-baseline | Passive DAST from a URL, AJAX spider, GitHub Action | Broad header/cookie checks; secrets and backend rules are not its focus. Needs Docker. |
| lonkero (Bountyy) | Headless crawl with network interception, many modules, SARIF | Proprietary license, paid tiers, accuracy figures without published method. |

**Decision: build, narrowly.** peekleak drives a real Chrome over the DevTools protocol with no extra dependency (Node's built-in WebSocket), records every script and every request the app makes as it loads and as same-site routes are visited, and feeds that into the existing detectors. It does not click buttons, fill forms or log in: those turn a passive check into an active one. Katana remains the better tool for large-scale crawling.

## 2. Read-only proof of open Supabase / Firebase data

| Tool | What it does | Notes |
|---|---|---|
| vibeleak (techdevfun, TypeScript) | From a URL: finds the Supabase URL and anon key, lists tables from the PostgREST OpenAPI, `GET` with `limit=1` per table, tries bucket listing | Supabase only, static fetch (10 scripts), keeps a 0/1 "rows visible" flag. Not on npm at the time of checking. |
| [SymbioticSec vibe-scanner](https://github.com/SymbioticSec/vibe-scanner) | 62 rules over Supabase migrations or the Management API | Needs project access; complements a URL scan. |
| firebomb (ModernPentest) | Firebase pentest toolkit from a URL, bundle or HAR | Tests write access and creates test users; a pentest tool, not a safe owner check. |
| vibeappscanner, vibe-eval, scanvibe | Commercial URL scanners for Supabase/Firebase apps | Closed source, methods not published. |
| Supabase Security Advisor | Lints from inside the project | Needs dashboard access. |

**Decision: peekleak already had this (owner-gated, `HEAD` with `Prefer: count=exact`, Firestore name-only reads, RTDB `shallow`).** The upgrade makes it see more and prove more without reading more: table, RPC, bucket and collection names observed in the browser's real traffic, Supabase GraphQL (`pg_graphql`) exposure, per-bucket object counts, and a clear "what a stranger can read" table with counts and no records. No write probes, ever.

## 3. Source rebuild (source maps, exposed `.git`)

| Tool | What it does |
|---|---|
| [unwebpack-sourcemap](https://github.com/rarecoil/unwebpack-sourcemap), sourcemapper, webpack-sourcemap-unpacker | Write the original source tree out of source maps |
| git-dumper, [goop](https://github.com/nyancrimew/goop), [GitTools](https://github.com/internetwache/gittools) | Download an exposed `.git` and check it out |
| TruffleHog, Gitleaks | Scan a repository and its history for secrets |

**Decision: integrate the idea, not the tools.** peekleak already scanned `sourcesContent`. The upgrade can save the recovered tree (`--save-sources`) and, for owners only, rebuild an exposed `.git` from loose objects and pack files in memory and scan every reachable file and commit message with peekleak's validators. For a full forensic dump of someone's own repo, git-dumper plus TruffleHog is still the deeper option.

## 4. API surface mapping

| Tool | What it does |
|---|---|
| jsluice (Bishop Fox) | Extracts URLs, paths and secrets from JavaScript using a syntax tree |
| LinkFinder, xnLinkFinder | Regex endpoint extraction from JS |
| graphw00f, clairvoyance, InQL | GraphQL fingerprinting, schema recovery without introspection |
| Corsy, CORScanner, nuclei templates | CORS misconfiguration checks |

**Decision: build a small, low-noise set.** peekleak maps the endpoints the app itself calls (observed in the browser, plus what the bundles reference) and runs three read-only checks on them: GraphQL introspection open, CORS that reflects any origin with credentials, and JSON read endpoints that answer without credentials. No fuzzing, no write methods, no schema brute force. Deeper GraphQL work belongs to the tools above.

## 5. Real-world accuracy benchmark

We found **no published precision/recall for URL-based scanners of AI-built apps.** Vendor pages quote false-positive rates without a method or dataset. Academic secret-detection benchmarks (for example SecretBench) cover source repositories, not deployed web apps.

**Decision: lead here.** Publish a reproducible benchmark of local fixture apps that mirror real misconfigurations (open and closed RLS, Firebase test-mode rules, source maps, `.git`, open GraphQL, loose CORS), with labelled ground truth, per-check precision and recall, and a plain statement of what it does and doesn't prove. Third-party sites are never scanned without their owner's consent.

## 6. GitHub Action and SARIF

| Tool | Notes |
|---|---|
| zaproxy/action-baseline | DAST action, issue reports |
| nuclei, TruffleHog, Gitleaks actions | SARIF or annotations for code scanning |

**Decision: build.** peekleak already wrote SARIF; the upgrade validates it against the SARIF 2.1.0 schema, adds stable fingerprints and rule help, and ships a composite action so `uses: saiarung27/peekleak@v0` scans a deployed preview URL and uploads results to code scanning.
