# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.2.0] - Unreleased

### Added

- **Real browser crawl.** When Chrome, Chromium or Edge is installed, the app is loaded in headless Chrome (driven over a pipe, no extra dependency) and up to 8 same-site pages are visited. Every script it runs and every request it makes are recorded and scanned. Writes the app attempts are recorded and blocked. All browser traffic goes through an internal proxy with the private-address guard and budgets. `--browser auto|on|off`, `--chrome`, `--max-pages`.
- **Rows sent to every visitor:** Supabase and Firestore (REST) data the page loads without login, with row counts and column names (never values), high when columns look personal.
- **API surface:** a map of endpoints the app calls or names in code; personal fields sent to anonymous visitors; with `--deep`, CORS that echoes any origin with credentials, GraphQL introspection (GET only), and one anonymous GET to code-only endpoints that don't look like actions.
- **Exposed `.git` rebuilt** (deep): loose objects and pack files with deltas, 50 commits, every file version and commit message scanned.
- Deep Supabase checks use names seen in the browser and list column names of open tables.
- **Pre-deploy folder scans:** `peekleak <folder>` scans only the public part of Vite, CRA, Next.js, Nuxt, SvelteKit, React Router, Astro and Vercel build outputs, offline.
- **GitHub Action** (`uses: saiarung27/peekleak@v0`): runs from its own checkout, job summary, SARIF upload, fail threshold.
- **Noise controls:** stable finding keys, `.peekleak.json` suppressions with required reasons and expiry, `--baseline` / `--write-baseline`, proven findings ranked first.
- **`peekleak monitor`:** several sites from `.peekleak.json`, only new findings reported, small state file without secrets.
- `--sarif-file`, `--json-file`, `--summary-file` (Markdown), `--save-sources`.
- SARIF: repo-relative paths, stable fingerprints, `security-severity`, rule help; validated against the SARIF 2.1.0 schema in CI.
- Whole-app benchmark (`npm run bench:web`): 19 labelled local apps, static vs browser.
- `docs/PRIOR_ART.md`: what other tools do and where peekleak fits.

## [0.1.0] - Unreleased

First public version.

### Added

- Passive scan of a page, its scripts, imported chunks and source maps: 34 detection rules with provider-specific validation, seven de-obfuscation passes, placeholder filtering.
- 40 exposed-file probes with soft-404 detection.
- Supabase and Firebase project discovery.
- Ownership proof by file or DNS TXT record; read-only deep checks of Supabase tables, functions, storage and sign-up settings, Firebase RTDB, Firestore and Storage, and AI key liveness.
- Text, compact, JSON and SARIF output; exit codes for CI; local web page (`peekleak serve`).
- Accuracy benchmark: 2,028 planted secrets, 560 MB of real npm package code.
- Connection-time address checks: a scan of a public site refuses to connect to private, loopback, link-local (cloud metadata) or reserved addresses, including names that start resolving there mid-scan. `--allow-private` for internal sites with ordinary names.
- `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` support.
- Terminal output escapes control characters and bidi overrides from scanned content.
