# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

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
