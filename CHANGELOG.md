# Changelog

## 0.1.0 (unreleased)

First version.

- Passive scan of a page, its scripts, imported chunks and source maps: 34 detection rules with provider-specific validation, seven de-obfuscation passes, placeholder filtering.
- 40 exposed-file probes with soft-404 detection.
- Supabase and Firebase project discovery.
- Ownership proof by file or DNS TXT record; read-only deep checks of Supabase tables, functions, storage and sign-up settings, Firebase RTDB, Firestore and Storage, and AI key liveness.
- Text, compact, JSON and SARIF output; exit codes for CI; local web page (`peekleak serve`).
- Accuracy benchmark: 2,028 planted secrets, 560 MB of real npm package code.
