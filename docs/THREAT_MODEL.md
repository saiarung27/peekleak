# Threat model

## Who this is for

People who ship web apps built with AI app builders (Lovable, Bolt, v0, Replit, Cursor) on top of backend services (Supabase, Firebase) and AI APIs. Many of them are not security engineers. The tool has to be right without them reading documentation, and must not hurt them or anyone else.

## The attacker we model

Someone with a browser and your URL. No account, no insider access, no special network position. They can:

1. Read everything your site sends to an anonymous browser: HTML, every JavaScript chunk, source maps, any file the web server will hand out.
2. Use any key they find there, from any machine, with any headers. A key restricted by HTTP `Referer` is not restricted against them.
3. Talk directly to your backend (Supabase REST, Firestore, Realtime Database, Storage) with the public keys your app ships, skipping your UI entirely.

This is the attacker behind most incidents in AI-built apps: service-role keys in bundles, AI keys called from the browser and drained, Supabase tables without row-level security, Firebase rules left in test mode, `.env` and `.git` served by misconfigured hosts.

Out of scope: attackers with credentials, server-side vulnerabilities (injection, SSRF, auth bugs), denial of service, supply-chain attacks, and anything that needs a logged-in session.

## What peekleak checks, mapped to the attacker

| Attacker step | Passive check | Deep check (owner only) |
|---|---|---|
| 1. Read what the site serves | Secrets in HTML, scripts, imported chunks and source maps; 40 commonly exposed files; source map exposure. With a browser: scripts and data the app loads at run time on up to 8 same-site pages; rows and personal fields its requests return to an anonymous visitor | Rebuild an exposed `.git` (all file versions, commit messages) |
| 2. Use keys found there | Format and validity checks on the key itself (checksums, JWT role, markers) | Gemini answers the Google key (with a forged `Referer` when needed); OpenAI/Anthropic keys still work (free "list models" call) |
| 3. Talk to the backend directly | Finds the Supabase project and Firebase config the app uses; maps the API endpoints the app calls | Tables readable with the anon key (row count and column names only), callable functions, listable buckets, open sign-up; Firebase RTDB root, Firestore collections, Storage listing; CORS that echoes any origin with credentials; GraphQL introspection (GET); anonymous GET to code-only endpoints that don't look like actions |

## Risks the tool itself creates, and how it handles them

**It could become an attack tool.** Passive mode only fetches what any browser fetches, from the target's own site, so it gives an attacker nothing they don't already have from "view source". Deep mode goes further, so it is gated behind proof of ownership (a token in `/.well-known/peekleak-verify.txt` or a DNS TXT record), checked fresh on every run. This is a guard against accidental misuse, not a security boundary: the tool is open source and deep checks only use keys the site already publishes. Deep checks are also designed to learn as little as possible: `HEAD` requests with `Prefer: count=exact` give row counts without rows; Firestore reads ask only for document names (`mask.fieldPaths=__name__`); Realtime Database reads are `shallow=true`; AI key checks call free model-list endpoints. Nothing is written, created or deleted.

**It could leak the secrets it finds.** Reports go to terminals, CI logs, SARIF uploads and screenshots. So no output format ever contains a full secret: values are masked to a short prefix, the last four characters, the length and a 12-character SHA-256 fingerprint. A property test renders text, compact, verbose, JSON and SARIF reports for 40 random seeds and fails if any planted secret appears. The raw value is dropped from findings before they leave the scanner.

**The browser could act on the site.** A real browser runs the site's JavaScript, which may try to write (analytics, tracking, an auto-save). Every request is paused through the DevTools Fetch domain: `GET`, `HEAD` and `OPTIONS` continue; anything else is recorded (URL, method, body size, top-level JSON keys, never values) and failed before it leaves the browser. Navigation is limited to same-site links that don't look like logout, delete, reset or unsubscribe; nothing is clicked, typed or submitted; downloads and dialogs are refused; images, fonts and media are not fetched. A tested property: the sample apps' logs show no non-read request after a browser scan.

**The browser could reach the user's network.** Chrome resolves names and opens sockets itself, so the guarded lookup in `net.js` would not see its traffic. Chrome is therefore started with peekleak's egress proxy as its only route (`--proxy-server`, `--proxy-bypass-list=<-loopback>` so loopback goes through it too, `--host-resolver-rules=MAP * ~NOTFOUND` so it resolves nothing itself, QUIC off, WebRTC limited to proxied UDP). The proxy applies the same private-address guard (connecting to exactly the address it checked), the byte budget and a connection cap, and requires a random per-scan credential that only peekleak's browser has, so other local programs can't use it. The DevTools connection is a pipe, not a TCP port, so no web page or local program can attach to the browser. Tested with real Chrome on Linux, macOS and Windows in CI: a scan of a private address with private targets disallowed sends the private server no request at all.

**Rebuilt sources could escape onto disk.** `--save-sources` writes paths chosen by the site (source map entries, file names in a `.git`). Paths are reduced to safe relative paths (no `..`, absolute paths, drive letters, control characters or reserved Windows names) and every write is checked to stay inside the chosen folder.

**It could hurt the site it scans.** Request budget (400, shared by the crawler, the browser and deep checks), byte budget (120 MB, including browser traffic), per-file cap (15 MB, streamed and cut off), per-request timeout (15 s), overall deadline (2 min; the browser phase at most 90 s), 6 parallel workers. peekleak's own requests are only `GET` and `HEAD`.

**It could be tricked into scanning something else.** Redirects are followed only within the same site. Scripts from other hosts are listed, not fetched, unless the user passes `--allow-host`. Only `http` and `https` URLs are accepted.

**It could be used to reach the user's own network (SSRF).** peekleak often runs inside CI or on a cloud machine, next to services that trust local callers, such as the cloud metadata endpoint at `169.254.169.254`. A hostile site could point one of its own subdomains, or a later DNS answer for its own name, at such an address. So every connection resolves the name through a guarded lookup that refuses it if any address is loopback, private, link-local, carrier-grade NAT, multicast, documentation or otherwise reserved (IPv6 forms that embed an IPv4 address are judged by that address), and the socket connects to exactly the address that was checked, so a DNS answer can't change between the check and the connection. IP literals are checked before connecting. Private targets are allowed only when the user typed one (`localhost`, an IP, `*.local`, `*.internal`, a single-label name) or passed `--allow-private`. Through an HTTP proxy, the proxy resolves names, so only IP literals can be checked; this is documented.

**Hostile responses could exhaust it.** Bodies are streamed and cut at 15 MB *after* decompression (gzip, deflate, brotli), so a small compressed "bomb" can't fill memory. Each request has a hard deadline that covers slow headers and slow bodies.

**Scanned content could attack the terminal.** File names, source map paths and other strings in reports come from the site. Text output replaces control characters (ANSI and OSC escape sequences, bell, clear screen) and Unicode bidi overrides with visible escapes, so a report can't hide text, fake a link or rewrite the screen. JSON and SARIF keep the raw strings: the JSON encoder escapes control characters, but not bidi characters, so read those reports with a JSON-aware tool.

**Hostile content could crash or stall it.** The scanner parses attacker-controlled JavaScript and source maps. String extraction is a single linear pass (no backtracking regex over whole files); literals are capped at 16 KB; decoding passes are bounded; source map parsing tolerates malformed and hostile maps (huge `sources` arrays, sections, nulls, data URIs). Tests feed pathological inputs (deep nesting, unterminated strings, megabytes of escapes, 3,000 random mutations of real bundles, random bytes) and require each to finish in under 8 seconds; in practice they take under 200 ms.

**The local web UI could be driven by a malicious page.** `peekleak serve` binds to `127.0.0.1` only, requires a random per-run token, rejects requests whose `Host` is not the loopback address (blocking DNS rebinding) and whose `Origin` is foreign, and sends a restrictive Content-Security-Policy (no external scripts or styles, no framing, network calls only back to itself). Its script and styles are inline, so the policy allows inline code; the page HTML-escapes every value that comes from a scan before showing it.

**Ownership tokens could be stolen.** Tokens are random (18 bytes), per origin, stored in the user's config folder (`~/.config/peekleak`, or `PEEKLEAK_HOME`). Stealing one only lets someone run read-only deep checks against a site whose owner published it.

**Pre-deploy folder scans** read local files only and make no network requests. Symbolic links are not followed, so a link in a build folder can't pull in files from elsewhere.

**Monitoring state** stores finding keys (rule plus a 12-character fingerprint, or rule plus path) and titles; never secret values.

## Residual risks

- A determined attacker can run deep checks without the gate. The checks reveal counts and whether access is open, which an attacker can learn with a few `curl` commands anyway.
- A false "nothing found" can make someone feel safe. The report says so on clean results and the README has a "What this can't see" section.
- A browser scan loads third-party resources the page includes (analytics, CDNs, the app's backend), exactly as any visitor's browser would. Those services see a visit from the scanning machine.
- Deep API checks send one `GET` to endpoints found only in code. The action-word filter skips paths that look like they do something, but a badly designed API that changes state on a plain `GET` with an innocent-looking path could still be triggered. This runs only after ownership is proven.
- Key validity checks (deep mode) send the found key to its provider. That is the provider the key belongs to, over HTTPS, and only for sites the user has proven they own.
