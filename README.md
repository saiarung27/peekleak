# peekleak

[![CI](https://github.com/saiarung27/peekleak/actions/workflows/ci.yml/badge.svg)](https://github.com/saiarung27/peekleak/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**See what an attacker can see from your app's web address, and stop leaks before you deploy.**

You built an app with Lovable, Bolt, v0, Cursor or Replit, wired it to Supabase or Firebase, maybe called OpenAI or Gemini from the page, and shipped it. peekleak opens your site the way a visitor's browser does, runs its JavaScript, follows its links, and tells you in plain words what is sitting in view: API keys in the code, rows of your database sent to every visitor, a public `.env` or `.git`, source maps with your code in them, an API that hands personal data to anyone. Prove you own the site and it checks whether your tables, storage, GraphQL schema and AI keys actually answer strangers. Point it at your build folder and it catches the same leaks before they ship.

![peekleak finding leaked keys and open database tables in a sample app](demo/demo.gif)

*The demo runs against the deliberately leaky sample app in [`demo/sample-app.js`](demo/sample-app.js), on localhost, with a mock backend. Every key in it is fake.*

```sh
npx peekleak https://your-app.example.com     # a live site or preview you own
npx peekleak ./dist                           # your build output, before you deploy
```

```yaml
# .github/workflows/peekleak.yml: fail the pull request if the build would leak a key
- run: npm run build
- uses: saiarung27/peekleak@v0
  with:
    target: dist
```

No account, no dependencies, nothing sent anywhere except to your own site. It needs Node 22 or newer, and uses Chrome, Chromium or Edge if one is installed (GitHub's runners have one). Read-only, always: it never sends a request that could change data.

> Only check sites you own or have permission to test.

## What it finds

**Without any setup (passive, read-only).** peekleak fetches your page, every script it loads from your own site, the chunks those scripts import, and their source maps. Then, if a Chromium-based browser is installed, it loads the app in headless Chrome and visits up to 8 same-site pages, recording every script the app runs and every request it makes, so keys and data that only appear once JavaScript runs are found too (see [the benchmark](bench/WEB_RESULTS.md): a plain fetch found 8 of 14 planted problems, the browser all 14). It reads string literals in all of them, undoes the usual ways keys get hidden or mangled by bundlers, and runs 34 detection rules built on provider-specific formats, with checksums or decoding where the provider allows it:

| | |
|---|---|
| AI providers | OpenAI, Anthropic, Google/Gemini, Groq, xAI, OpenRouter, Replicate, Hugging Face, Perplexity, ElevenLabs, DeepSeek, Pinecone |
| Backends | Supabase `service_role` and secret keys (the JWT is decoded to read its role), Postgres, MySQL, MongoDB and Redis URLs with passwords, private keys |
| Payments, mail, chat | Stripe live keys, SendGrid, Resend, Mailgun, Twilio, Slack, Discord and Telegram tokens and webhooks |
| Code and cloud | GitHub tokens (CRC32 checksum checked), npm, Shopify, Mapbox secret tokens, AWS key IDs (critical when a secret sits next to one) |
| Build mistakes | `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_` variables whose names say secret, token or password |

It also asks for 40 files that should never be public (`/.env` and its variants, `/.git/config`, `.DS_Store`, SQL dumps, site archives, `.npmrc`, cloud credentials, editor upload configs, API specs). It compares each answer with what the site returns for a random missing page, so single-page apps that answer every path with `index.html` don't cause false alarms.

From what the browser sees, peekleak also reports:

- **Rows your page sends to every visitor.** When the app loads Supabase or Firestore data without a login, you get the table, the row count and the column names (never the values), raised to high when columns look personal (`email`, `phone`, `address`, ...). This is the problem behind recent research on AI-built apps that sent database records to anyone who opened them.
- **Your own API sending personal fields to anonymous visitors**, with the field names.
- **An API map:** every endpoint the page calls, plus the ones only named in the code (`--verbose` or `--json` lists them). Writes the app tries on load (`POST`, `PUT`, `PATCH`, `DELETE`) are recorded and blocked, never sent.

Keys that are public by design stay out of the way: Supabase anon keys and project details are `info` (shown with `--verbose`), Firebase web API keys and Google Maps keys are `low`, and Stripe publishable keys are not reported. A Google key is raised to high when the code around it calls Gemini, because then anyone can run up your AI bill with it.

**After you prove you own the site (`--deep`).** These checks send only `GET` and `HEAD` requests, using keys the site already gives every visitor, and never read your data:

| Backend | What it checks |
|---|---|
| Supabase | Which tables answer the public key, and how many rows each would hand over (a `HEAD` count, no rows are downloaded). Database functions callable by anyone. Storage buckets that can be listed. Sign-up open without email confirmation. |
| Firebase | Realtime Database readable at the root (shallow read). Firestore collections named in your code that answer without sign-in (document names only). Storage listable. |
| AI keys | Whether a Google key found in your code answers the Gemini API, including when it is restricted to your website (the `Referer` header is trivially faked). Whether OpenAI and Anthropic keys found in your code still work, using the free "list models" call. |
| Your API | CORS that echoes any website's origin with credentials (one `GET` with a made-up origin, to endpoints the page itself calls). GraphQL introspection open (a `GET` query, never `POST`). Endpoints found only in your code get one anonymous `GET`, skipping any path that looks like an action (`login`, `export`, `send`, `delete`, `track`, ...). |
| Exposed `.git` | Rebuilds the repository in memory from loose objects and pack files, and scans every version of every file and every commit message, so a key "deleted" in a later commit is still found, with the commit it lives in. |

Table, bucket and collection names the browser saw the app use are added to the ones found in code, and open tables are listed with their column names (from the public API description, no rows read), with personal-looking columns called out.

### Proving you own the site

```sh
peekleak verify https://your-app.example.com          # prints a token
# publish it at /.well-known/peekleak-verify.txt  (Vite/Lovable/Bolt: public/.well-known/)
#   or as a DNS TXT record on _peekleak.your-app.example.com
peekleak verify https://your-app.example.com --check
peekleak https://your-app.example.com --deep
```

The token is created on your computer and stored in your user config folder. It is checked fresh on every deep run.

## Before you deploy: scan the build folder

```sh
npm run build && npx peekleak dist          # Vite, Create React App, Astro (static)
npx peekleak .                              # a Next.js project: scans .next/static and public/
```

peekleak works out which part of the folder a host would send to browsers and scans only that, offline: the whole folder for static builds, `.next/static` and `public/` for Next.js, `.output/public` for Nuxt, `client/` for SvelteKit, React Router and Astro server builds, `.vercel/output/static` for Vercel's output. Server code is skipped, so a secret your server legitimately uses is not a false alarm. It also catches source maps, `.env` files and `.git` folders that would be published. Tested on real Vite and Next.js builds in CI.

### GitHub Action

```yaml
name: peekleak
on: [pull_request]
permissions:
  contents: read
  security-events: write     # only for upload-sarif
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - run: npm ci && npm run build
      - uses: saiarung27/peekleak@v0
        with:
          target: dist                 # or a preview URL you own
          fail-on: high
          upload-sarif: true           # findings appear in the Security tab and on the PR
```

The action runs peekleak from its own checkout (nothing to install), writes a job summary, and fails the job at the severity you choose. To scan each preview deployment, run it on `deployment_status` with `target: ${{ github.event.deployment_status.target_url }}`.

## Keeping the noise down

- **Ignore on purpose, with a reason.** Run with `--verbose` to see each finding's key, then add it to `.peekleak.json`. A reason is required; an expiry date is optional, and after it the finding comes back.

  ```json
  {
    "ignore": [
      { "key": "google-api-key:3f9a1c2e7b4d", "reason": "Maps key, restricted to our domain in Google Cloud", "expires": "2027-06-30" },
      { "id": "public-source-maps", "path": "dist/legacy/**", "reason": "legacy widget, removed in Q1" }
    ]
  }
  ```

- **Baselines.** `--write-baseline peekleak-baseline.json` records today's findings; `--baseline peekleak-baseline.json` then reports (and fails on) only new ones, and lists what got fixed. Keys survive rebuilds and preview URLs: they use the secret's fingerprint, or the rule and path with build hashes and hostnames removed.
- **Proof first.** Within a severity, findings proven by a live answer (data the browser received, a deep check) come before format matches.

## Watching several sites

```json
{ "targets": ["https://example.com", { "url": "https://app.example.com", "name": "app" }] }
```

```sh
peekleak monitor                 # scans each target in .peekleak.json, reports only what is new
```

The state file (`.peekleak-state.json`, or `--state <file>`) holds finding keys and titles, never secret values, so it is safe to cache in CI. Run it on a schedule; it exits 1 only for new findings at or above `--fail-on`, names what got fixed, and keeps the previous results if a site is down.

## Output

```sh
peekleak <url>                 # readable report: what was found, where, why it matters, how to fix it
peekleak <url> --compact       # one line per finding
peekleak <url> --json          # for scripts
peekleak <url> --sarif         # for GitHub code scanning
peekleak <url> --fail-on critical
peekleak <url> --sarif-file r.sarif --summary-file "$GITHUB_STEP_SUMMARY"   # text on screen, files for CI
peekleak <url> --save-sources recovered/   # write the source code recovered from source maps (and .git) to read
peekleak serve                 # a local web page on 127.0.0.1 to run checks from the browser
```

Other options: `--browser auto|on|off` and `--chrome <path>` (the browser; `auto` uses it when found), `--max-pages <n>`, `--verbose` (also show public-by-design keys, finding keys and the API map), `--allow-host <host>` (also read scripts from another host you own, such as a CDN), `--max-requests <n>`, `--timeout <seconds>`, `--allow-private` (see Safety). `peekleak --help` lists them all.

Secrets are never printed in full, in any format: you see the first few characters, the last four, the length and a short fingerprint so you can tell which key to rotate. Every output format is tested for this.

Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` findings, `2` the site could not be checked. That makes it a one-line deploy check:

```yaml
- run: npx peekleak https://staging.example.com --fail-on high
```

## How accurate is it

Two benchmarks, both run in CI on every change.

**Whole apps** ([`bench/web.js`](bench/web.js), results in [`bench/WEB_RESULTS.md`](bench/WEB_RESULTS.md)): 22 labelled local apps, each with a real misconfiguration seen in AI-built apps or its safe look-alike (secrets loaded at run time, rows sent on page load, RLS on and off, `.env` and `.git` served or not, single-page apps that answer every path, CORS echoing any origin or a fixed list, GraphQL introspection on and off, ...). Each is scanned end to end with the real scanner.

| | Static crawl only | With the browser |
|---|---|---|
| Problems found | 8 of 14 | **14 of 14** |
| False alarms on the safe look-alikes | 0 | **0** |
| Write requests sent | 0 | **0** |

This shows the checks work end to end on these patterns and stay quiet on the safe versions; it does not show coverage of patterns outside the corpus. No third-party site is scanned for any benchmark.

**Secret detection** measured by [`bench/evaluate.js`](bench/evaluate.js); full numbers in [`bench/RESULTS.md`](bench/RESULTS.md). Run it yourself with `npm run bench`.

| | |
|---|---|
| Planted keys found | **2,028 of 2,028** (26 key types × 13 ways of hiding them) |
| False alarms in real code | **1** in 31,310 files (560 MB) from 26 popular npm packages, including React, Next.js, Firebase, the Supabase, OpenAI, Anthropic, Google GenAI and AWS SDKs, TypeScript, Monaco and MUI |
| False alarms in hand-made near-misses | 0 (placeholders, docs examples, test keys, hashes, UUIDs) |
| Precision / recall | **99.95% / 100%** |

The hiding styles are: minified variables, Vite env objects, JSON config, template literals, inline HTML scripts, source map contents, split string concatenation, `[...].join("")`, hex and unicode escapes, base64, reversed strings and `String.fromCharCode`. XOR-encrypted keys are a known blind spot and are measured as missed (0 of 156).

Two honest caveats about these numbers:

- **The one false alarm is a real Google Maps key** that MUI publishes on purpose in its docs. peekleak recognises the Maps context and rates it low, but the benchmark still counts it, because it is not a leak.
- **The planted keys are synthetic.** They follow each provider's documented format, but they were generated, not taken from real leaks. So the recall figure measures how well peekleak sees through hiding, not how complete its list of formats is.

## How it compares

Checked against public documentation on 2026-12-21; details and sources in [docs/PRIOR_ART.md](docs/PRIOR_ART.md).

| | peekleak | Katana | ZAP baseline | vibeleak | TruffleHog / Gitleaks |
|---|---|---|---|---|---|
| Starts from a live URL | yes | yes | yes | yes | no (repos, files, buckets) |
| Runs the app in a real browser | yes | yes | yes (AJAX spider) | no | no |
| Provider-specific key validation | yes, 34 rules | knowledge base | not its focus | Supabase keys | yes, hundreds of detectors |
| Rows sent to visitors / open tables, counts only | Supabase and Firebase | no | no | Supabase (reads 1 row per table) | no |
| Scans a build folder before deploy, public part only | yes | no | no | no | files, without knowing what is public |
| Rebuilds an exposed `.git` and scans its history | yes (owner only) | no | no | no | history of repos you have |
| Never sends a write | enforced and tested | n/a | baseline is passive | GET only | n/a |
| Published accuracy on whole apps | yes | no | no | no | detector tests |
| Dependencies | none | Go binary | Docker | none | Go binary |

Where another tool is better at one job, use it: Katana for large-scale crawling, TruffleHog for the widest set of key formats in your repositories.

## What this can't see

A clean result is not proof of safety. peekleak cannot see:

- **Without a browser**, anything the app loads only once its JavaScript runs. With one, it sees what an anonymous visitor's browser loads on up to 8 pages it can reach by links; it doesn't click buttons or fill forms, so code behind interactions is found only if a script names it.
- **Keys hidden with XOR or custom ciphers**, or assembled across files.
- **Pages behind a login.** It reads what an anonymous visitor gets, and never logs in.
- **Your server.** API routes, edge functions and server code are not called. A leak in a server log or an error message is out of reach.
- **Whether a row-level policy is correct**, only whether it lets the anonymous key read. A table that answers with 0 rows may be empty, or protected; peekleak says which it can't tell. It never tests writes, so a table readable by no one but writable by anyone is not caught.
- **Firestore traffic over its streaming channel.** Rows sent on page load are measured for Supabase and Firestore's REST API; the Firestore web SDK's default streaming connection is not decoded yet (deep checks still test the collections).
- **Every provider.** 34 rules cover the common ones in AI-built apps, not all of them. Keys with no distinctive prefix are found only when the variable name gives them away.

Two limits of the safety design, stated plainly:

- **The ownership check is a seatbelt, not a lock.** The tool is open source, and the deep checks only use keys your site already hands to every visitor, so anyone determined can run the same requests. The check exists so that you don't point it at someone else's site by accident.
- **Behind a proxy, the proxy looks up names.** peekleak uses `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` like curl and npm do. Through a proxy it can still refuse private IP addresses typed into a URL, but it can't see what a name resolves to, so the private-address check below relies on the proxy for names.

## Safety

peekleak only reads. It sends `GET` and `HEAD` requests, follows redirects only within your site, never fetches from third-party hosts unless you pass `--allow-host`, and stops after 400 requests, 120 MB or two minutes by default, with each file capped at 15 MB (after decompression, so a compressed "bomb" can't fill memory). The local web page binds to `127.0.0.1`, requires a random token, and rejects other hosts and origins.

A scan of a public site never connects to your own machine, your local network or a cloud metadata address (`169.254.169.254`). The address is checked at the moment of connecting, so a site can't get around it by pointing one of its names at `127.0.0.1` part-way through a scan. Local targets work when you type them (`localhost`, an IP address, `*.local`, `*.internal`); for an internal site with an ordinary name, pass `--allow-private`.

**The browser is fenced in.** Chrome runs headless with a fresh profile, is driven over a pipe (no debugging port another program could use), and its only way out is a small proxy inside peekleak that applies the same private-address check, budgets and per-scan password. Chrome is told to resolve no names itself, send even loopback traffic through that proxy and never use QUIC or WebRTC around it, so a page can't reach your network through the browser either. Any request that could write (`POST`, `PUT`, `PATCH`, `DELETE`) is recorded and failed before it leaves the browser. It never clicks, types, submits forms, logs in, downloads files, or follows links that look like logout or delete. Images, fonts and media are skipped to keep the load on your site small.

Everything it prints to a terminal is cleaned of control characters, so a hostile site can't rewrite your terminal through a file name or a source map path.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what it protects against and what it doesn't, [docs/DESIGN.md](docs/DESIGN.md) for how detection works and why, and [docs/PRIOR_ART.md](docs/PRIOR_ART.md) for how it relates to other tools.

## Develop

```sh
npm test            # 127 tests, no network; the real-Chrome tests run when Chrome is installed (CI requires them)
npm run lint        # syntax check + makes sure the repo itself holds no key-shaped strings
npm run pack:check  # what `npm publish` would upload: runtime files only, no key-shaped strings
node scripts/e2e-packed.js   # packs, installs the tarball globally in a temp folder, runs it and npx on the sample app
npm run bench       # secret-detection benchmark (downloads pinned npm packages once)
npm run bench:web   # whole-app benchmark on local apps, static and with the browser
node scripts/real-builds.js /tmp/apps   # real Vite and Next.js builds with planted fake keys
node demo/sample-app.js   # the leaky sample app on localhost:5173, for trying things out
python3 demo/gif.py       # re-record the demo (needs: pip install pyte pillow)
```

No test talks to a real third-party service. Test keys are generated at run time, so no key-shaped string is committed.

The command line is the supported interface. The JavaScript exports (`scan`, `scanText`, renderers) work but may change before 1.0.

## License

MIT
