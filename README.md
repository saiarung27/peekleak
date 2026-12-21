# peekleak

**See what an attacker can see from your app's web address.**

You built an app with Lovable, Bolt, v0, Cursor or Replit, wired it to Supabase or Firebase, maybe called OpenAI or Gemini from the page, and shipped it. peekleak downloads your site the way any visitor's browser does and tells you, in a few seconds, what is sitting in plain view: API keys in the JavaScript, a public `.env`, an exposed `.git` folder, source maps with your code in them. Prove you own the site and it goes one step further and checks whether your database tables, storage and AI keys actually answer strangers.

![peekleak finding leaked keys and open database tables in a sample app](demo/demo.gif)

*The demo runs against the deliberately leaky sample app in [`demo/sample-app.js`](demo/sample-app.js), on localhost, with a mock backend. Every key in it is fake.*

```sh
npx peekleak https://your-app.example.com
```

No install, no account, no dependencies, nothing sent anywhere except to your own site. It needs Node 22 or newer. To keep it around, `npm install -g peekleak` and run `peekleak <url>`.

> Only check sites you own or have permission to test.

## What it finds

**Without any setup (passive, read-only).** peekleak fetches your page, every script it loads from your own site, the chunks those scripts import, and their source maps. It reads string literals in all of them, undoes the usual ways keys get hidden or mangled by bundlers, and runs 34 detection rules built on provider-specific formats, with checksums or decoding where the provider allows it:

| | |
|---|---|
| AI providers | OpenAI, Anthropic, Google/Gemini, Groq, xAI, OpenRouter, Replicate, Hugging Face, Perplexity, ElevenLabs, DeepSeek, Pinecone |
| Backends | Supabase `service_role` and secret keys (the JWT is decoded to read its role), Postgres, MySQL, MongoDB and Redis URLs with passwords, private keys |
| Payments, mail, chat | Stripe live keys, SendGrid, Resend, Mailgun, Twilio, Slack, Discord and Telegram tokens and webhooks |
| Code and cloud | GitHub tokens (CRC32 checksum checked), npm, Shopify, Mapbox secret tokens, AWS key IDs (critical when a secret sits next to one) |
| Build mistakes | `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_` variables whose names say secret, token or password |

It also asks for 40 files that should never be public (`/.env` and its variants, `/.git/config`, `.DS_Store`, SQL dumps, site archives, `.npmrc`, cloud credentials, editor upload configs, API specs). It compares each answer with what the site returns for a random missing page, so single-page apps that answer every path with `index.html` don't cause false alarms.

Keys that are public by design stay out of the way: Supabase anon keys and project details are `info` (shown with `--verbose`), Firebase web API keys and Google Maps keys are `low`, and Stripe publishable keys are not reported. A Google key is raised to high when the code around it calls Gemini, because then anyone can run up your AI bill with it.

**After you prove you own the site (`--deep`).** These checks send only `GET` and `HEAD` requests, using keys the site already gives every visitor, and never read your data:

| Backend | What it checks |
|---|---|
| Supabase | Which tables answer the public key, and how many rows each would hand over (a `HEAD` count, no rows are downloaded). Database functions callable by anyone. Storage buckets that can be listed. Sign-up open without email confirmation. |
| Firebase | Realtime Database readable at the root (shallow read). Firestore collections named in your code that answer without sign-in (document names only). Storage listable. |
| AI keys | Whether a Google key found in your code answers the Gemini API, including when it is restricted to your website (the `Referer` header is trivially faked). Whether OpenAI and Anthropic keys found in your code still work, using the free "list models" call. |

### Proving you own the site

```sh
peekleak verify https://your-app.example.com          # prints a token
# publish it at /.well-known/peekleak-verify.txt  (Vite/Lovable/Bolt: public/.well-known/)
#   or as a DNS TXT record on _peekleak.your-app.example.com
peekleak verify https://your-app.example.com --check
peekleak https://your-app.example.com --deep
```

The token is created on your computer and stored in your user config folder. It is checked fresh on every deep run.

## Output

```sh
peekleak <url>                 # readable report: what was found, where, why it matters, how to fix it
peekleak <url> --compact       # one line per finding
peekleak <url> --json          # for scripts
peekleak <url> --sarif         # for GitHub code scanning
peekleak <url> --fail-on critical
peekleak serve                 # a local web page on 127.0.0.1 to run checks from the browser
```

Other options: `--verbose` (also show public-by-design keys), `--allow-host <host>` (also read scripts from another host you own, such as a CDN), `--max-requests <n>`, `--timeout <seconds>`, `--allow-private` (see Safety). `peekleak --help` lists them all.

Secrets are never printed in full, in any format: you see the first few characters, the last four, the length and a short fingerprint so you can tell which key to rotate. Every output format is tested for this.

Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` findings, `2` the site could not be checked. That makes it a one-line deploy check:

```yaml
- run: npx peekleak https://staging.example.com --fail-on high
```

## How accurate is it

Measured by [`bench/evaluate.js`](bench/evaluate.js); full numbers in [`bench/RESULTS.md`](bench/RESULTS.md). Run it yourself with `npm run bench`.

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

## What this can't see

A clean result is not proof of safety. peekleak cannot see:

- **Keys built at run time** from pieces it can't connect: XOR or custom ciphers, keys fetched from your own API after login, keys assembled across files.
- **Pages behind a login.** It reads what an anonymous visitor gets. Chunks that only load after sign-in are found only if another script names them.
- **Your server.** API routes, edge functions and server code are not called. A leak in a server log or an error message is out of reach.
- **Whether a row-level policy is correct**, only whether it lets the anonymous key read. A table that answers with 0 rows may be empty, or protected; peekleak says which it can't tell. It never tests writes, so a table readable by no one but writable by anyone is not caught.
- **Every provider.** 34 rules cover the common ones in AI-built apps, not all of them. Keys with no distinctive prefix are found only when the variable name gives them away.

Two limits of the safety design, stated plainly:

- **The ownership check is a seatbelt, not a lock.** The tool is open source, and the deep checks only use keys your site already hands to every visitor, so anyone determined can run the same requests. The check exists so that you don't point it at someone else's site by accident.
- **Behind a proxy, the proxy looks up names.** peekleak uses `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` like curl and npm do. Through a proxy it can still refuse private IP addresses typed into a URL, but it can't see what a name resolves to, so the private-address check below relies on the proxy for names.

## Safety

peekleak only reads. It sends `GET` and `HEAD` requests, follows redirects only within your site, never fetches from third-party hosts unless you pass `--allow-host`, and stops after 400 requests, 120 MB or two minutes by default, with each file capped at 15 MB (after decompression, so a compressed "bomb" can't fill memory). The local web page binds to `127.0.0.1`, requires a random token, and rejects other hosts and origins.

A scan of a public site never connects to your own machine, your local network or a cloud metadata address (`169.254.169.254`). The address is checked at the moment of connecting, so a site can't get around it by pointing one of its names at `127.0.0.1` part-way through a scan. Local targets work when you type them (`localhost`, an IP address, `*.local`, `*.internal`); for an internal site with an ordinary name, pass `--allow-private`.

Everything it prints to a terminal is cleaned of control characters, so a hostile site can't rewrite your terminal through a file name or a source map path.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what it protects against and what it doesn't, and [docs/DESIGN.md](docs/DESIGN.md) for how detection works and why.

## Develop

```sh
npm test            # 94 tests, about 5 seconds, no network
npm run lint        # syntax check + makes sure the repo itself holds no key-shaped strings
npm run pack:check  # what `npm publish` would upload: runtime files only, no key-shaped strings
node scripts/e2e-packed.js   # packs, installs the tarball globally in a temp folder, runs it and npx on the sample app
npm run bench       # accuracy benchmark (downloads pinned npm packages once)
node demo/sample-app.js   # the leaky sample app on localhost:5173, for trying things out
python3 demo/gif.py       # re-record the demo (needs: pip install pyte pillow)
```

No test talks to a real third-party service. Test keys are generated at run time, so no key-shaped string is committed.

The command line is the supported interface. The JavaScript exports (`scan`, `scanText`, renderers) work but may change before 1.0.

## License

MIT
