import { scan } from './scan.js';
import { renderText, renderJson, renderSarif, renderMarkdown, safe } from './report.js';
import { writeFileSync, appendFileSync } from 'node:fs';
import { instructions, checkOwnership } from './verify.js';
import { SEV_RANK } from './detect.js';
import { NAME, VERSION } from './name.js';
import { Budget } from './http.js';
import { applyTriage, loadConfig, loadBaseline, writeBaseline } from './triage.js';

const HELP = `${NAME} ${VERSION}: see what an attacker can see from your app's web address.

Usage
  ${NAME} <url>                  Passive check (read-only, what any browser gets)
  ${NAME} <folder>               Before deploy: scan a build output (dist/, build/,
                                 .next/, .output/) offline; only what browsers get
  ${NAME} <url> --deep           Also test your backend rules (needs ownership proof)
  ${NAME} monitor                Scan every site in .peekleak.json "targets" and report
                                 only what is new since the last run (--state <file>)
  ${NAME} verify <url>           Show how to prove you own a site
  ${NAME} verify <url> --check   Check the proof is in place
  ${NAME} serve [--port 7878]    Open a local web page to run checks

Options
  --json | --sarif         Machine-readable output (SARIF works with GitHub code scanning)
  --fail-on <severity>     Exit 1 if anything this bad or worse is found (default: high)
  --verbose                Also show info-level items (public-by-design keys)
  --compact                One line per finding
  --browser <auto|on|off>  Load the app in headless Chrome to see what it fetches at
                           run time (default auto: used when Chrome is installed)
  --no-browser             Same as --browser off
  --chrome <path>          Chrome/Chromium/Edge to use (or set PEEKLEAK_CHROME)
  --max-pages <n>          Same-site pages the browser visits (default 8)
  --sarif-file <file>      Also write SARIF to a file (with text on screen)
  --json-file <file>       Also write JSON to a file
  --summary-file <file>    Append a Markdown summary (e.g. $GITHUB_STEP_SUMMARY)
  --save-sources <dir>     Write the source files recovered from source maps (and,
                           with --deep, an exposed .git) to a folder to review
  --config <file>          Suppressions with reasons and expiry (default .peekleak.json)
  --baseline <file>        Report only findings that are not in this baseline
  --write-baseline <file>  Save today's findings as the baseline
  --allow-host <host>      Also fetch scripts from this host (repeatable)
  --max-requests <n>       Request budget (default 400)
  --timeout <seconds>      Per-request timeout (default 15)
  --allow-private          Allow private/internal addresses for a site whose
                           name isn't obviously local (localhost, IPs, *.local
                           and *.internal are allowed already)
  -v, --version | -h, --help

Exit codes: 0 clean, 1 findings at or above --fail-on, 2 error.
Only check sites you own or have permission to test.`;

function positiveInt(flag, v, max) {
  const n = Number(v);
  if (!Number.isInteger(n) || n < 1 || n > max) throw new Error(`${flag} must be a whole number from 1 to ${max}`);
  return n;
}

export function parseArgs(argv) {
  const o = { _: [], allowHosts: [], failOn: 'high', browser: process.env.PEEKLEAK_BROWSER || 'auto' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      return argv[++i];
    };
    if (a === '--json') o.format = 'json';
    else if (a === '--sarif') o.format = 'sarif';
    else if (a === '--deep') o.deep = true;
    else if (a === '--check') o.check = true;
    else if (a === '--verbose') o.verbose = true;
    else if (a === '--compact') o.compact = true;
    else if (a === '--allow-private') o.allowPrivate = true;
    else if (a === '--no-browser') o.browser = 'off';
    else if (a === '--browser') o.browser = next();
    else if (a.startsWith('--browser=')) o.browser = a.slice(10);
    else if (a === '--chrome') o.chromePath = next();
    else if (a === '--config') o.config = next();
    else if (a === '--state') o.state = next();
    else if (a === '--save-sources') o.saveSources = next();
    else if (a === '--sarif-file') o.sarifFile = next();
    else if (a === '--json-file') o.jsonFile = next();
    else if (a === '--summary-file') o.summaryFile = next();
    else if (a === '--baseline') o.baseline = next();
    else if (a === '--write-baseline') o.writeBaseline = next();
    else if (a === '--max-pages') o.maxPages = positiveInt(a, next(), 200);
    else if (a === '--fail-on') o.failOn = next();
    else if (a === '--allow-host') o.allowHosts.push(next());
    else if (a === '--max-requests') o.maxRequests = positiveInt(a, next(), 100000);
    else if (a === '--timeout') o.timeout = positiveInt(a, next(), 600);
    else if (a === '--port') o.port = positiveInt(a, next(), 65535);
    else if (a === '-h' || a === '--help') o.help = true;
    else if (a === '-v' || a === '--version') o.version = true;
    else if (a.startsWith('-')) throw new Error(`Unknown option ${a}`);
    else o._.push(a);
  }
  if (!['auto', 'on', 'off'].includes(o.browser)) throw new Error('--browser must be auto, on or off');
  if (!(o.failOn in SEV_RANK) && o.failOn !== 'none') throw new Error('--fail-on must be critical, high, medium, low, info or none');
  return o;
}

export async function main(argv, { stdout = process.stdout, stderr = process.stderr } = {}) {
  let o;
  try {
    o = parseArgs(argv);
  } catch (e) {
    stderr.write(`${e.message}\n\n${HELP}\n`);
    return 2;
  }
  const finish = (report) => {
    if (report.findings && report.mode !== 'monitor') {
      applyTriage(report, { config: o._config || loadConfig(o.config) });
      if (report.findings.length && !o.format && !o.verbose) report.notes.push(`To ignore a finding on purpose, run with --verbose to see its key and add it to .peekleak.json with a reason.`);
      if (o.writeBaseline) {
        writeBaseline(report, o.writeBaseline);
        report.notes.push(`Baseline written to ${o.writeBaseline} (${report.findings.length} finding${report.findings.length === 1 ? '' : 's'}).`);
      }
      if (o.baseline) applyTriage(report, { baseline: loadBaseline(o.baseline) });
    }
    if (o.sarifFile) writeFileSync(o.sarifFile, renderSarif(report) + '\n');
    if (o.jsonFile) writeFileSync(o.jsonFile, renderJson(report) + '\n');
    if (o.summaryFile) appendFileSync(o.summaryFile, renderMarkdown(report));
    const text = o.format === 'json' ? renderJson(report) : o.format === 'sarif' ? renderSarif(report) : renderText(report, { verbose: o.verbose, compact: o.compact });
    stdout.write(text + '\n');
    if (report.errors?.length && !report.finalUrl) return 2;
    if (!report.findings.length && report.errors?.length) return 2;
    if (o.failOn === 'none') return 0;
    return report.findings.some((f) => SEV_RANK[f.severity] >= SEV_RANK[o.failOn]) ? 1 : 0;
  };
  if (o.version) {
    stdout.write(`${VERSION}\n`);
    return 0;
  }
  if (o.help || !o._.length) {
    stdout.write(`${HELP}\n`);
    return o.help ? 0 : 2;
  }
  try {
    o._config = loadConfig(o.config);
    if (o._[0] === 'serve') {
      const { serve } = await import('./serve.js');
      await serve({ port: o.port || 7878, stdout });
      return 0;
    }
    if (o._[0] === 'monitor') {
      if (!o._config.file) throw new Error(`monitor needs a config with a "targets" list: create .peekleak.json or pass --config <file>`);
      const { monitor } = await import('./monitor.js');
      const report = await monitor(o._config, {
        statePath: o.state || '.peekleak-state.json',
        scanOpts: { browser: o.browser === 'off' ? false : o.browser === 'on' ? 'required' : 'auto', chromePath: o.chromePath, maxPages: o.maxPages, allowHosts: o.allowHosts, budget: { maxRequests: o.maxRequests || 400, timeoutMs: (o.timeout || 15) * 1000 } },
      });
      return finish(report);
    }
    if (o._[0] === 'verify') {
      const url = o._[1];
      if (!url) throw new Error(`Usage: ${NAME} verify <url>`);
      const { normalizeTarget } = await import('./scan.js');
      const site = normalizeTarget(url);
      if (o.check) {
        const { isLocalHostname } = await import('./net.js');
        const budget = new Budget({ allowPrivate: !!o.allowPrivate || isLocalHostname(new URL(site).hostname) });
        let r;
        try {
          r = await checkOwnership(site, { budget });
        } finally {
          budget.close();
        }
        stdout.write(r.verified ? `Verified by ${r.method} (${r.where}). Deep checks are unlocked for ${new URL(site).origin}.\n` : `Not verified yet: ${r.reason}.\n`);
        return r.verified ? 0 : 1;
      }
      const ins = instructions(site);
      stdout.write(
        `Prove you own ${new URL(site).origin}${ins.dns ? ' with either one of these' : ''}, then run:\n  ${NAME} verify ${site} --check\n\n` +
          `${ins.dns ? 'Option 1: a file' : 'Put a file on the site'}\n  Publish ${ins.file.url}\n  containing this line:\n    ${ins.file.content}\n  (Vite/Lovable/Bolt: put it in public/.well-known/${NAME}-verify.txt and redeploy.)\n\n` +
          (ins.dns ? `Option 2: a DNS TXT record\n  Name:  ${ins.dns.name}\n  Value: ${ins.dns.content}\n\n` : '') +
          `The token is stored on this computer only. Anyone who can publish it controls the site.\n`,
      );
      return 0;
    }
    const { existsSync, statSync } = await import('node:fs');
    if (existsSync(o._[0]) && statSync(o._[0]).isDirectory()) {
      const { scanDir } = await import('./dir.js');
      const report = scanDir(o._[0], { saveSources: o.saveSources });
      return finish(report);
    }
    const isTty = stderr.isTTY && !o.format;
    let last = 0;
    let endpoints;
    if (process.env.PEEKLEAK_ENDPOINTS) endpoints = JSON.parse(process.env.PEEKLEAK_ENDPOINTS); // emulators / tests
    const report = await scan(o._[0], {
      deep: o.deep,
      allowPrivate: o.allowPrivate,
      endpoints,
      allowHosts: o.allowHosts,
      browser: o.browser === 'off' ? false : o.browser === 'on' ? 'required' : 'auto',
      chromePath: o.chromePath,
      maxPages: o.maxPages,
      saveSources: o.saveSources,
      budget: { maxRequests: o.maxRequests || 400, timeoutMs: (o.timeout || 15) * 1000 },
      onProgress: (p) => {
        if (!isTty) return;
        const now = Date.now();
        if (p.type === 'done') stderr.write('\r\x1b[K');
        else if (now - last > 80) {
          last = now;
          stderr.write(`\r\x1b[K  ${p.type === 'js' ? `reading ${safe(p.url).slice(-60)}` : p.type === 'page' ? `browsing ${safe(p.url).slice(-60)}` : p.type === 'phase' ? `checking ${p.name}…` : 'loading page…'}`);
        }
      },
    });
    return finish(report);
  } catch (e) {
    stderr.write(`${NAME}: ${safe(e.message)}\n`);
    return 2;
  }
}
