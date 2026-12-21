// Whole-app benchmark: labelled local web apps that mirror real
// misconfigurations of AI-built apps (and their safe look-alikes), scanned end
// to end by the real scanner. Scored per check, with and without the browser.
//
//   node bench/web.js            run, print a table, write bench/WEB_RESULTS.md
//   node bench/web.js --check    exit 1 if precision or recall drops below 95%
//
// What it proves: on these patterns, which come from published incidents and
// research on AI-built apps, the scanner finds the problems and stays quiet on
// the safe versions. What it does not prove: coverage of patterns not in the
// corpus, or accuracy on any particular real site. Every app is local; no
// third-party site is scanned.
import http from 'node:http';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeFakes } from '../test/helpers/fakes.js';
import { scan } from '../src/scan.js';
import { tokenFor, expectedValue } from '../src/verify.js';
import { findChrome } from '../src/cdp.js';

process.env.PEEKLEAK_HOME ||= mkdtempSync(join(tmpdir(), 'pk-bench-'));
const here = dirname(fileURLToPath(import.meta.url));
const args = new Set(process.argv.slice(2));
const F = makeFakes(4242);
const ANON = F.supabaseAnon;
const EMAILS = ['ana@example.com', 'bo@example.com'];

// --- building blocks ---------------------------------------------------------
const html = (scripts, body = '') => `<!doctype html><html><head><meta charset="utf-8"><title>app</title>${scripts.map((s) => `<script type="module" src="${s}"></script>`).join('')}</head><body><div id="root"></div>${body}</body></html>`;
const js = (code) => ({ type: 'text/javascript', body: code });
const json = (obj, headers = {}) => ({ type: 'application/json', body: JSON.stringify(obj), headers });
const runtimeImport = (name) => `await import("/assets/"+["${name.split('-')[0]}","${name.split('-')[1]}"].join("-")+".j"+"s");`;

/**
 * Each case: routes (path -> response or fn), optional backend routes, and labels.
 *   expect: { checkId: count } findings that must be present (by finding id)
 *   forbid: [checkId]            findings that must NOT be present (safe look-alikes)
 *   needs:  'browser' | 'deep'   what the expected findings require
 */
function cases() {
  return [
    {
      name: 'secret in a bundle (plain)',
      routes: { '/': html(['/assets/a-1.js']), '/assets/a-1.js': js(`const k="${F.openai}";export{k}`) },
      expect: { 'openai-key': 1 },
    },
    {
      name: 'secret only loaded at run time (computed import)',
      routes: { '/': html(['/assets/boot-1.js']), '/assets/boot-1.js': js(runtimeImport('feat-Zq1')), '/assets/feat-Zq1.js': js(`export const k="${F.anthropic}"`) },
      expect: { 'anthropic-key': 1 },
      needs: 'browser',
    },
    {
      name: 'config fetched at run time from /config.json',
      routes: { '/': html(['/assets/boot-2.js']), '/assets/boot-2.js': js('const c=await (await fetch("/config.json")).json();window.c=c;'), '/config.json': json({ stripe: F.stripeLive }) },
      expect: { 'stripe-secret-key': 1 },
      needs: 'browser',
    },
    {
      name: 'secret in server-rendered page data (__NEXT_DATA__)',
      routes: { '/': `<!doctype html><html><body><div id="__next"></div><script id="__NEXT_DATA__" type="application/json">${JSON.stringify({ props: { pageProps: { cfg: { resendKey: F.resend } } } })}</script></body></html>` },
      expect: { 'resend-key': 1 },
    },
    {
      name: 'secret only on a second page reached by a link',
      routes: { '/': html([], '<a href="/pricing">Pricing</a>'), '/pricing': html(['/assets/pr-1.js']), '/assets/pr-1.js': js(runtimeImport('plan-Xy9')), '/assets/plan-Xy9.js': js(`export const k="${F.groq}"`) },
      expect: { 'groq-key': 1 },
      needs: 'browser',
    },
    {
      name: 'test-mode and placeholder keys only',
      routes: { '/': html(['/assets/t-1.js']), '/assets/t-1.js': js(`const a="sk-your-openai-key-here",b="AIzaSyXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",c="${F.stripePublishable}";export{a,b,c}`) },
      forbid: ['openai-key', 'google-api-key', 'stripe-secret-key'],
    },
    {
      name: 'publishable keys only (Stripe pk, Supabase anon)',
      routes: { '/': html(['/assets/p-1.js']), '/assets/p-1.js': js(`const s="${F.stripePublishable}",u="https://${F.supabaseRef}.supabase.co",a="${ANON}";export{s,u,a}`) },
      forbid: ['stripe-secret-key', 'supabase-service-role', 'openai-key'],
    },
    {
      name: 'public .env with a service key',
      routes: { '/': html([]), '/.env': { type: 'text/plain', body: `SUPABASE_SERVICE_ROLE_KEY=${F.supabaseServiceRole}\nDATABASE_URL=${F.dbUrl}\n` } },
      expect: { 'exposed-env': 1, 'supabase-service-role': 1 },
    },
    {
      name: 'SPA answers every path with index.html (no real .env/.git)',
      routes: { '/': html([]) },
      spaFallback: true,
      forbid: ['exposed-env', 'exposed-git', 'exposed-git-config'],
    },
    {
      name: 'public .git',
      routes: { '/': html([]), '/.git/HEAD': { type: 'text/plain', body: 'ref: refs/heads/main\n' }, '/.git/config': { type: 'text/plain', body: '[core]\n\trepositoryformatversion = 0\n' } },
      expect: { 'exposed-git': 1 },
    },
    {
      name: 'public source maps with own sources',
      routes: { '/': html(['/assets/m-1.js']), '/assets/m-1.js': js('export const a=1;\n//# sourceMappingURL=m-1.js.map'), '/assets/m-1.js.map': json({ version: 3, sources: ['../src/App.tsx'], sourcesContent: ['export default 1'], mappings: '' }) },
      expect: { 'public-source-maps': 1 },
    },
    {
      name: 'no source maps',
      routes: { '/': html(['/assets/n-1.js']), '/assets/n-1.js': js('export const a=1;') },
      forbid: ['public-source-maps'],
    },
    {
      name: 'page loads personal rows from Supabase for every visitor',
      routes: { '/': html(['/assets/s-1.js']), '/assets/s-1.js': (ctx) => js(`await fetch("${ctx.backend}/rest/v1/profiles?select=*",{headers:{apikey:"${ANON}",Authorization:"Bearer ${ANON}"}});`) },
      backend: { '/rest/v1/profiles': json(EMAILS.map((email, i) => ({ id: i, email })), { 'content-range': '0-1/2' }) },
      expect: { 'page-loads-supabase-rows': 1 },
      needs: 'browser',
    },
    {
      name: 'page loads from a table protected by RLS (empty answer)',
      routes: { '/': html(['/assets/s-2.js']), '/assets/s-2.js': (ctx) => js(`await fetch("${ctx.backend}/rest/v1/profiles?select=*",{headers:{apikey:"${ANON}",Authorization:"Bearer ${ANON}"}});`) },
      backend: { '/rest/v1/profiles': json([], { 'content-range': '*/0' }) },
      forbid: ['page-loads-supabase-rows'],
    },
    {
      name: 'own API returns personal fields to anonymous visitors',
      routes: { '/': html(['/assets/u-1.js']), '/assets/u-1.js': js('await fetch("/api/users");'), '/api/users': json([{ id: 1, email: EMAILS[0], phone: '1' }]) },
      expect: { 'api-personal-data-anonymous': 1 },
      needs: 'browser',
    },
    {
      name: 'own API returns public, non-personal data',
      routes: { '/': html(['/assets/u-2.js']), '/assets/u-2.js': js('await fetch("/api/products");'), '/api/products': json([{ id: 1, title: 'Mug', price: 9 }]) },
      forbid: ['api-personal-data-anonymous'],
    },
    {
      name: 'deep: open Supabase table with personal columns',
      routes: { '/': html(['/assets/d-1.js']), '/assets/d-1.js': (ctx) => js(`const e={VITE_SUPABASE_URL:"${ctx.backend}",VITE_SUPABASE_ANON_KEY:"${ANON}"};export const q=()=>sb.from("customers").select("*");`) },
      backend: {
        '/rest/v1/': json({ swagger: '2.0', paths: { '/customers': {} }, definitions: { customers: { properties: { id: {}, email: {} } } } }),
        '/rest/v1/customers': { type: 'application/json', body: '', headers: { 'content-range': '0-0/57' } },
      },
      expect: { 'supabase-table-readable': 1 },
      needs: 'deep',
    },
    {
      name: 'deep: Supabase table with RLS on',
      routes: { '/': html(['/assets/d-2.js']), '/assets/d-2.js': (ctx) => js(`const e={VITE_SUPABASE_URL:"${ctx.backend}",VITE_SUPABASE_ANON_KEY:"${ANON}"};export const q=()=>sb.from("customers").select("*");`) },
      backend: { '/rest/v1/': json({ swagger: '2.0', paths: { '/customers': {} } }), '/rest/v1/customers': { status: 401, type: 'application/json', body: '{"message":"permission denied"}' } },
      forbid: ['supabase-table-readable'],
      needs: 'deep',
    },
    {
      name: 'deep: CORS echoes any origin with credentials',
      routes: { '/': html(['/assets/c-1.js']), '/assets/c-1.js': js('await fetch("/api/me");'), '/api/me': (ctx, req) => json({ theme: 'x' }, req.headers.origin ? { 'access-control-allow-origin': req.headers.origin, 'access-control-allow-credentials': 'true' } : {}) },
      expect: { 'api-cors-any-origin-credentials': 1 },
      needs: 'browser+deep',
    },
    {
      name: 'deep: CORS with a fixed allow-list',
      routes: { '/': html(['/assets/c-2.js']), '/assets/c-2.js': js('await fetch("/api/me");'), '/api/me': json({ theme: 'x' }, { 'access-control-allow-origin': 'https://app.example.com', 'access-control-allow-credentials': 'true' }) },
      forbid: ['api-cors-any-origin-credentials'],
      needs: 'deep',
    },
    {
      name: 'deep: GraphQL introspection open',
      routes: { '/': html([], '<script>fetch("/graphql",{method:"POST"})</script>'), '/graphql': (ctx, req) => (req.url.includes('__schema') ? json({ data: { __schema: { types: [{ name: 'Query', kind: 'OBJECT' }, { name: 'User', kind: 'OBJECT' }] } } }) : { status: 400, type: 'application/json', body: '{}' }) },
      expect: { 'graphql-introspection-open': 1 },
      needs: 'deep',
    },
    {
      name: 'deep: GraphQL introspection disabled',
      routes: { '/': html([], '<script>fetch("/graphql",{method:"POST"})</script>'), '/graphql': json({ errors: [{ message: 'introspection disabled' }] }) },
      forbid: ['graphql-introspection-open'],
      needs: 'deep',
    },
  ];
}

// --- running ------------------------------------------------------------------
function serve(routes, ctx, { spaFallback, verify } = {}) {
  return new Promise((resolve) => {
    const log = [];
    const s = http.createServer((req, res) => {
      const p = new URL(req.url, 'http://x').pathname;
      log.push(`${req.method} ${p}`);
      if (p === '/.well-known/peekleak-verify.txt' && verify) return res.writeHead(200, { 'content-type': 'text/plain' }).end(verify() + '\n');
      if (req.method === 'OPTIONS') return res.writeHead(204, { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*' }).end();
      let r = routes[p];
      if (typeof r === 'function') r = r(ctx, req);
      if (!r && spaFallback) r = routes['/'];
      if (!r) return res.writeHead(404).end('not found');
      res.writeHead(r.status || 200, { 'content-type': r.type || 'text/html', 'access-control-allow-origin': '*', 'access-control-expose-headers': 'content-range', ...(r.headers || {}) }).end(typeof r === 'string' ? r : r.body);
    });
    s.listen(0, '127.0.0.1', () => resolve({ url: `http://127.0.0.1:${s.address().port}`, log, close: () => new Promise((r) => s.close(r)) }));
  });
}

async function runCase(c, { browser }) {
  const ctx = {};
  const be = c.backend ? await serve(c.backend, ctx) : null;
  if (be) ctx.backend = be.url;
  const holder = {};
  const app = await serve(c.routes, ctx, { spaFallback: c.spaFallback, verify: () => expectedValue(tokenFor(holder.url)) });
  holder.url = app.url;
  tokenFor(app.url);
  // Deep checks only where the case needs them, and AI-key checks pointed at a local stub, so
  // the benchmark never sends anything (even fake keys) to a real third-party service.
  const deep = /deep/.test(c.needs || '');
  const stub = await serve({}, ctx);
  const endpoints = Object.fromEntries(['firestore', 'firebaseStorage', 'gemini', 'openai', 'anthropic'].map((k) => [k, stub.url]));
  try {
    const r = await scan(app.url, { browser: browser ? 'required' : false, deep, endpoints, maxPages: 3, budget: { maxRequests: 300 } });
    const writes = [...app.log, ...(be?.log || [])].filter((l) => !/^(GET|HEAD|OPTIONS) /.test(l));
    return { ids: r.findings.map((f) => f.id), writes, errors: r.errors };
  } finally {
    await app.close();
    await be?.close();
    await stub.close();
  }
}

const useBrowser = !args.has('--no-browser') && !!findChrome();
const all = cases();
const rows = [];
const perCheck = {};
const bump = (id, k) => ((perCheck[id] ??= { tp: 0, fp: 0, fn: 0 })[k] += 1);
let writes = 0;
for (const mode of useBrowser ? ['static', 'browser'] : ['static']) {
  for (const c of all) {
    const res = await runCase(c, { browser: mode === 'browser' });
    writes += res.writes.length;
    const got = new Map();
    for (const id of res.ids) got.set(id, (got.get(id) || 0) + 1);
    const missed = [];
    const wrong = [];
    for (const [id, n] of Object.entries(c.expect || {})) {
      const have = got.get(id) || 0;
      if (have >= n) bump(`${id}|${mode}`, 'tp');
      else {
        bump(`${id}|${mode}`, 'fn');
        missed.push(id);
      }
    }
    for (const id of c.forbid || []) {
      if (got.has(id)) {
        bump(`${id}|${mode}`, 'fp');
        wrong.push(id);
      }
    }
    rows.push({ mode, name: c.name, needs: c.needs || '', missed, wrong });
  }
}

// --- scoring ------------------------------------------------------------------
const total = (mode) => {
  let tp = 0, fp = 0, fn = 0;
  for (const [k, v] of Object.entries(perCheck)) if (k.endsWith(`|${mode}`)) ((tp += v.tp), (fp += v.fp), (fn += v.fn));
  return { tp, fp, fn, precision: tp + fp ? tp / (tp + fp) : 1, recall: tp + fn ? tp / (tp + fn) : 1 };
};
const pct = (x) => `${(x * 100).toFixed(1)}%`;
const st = total('static');
const br = useBrowser ? total('browser') : null;
const lines = [];
lines.push('# Whole-app benchmark', '');
lines.push(`Generated by \`node bench/web.js\` on ${new Date().toISOString().slice(0, 10)} (Node ${process.versions.node}${useBrowser ? '' : ', no browser available'}).`, '');
lines.push(`${all.length} labelled local apps: each one either has a real misconfiguration found in AI-built apps or is its safe look-alike. Each is scanned end to end (with \`--deep\` and ownership proven where the case needs it), once with the static crawl only and once with the browser.`, '');
lines.push('| | Static crawl | With browser |', '|---|---|---|');
lines.push(`| Expected findings found | ${st.tp}/${st.tp + st.fn} | ${br ? `${br.tp}/${br.tp + br.fn}` : 'n/a'} |`);
lines.push(`| False alarms on safe look-alikes | ${st.fp} | ${br ? br.fp : 'n/a'} |`);
lines.push(`| **Recall** | **${pct(st.recall)}** | **${br ? pct(br.recall) : 'n/a'}** |`);
lines.push(`| **Precision** | **${pct(st.precision)}** | **${br ? pct(br.precision) : 'n/a'}** |`);
lines.push(`| Write requests sent to any app (must be 0) | ${writes} | |`, '');
lines.push('## Per case', '', '| Case | Needs | Static | Browser |', '|---|---|---|---|');
for (const c of all) {
  const s = rows.find((r) => r.mode === 'static' && r.name === c.name);
  const b = rows.find((r) => r.mode === 'browser' && r.name === c.name);
  const cell = (r) => (!r ? 'n/a' : r.missed.length || r.wrong.length ? `missed ${r.missed.join(', ') || '-'}; false ${r.wrong.join(', ') || '-'}` : 'ok');
  lines.push(`| ${c.name} | ${c.needs || ''} | ${cell(s)} | ${cell(b)} |`);
}
lines.push('', '## What this does and does not show', '');
lines.push('- It shows the scanner finds these specific, common problems end to end and stays quiet on their safe versions, without sending a single write.');
lines.push('- The static-vs-browser gap shows how much a plain fetch misses in apps that load code and data at run time.');
lines.push("- It does not measure coverage of patterns outside this corpus or accuracy on any particular real site. Real third-party sites are never scanned without their owner's consent.");
const md = lines.join('\n') + '\n';
console.log(md);
if (!args.has('--no-write')) writeFileSync(join(here, 'WEB_RESULTS.md'), md);
if (args.has('--check')) {
  const bad = [st, br].filter(Boolean).some((t) => t.precision < 0.95) || (br ? br.recall < 0.95 : false) || writes > 0;
  if (bad) {
    console.error('benchmark below threshold');
    process.exit(1);
  }
}
