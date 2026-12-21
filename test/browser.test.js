// Browser crawl. Unit tests run everywhere; the real-Chrome tests run when a
// Chromium-based browser is installed (CI installs none locally but GitHub's
// Linux runners ship Google Chrome; set PEEKLEAK_REQUIRE_CHROME=1 to make a
// missing browser a failure instead of a skip).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { startEgress, splitHostPort } from '../src/egress.js';
import { chromeArgs, findChrome } from '../src/cdp.js';
import { pickLinks, authOf, bodyShape } from '../src/browse.js';
import { analyzeBrowse, rowShape, supabaseRest, firestoreShape } from '../src/observed.js';
import { Budget } from '../src/http.js';
import { scan } from '../src/scan.js';
import { renderText, renderJson, renderSarif } from '../src/report.js';
import { startRuntimeApp, ROW_EMAILS } from './helpers/runtime-app.js';

process.env.PEEKLEAK_HOME ||= (await import('node:fs')).mkdtempSync((await import('node:path')).join((await import('node:os')).tmpdir(), 'pk-home-'));
const CHROME = findChrome();
const needChrome = process.env.PEEKLEAK_REQUIRE_CHROME === '1';
const chromeTest = CHROME || needChrome ? test : test.skip;

function proxyRequest(port, { auth, connect, absolute }) {
  return new Promise((resolve) => {
    const headers = auth ? { 'proxy-authorization': 'Basic ' + Buffer.from(auth).toString('base64') } : {};
    const req = http.request({ host: '127.0.0.1', port, method: connect ? 'CONNECT' : 'GET', path: connect || absolute, headers });
    req.on('connect', (res, sock) => {
      sock.destroy();
      resolve(res.statusCode);
    });
    req.on('response', (res) => {
      res.resume();
      resolve(res.statusCode);
    });
    req.on('error', () => resolve(-1));
    req.end();
  });
}

test('egress: requires its own credential', async () => {
  const eg = await startEgress({ budget: new Budget({ allowPrivate: true, env: {} }) });
  try {
    assert.equal(await proxyRequest(eg.port, { connect: 'example.com:443' }), 407);
    assert.equal(await proxyRequest(eg.port, { connect: 'example.com:443', auth: 'peekleak:wrong' }), 407);
  } finally {
    await eg.close();
  }
});

test('egress: refuses private addresses unless the user pointed at one', async () => {
  const target = http.createServer((q, r) => r.end('hi'));
  await new Promise((r) => target.listen(0, '127.0.0.1', r));
  const port = target.address().port;
  // A public-looking name that resolves to a private address (DNS rebinding / SSRF).
  const resolver = (h, o, cb) => cb(null, [{ address: h === 'metadata.evil.test' ? '169.254.169.254' : '127.0.0.1', family: 4 }]);
  const strict = await startEgress({ budget: new Budget({ allowPrivate: false, resolver, env: {} }) });
  const auth = `${strict.username}:${strict.password}`;
  try {
    assert.equal(await proxyRequest(strict.port, { connect: 'metadata.evil.test:80', auth }), 403);
    assert.equal(await proxyRequest(strict.port, { connect: `127.0.0.1:${port}`, auth }), 403);
    assert.equal(await proxyRequest(strict.port, { connect: `[::ffff:127.0.0.1]:${port}`, auth }), 403);
    assert.equal(await proxyRequest(strict.port, { absolute: `http://127.0.0.1:${port}/`, auth }), 403);
    assert.ok(strict.stats.refused.length >= 4);
  } finally {
    await strict.close();
  }
  const local = await startEgress({ budget: new Budget({ allowPrivate: true, env: {} }) });
  try {
    const a = `${local.username}:${local.password}`;
    assert.equal(await proxyRequest(local.port, { connect: `127.0.0.1:${port}`, auth: a }), 200);
    assert.equal(await proxyRequest(local.port, { absolute: `http://127.0.0.1:${port}/`, auth: a }), 200);
    assert.ok(local.stats.hosts.has(`127.0.0.1:${port}`));
  } finally {
    await local.close();
    target.close();
  }
});

test('egress: tunnels bytes and counts them against the budget', async () => {
  const echo = net.createServer((s) => s.pipe(s));
  await new Promise((r) => echo.listen(0, '127.0.0.1', r));
  const budget = new Budget({ allowPrivate: true });
  const eg = await startEgress({ budget });
  try {
    const got = await new Promise((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port: eg.port, method: 'CONNECT', path: `127.0.0.1:${echo.address().port}`, headers: { 'proxy-authorization': 'Basic ' + Buffer.from(`${eg.username}:${eg.password}`).toString('base64') } });
      req.on('connect', (res, sock) => {
        sock.write('ping-123');
        sock.once('data', (d) => {
          sock.destroy();
          resolve(String(d));
        });
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(got, 'ping-123');
    assert.ok(budget.bytes >= 8);
  } finally {
    await eg.close();
    echo.close();
  }
});

test('egress: stops opening connections when the budget is spent', async () => {
  const budget = new Budget({ allowPrivate: true, maxBytes: 10 });
  budget.bytes = 11;
  const eg = await startEgress({ budget });
  try {
    assert.equal(await proxyRequest(eg.port, { connect: '127.0.0.1:9', auth: `${eg.username}:${eg.password}` }), 503);
  } finally {
    await eg.close();
  }
});

test('splitHostPort', () => {
  assert.deepEqual(splitHostPort('example.com:443'), { host: 'example.com', port: 443 });
  assert.deepEqual(splitHostPort('[::1]:8443'), { host: '::1', port: 8443 });
  assert.equal(splitHostPort('a:b:c', 443), null);
  assert.equal(splitHostPort('example.com:99999', 443), null);
});

test('chrome flags isolate the network and never expose a debugging port', () => {
  const a = chromeArgs({ userDataDir: '/tmp/x', proxyPort: 4321 });
  assert.ok(a.includes('--remote-debugging-pipe'));
  assert.ok(!a.some((x) => x.startsWith('--remote-debugging-port')));
  assert.ok(a.includes('--proxy-server=http://127.0.0.1:4321'));
  assert.ok(a.includes('--proxy-bypass-list=<-loopback>'), 'loopback must go through the proxy too');
  assert.ok(a.some((x) => x.startsWith('--host-resolver-rules=MAP * ~NOTFOUND')));
  assert.ok(a.includes('--disable-quic'));
  assert.ok(a.some((x) => x.includes('disable_non_proxied_udp')));
});

test('findChrome honours PEEKLEAK_CHROME and returns null for a missing path', () => {
  assert.equal(findChrome({ PEEKLEAK_CHROME: '/definitely/not/here/chrome' }), null);
});

test('links: same-site only, risky paths skipped', () => {
  const got = pickLinks(['/about', '/logout', '/account/delete', '/sign-out?x=1', 'https://other.example/', '/docs#a', '/docs', '/file.pdf', 'javascript:alert(1)', '/settings/reset-password'], 'https://app.example/');
  assert.deepEqual(got, ['https://app.example/about', 'https://app.example/docs']);
});

test('auth classification keeps no values', () => {
  const jwt = (p) => `x.${Buffer.from(JSON.stringify(p)).toString('base64url')}.y`;
  assert.deepEqual(authOf({ Authorization: `Bearer ${jwt({ role: 'anon' })}`, apikey: 'k' }), { cookie: false, apikey: true, bearer: true, role: 'anon' });
  assert.equal(authOf({ authorization: `Bearer ${jwt({ sub: 'u1' })}` }).role, 'user');
  assert.equal(JSON.stringify(authOf({ authorization: 'Bearer supersecretvalue123' })).includes('supersecret'), false);
  assert.deepEqual(bodyShape('{"email":"a@b.c","password":"hunter2"}'), { type: 'object', keys: ['email', 'password'] });
  assert.equal(JSON.stringify(bodyShape('{"email":"a@b.c"}')).includes('a@b.c'), false);
});

test('row shape: counts and column names, never values', () => {
  assert.deepEqual(rowShape('[{"id":1,"email":"a@b.c"},{"id":2,"email":"d@e.f"}]', { 'content-range': '0-1/57' }), { rows: 2, total: 57, columns: ['id', 'email'] });
  assert.deepEqual(rowShape('{"code":"42501","message":"permission denied"}'), { rows: null, total: null, columns: [] });
  assert.equal(supabaseRest('https://abc.supabase.co/rest/v1/profiles?select=*').table, 'profiles');
  assert.equal(supabaseRest('https://abc.supabase.co/rest/v1/rpc/get_stats'), null);
  assert.deepEqual(firestoreShape('https://firestore.googleapis.com/v1/projects/p/databases/(default)/documents/users', '{"documents":[{"fields":{"email":{},"name":{}}}]}'), { collection: 'users', rows: 1, columns: ['email', 'name'] });
});

test('analyzeBrowse: rows on load become a finding; personal columns raise it to high; writes are listed', () => {
  const anon = `h.${Buffer.from('{"role":"anon"}').toString('base64url')}.s`;
  const rec = (url, extra = {}) => ({ method: 'GET', url, type: 'Fetch', auth: authOf({ authorization: `Bearer ${anon}` }), status: 200, headers: {}, page: 'https://app.example/', ...extra });
  const b = {
    pages: ['https://app.example/'],
    requests: [rec('https://x.supabase.co/rest/v1/profiles?select=*'), rec('https://x.supabase.co/rest/v1/products'), rec('https://x.supabase.co/rest/v1/private_notes', { auth: authOf({ cookie: 'a' }) })],
    responses: [
      { url: 'https://x.supabase.co/rest/v1/profiles?select=*', text: JSON.stringify(ROW_EMAILS.map((email) => ({ id: 1, email }))), headers: { 'content-range': '0-2/3' }, rec: null },
      { url: 'https://x.supabase.co/rest/v1/products', text: '[{"id":1,"title":"Mug"}]', headers: {}, rec: null },
      { url: 'https://x.supabase.co/rest/v1/private_notes', text: '[{"id":1,"body":"x"}]', headers: {}, rec: null },
    ],
    blocked: [{ method: 'POST', url: 'https://app.example/api/cart?token=abc', type: 'Fetch', body: { type: 'object', keys: ['item'] }, auth: {} }, { method: 'POST', url: 'https://app.example/cdn-cgi/rum', type: 'Ping', auth: {} }],
    offsite: [],
  };
  b.responses.forEach((r, i) => (r.rec = b.requests[i]));
  const { findings, observed } = analyzeBrowse(b);
  const prof = findings.find((f) => f.title.includes('"profiles"'));
  assert.equal(prof.severity, 'high');
  assert.equal(prof.rows, 3);
  assert.ok(prof.detail.includes('email'));
  assert.equal(findings.find((f) => f.title.includes('"products"')).severity, 'medium');
  assert.ok(!findings.some((f) => f.title.includes('private_notes')), 'a request with a session cookie is not "every visitor"');
  const w = findings.find((f) => f.id === 'page-writes-on-load');
  assert.ok(w && !w.detail.includes('token=abc'), 'query strings stay out of reports');
  assert.match(w.title, /tried 1 write request/, 'analytics beacons are not counted');
  assert.deepEqual(observed.supabaseTables.sort(), ['private_notes', 'products', 'profiles']);
  const text = JSON.stringify(findings);
  for (const e of ROW_EMAILS) assert.ok(!text.includes(e), 'row values never reach findings');
});

chromeTest('real Chrome: finds what only runs at run time, stays read-only, skips risky links', { timeout: 120000 }, async () => {
  assert.ok(CHROME, 'PEEKLEAK_REQUIRE_CHROME=1 but no Chrome found');
  const app = await startRuntimeApp();
  try {
    const staticOnly = await scan(app.url, { browser: false });
    assert.ok(!staticOnly.findings.some((f) => f.id === 'openai-key'), 'a static crawl cannot see the run-time chunk');

    const r = await scan(app.url, { browser: 'required' });
    assert.ok(r.browser?.used, `browser not used: ${JSON.stringify(r.browser)} ${JSON.stringify(r.errors)}`);
    const ids = r.findings.map((f) => f.id);
    assert.ok(ids.includes('openai-key'), `expected the run-time OpenAI key, got ${ids.join(', ')}`);
    assert.ok(ids.includes('stripe-secret-key') || ids.some((i) => i.startsWith('stripe')), 'second page (reached by a link) was crawled');
    const rows = r.findings.find((f) => f.id === 'page-loads-supabase-rows' && f.title.includes('"profiles"'));
    assert.ok(rows, 'rows sent to every visitor are reported');
    assert.equal(rows.severity, 'high');
    assert.equal(rows.rows, 3);
    assert.ok(r.findings.find((f) => f.id === 'page-writes-on-load'));

    // Read-only: the POST was recorded but never sent; risky links were never followed.
    assert.ok(!app.log.some((l) => l.method !== 'GET' && l.method !== 'HEAD'), `non-GET reached the app: ${JSON.stringify(app.log.filter((l) => l.method !== 'GET'))}`);
    assert.ok(!app.backendLog.some((l) => !['GET', 'HEAD', 'OPTIONS'].includes(l.method)));
    assert.ok(!app.log.some((l) => l.path === '/logout' || l.path === '/account/delete'), 'risky links followed');
    assert.ok(!app.log.some((l) => l.path === '/logo.png'), 'images are not downloaded');
    assert.ok(app.log.some((l) => l.path === '/about'), 'safe same-site link followed');
    assert.deepEqual(r.browser.blockedWrites.map((w) => w.method), ['POST', 'POST']);
    assert.match(r.findings.find((f) => f.id === 'page-writes-on-load').detail, /\/api\/cart/);
    assert.equal(r.browser.offsiteNavigationsBlocked, 0);

    // Nothing secret or personal in any output format.
    const outputs = [renderText(r, { verbose: true }), renderJson(r), renderSarif(r)].join('\n');
    for (const v of [app.fakes.openai, app.fakes.stripeLive, app.fakes.supabaseAnon, ...ROW_EMAILS]) assert.ok(!outputs.includes(v), `leaked into output: ${v.slice(0, 12)}…`);
  } finally {
    await app.close();
  }
});

chromeTest('real Chrome: all traffic, loopback included, goes through the egress proxy', { timeout: 120000 }, async () => {
  const app = await startRuntimeApp();
  try {
    const { browse } = await import('../src/browse.js');
    const budget = new Budget({ allowPrivate: true });
    const b = await browse(app.url, { budget, maxPages: 1 });
    budget.close();
    assert.ok(b.used, JSON.stringify(b.errors));
    const appHost = new URL(app.url).host;
    const backendHost = new URL(app.backend).host;
    assert.ok(b.egress.hosts.includes(appHost), `app traffic bypassed the proxy: ${b.egress.hosts}`);
    assert.ok(b.egress.hosts.includes(backendHost), `backend traffic bypassed the proxy: ${b.egress.hosts}`);
    assert.ok(budget.requests > 0 && budget.bytes > 0, 'browser traffic counts against the budget');
  } finally {
    await app.close();
  }
});

chromeTest('real Chrome: a public scan cannot reach private addresses', { timeout: 120000 }, async () => {
  const app = await startRuntimeApp();
  try {
    const { browse } = await import('../src/browse.js');
    const budget = new Budget({ allowPrivate: false });
    const b = await browse(app.url, { budget, maxPages: 1 });
    budget.close();
    assert.ok(b.used, JSON.stringify(b.errors));
    assert.equal(b.scripts.length, 0, 'nothing from a private address may load');
    assert.ok(b.egress.refused.some((x) => x.reason === 'private address'), JSON.stringify(b.egress));
    assert.equal(app.log.length, 0, 'the private server must see no request at all');
  } finally {
    await app.close();
  }
});

chromeTest('real Chrome + deep: API map, personal data to anonymous visitors, CORS with credentials, GraphQL over GET', { timeout: 120000 }, async () => {
  const { tokenFor, expectedValue } = await import('../src/verify.js');
  const app = await startRuntimeApp();
  try {
    tokenFor(app.url);
    app.setVerify(expectedValue(tokenFor(app.url)));
    const r = await scan(app.url, { browser: 'required', deep: true });
    assert.equal(r.ownership.verified, true);
    const ids = r.findings.map((f) => f.id);
    for (const want of ['api-personal-data-anonymous', 'api-cors-any-origin-credentials', 'graphql-introspection-open']) assert.ok(ids.includes(want), `missing ${want}: ${ids.join(', ')}`);
    assert.match(r.findings.find((f) => f.id === 'api-personal-data-anonymous').detail, /email, phone/);
    assert.ok(!app.log.some((l) => l.path === '/api/send-reminders'), 'action-like endpoint never called');
    assert.ok(!app.log.some((l) => !['GET', 'HEAD'].includes(l.method)), 'read-only');
    assert.ok(r.api.endpoints.some((e) => e.method === 'POST' && e.url.endsWith('/api/track')), 'the blocked POST is in the API map');
    assert.ok(r.api.endpoints.some((e) => e.url.endsWith('/graphql')), 'an endpoint only referenced in code is in the API map');
    const out = renderJson(r);
    for (const v of ROW_EMAILS) assert.ok(!out.includes(v));
  } finally {
    await app.close();
  }
});
