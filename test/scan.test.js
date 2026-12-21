import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { scan, renderText, renderJson, renderSarif } from '../src/index.js';
import { tokenFor, expectedValue, instructions } from '../src/verify.js';
import { startSampleApp, startBackend } from './helpers/sample-app.js';
import { makeFakes } from './helpers/fakes.js';

process.env.PEEKLEAK_HOME = mkdtempSync(join(tmpdir(), 'pk-'));
process.env.NO_COLOR = '1';

let app, clean, be, beClean;
before(async () => {
  be = await startBackend({ fakes: makeFakes(7), siteOrigin: () => app.url });
  app = await startSampleApp({ backend: be, seed: 7 });
  beClean = await startBackend({ fakes: makeFakes(8), siteOrigin: () => clean.url });
  clean = await startSampleApp({ kind: 'clean', seed: 8, backend: beClean });
});
after(async () => {
  await Promise.all([app.close(), clean.close(), be.close(), beClean.close()]);
});

const ids = (r) => r.findings.map((f) => f.id).sort();
const secretValues = (fk) => Object.entries(fk).filter(([k, v]) => k !== 'supabaseRef' && v.length > 12).map(([, v]) => v);

test('leaky sample app: finds every planted leak (recall)', async () => {
  const r = await scan(app.url);
  const got = new Set(ids(r));
  for (const id of ['openai-key', 'stripe-secret-key', 'supabase-service-role', 'google-api-key', 'env-secret-var', 'exposed-env', 'exposed-git', 'exposed-git-config', 'public-source-maps', 'database-url', 'resend-key', 'supabase-project', 'firebase-project', 'supabase-anon-key']) {
    assert.ok(got.has(id), `missing ${id}; got ${[...got]}`);
  }
  assert.equal(r.findings.filter((f) => f.id === 'google-api-key').length, 2, 'two different Google keys (one split)');
  assert.equal(r.stats.scripts, 4, 'index, vendor, lazy Dashboard + Settings chunk via mapDeps');
  assert.equal(r.summary.critical, 6);
});

test('clean sample app: no high or critical findings (precision)', async () => {
  const r = await scan(clean.url);
  const bad = r.findings.filter((f) => ['critical', 'high', 'medium'].includes(f.severity));
  assert.deepEqual(bad.map((f) => f.title), []);
  assert.ok(ids(r).includes('supabase-project'));
  // the SPA answers every path with index.html; none of the probes may fire on that
  assert.ok(!ids(r).some((i) => i.startsWith('exposed-')));
});

test('no output format ever contains a full secret', async () => {
  const r = await scan(app.url, { deep: true, endpoints: be.endpoints });
  const outputs = [renderText(r, { verbose: true }), renderJson(r), renderSarif(r)];
  for (const v of secretValues(app.fakes)) {
    for (const o of outputs) assert.ok(!o.includes(v), `leaked ${v.slice(0, 8)}…`);
    // nor a long chunk of it
    if (v.length >= 40) for (const o of outputs) assert.ok(!o.includes(v.slice(4, 34)), `partial leak of ${v.slice(0, 8)}…`);
  }
});

test('passive mode never touches the backend and only uses GET', async () => {
  be.log.length = 0;
  app.log.length = 0;
  await scan(app.url);
  assert.equal(be.log.length, 0, 'passive scan must not call the backend');
  assert.deepEqual([...new Set(app.log.map((l) => l.method))], ['GET']);
});

test('deep mode refuses to run without ownership proof', async () => {
  be.log.length = 0;
  const other = await startSampleApp({ backend: be, seed: 7 });
  try {
    const r = await scan(other.url, { deep: true, endpoints: be.endpoints });
    assert.equal(r.ownership.verified, false);
    assert.equal(be.log.length, 0, 'no backend request before ownership is proven');
    assert.ok(r.notes.some((n) => /ownership not proven/.test(n)));
  } finally {
    await other.close();
  }
});

test('a wrong token does not verify', async () => {
  const other = await startSampleApp({ backend: be, seed: 7, verifyLine: 'peekleak-verify=not-the-token' });
  try {
    tokenFor(other.url);
    const r = await scan(other.url, { deep: true, endpoints: be.endpoints });
    assert.equal(r.ownership.verified, false);
  } finally {
    await other.close();
  }
});

test('deep mode with file proof tests backend rules, read-only, without reading rows', async () => {
  app.setFile('/.well-known/peekleak-verify.txt', expectedValue(tokenFor(app.url)) + '\n');
  be.log.length = 0;
  const r = await scan(app.url, { deep: true, endpoints: be.endpoints });
  assert.equal(r.ownership.method, 'file');
  const got = ids(r);
  for (const id of ['supabase-table-readable', 'supabase-table-open-empty', 'supabase-rpc-exposed', 'supabase-buckets-listable', 'supabase-open-signup', 'firebase-rtdb-readable', 'firestore-collection-readable', 'firebase-storage-listable', 'gemini-enabled-public-key', 'secret-confirmed-live']) {
    assert.ok(got.includes(id), `missing ${id}`);
  }
  const profiles = r.findings.find((f) => f.id === 'supabase-table-readable');
  assert.match(profiles.detail, /1234 rows/);
  assert.match(profiles.detail, /Personal-looking: email, full_name/, "column names from the public API description flag personal data");
  assert.ok(!r.findings.some((f) => f.title.includes('admin_notes')), 'protected table not reported');
  // read-only: GET/HEAD only, and Supabase tables are only ever HEAD-requested (no row data)
  assert.deepEqual([...new Set(be.log.map((l) => l.method))].sort(), ['GET', 'HEAD']);
  for (const l of be.log.filter((x) => /^\/rest\/v1\/\w+$/.test(x.path))) assert.equal(l.method, 'HEAD');
  // Firestore reads ask for document names only
  for (const l of be.log.filter((x) => x.path.startsWith('/fs/'))) assert.match(decodeURIComponent(l.search), /mask\.fieldPaths=__name__/);
  // confirmed Gemini key replaces the plain google-api-key warning for that key
  assert.equal(r.findings.filter((f) => f.id === 'google-api-key').length, 0);
  // and a live OpenAI key replaces the plain finding, keeping its masked value
  assert.equal(r.findings.filter((f) => f.id === 'openai-key').length, 0);
  const live = r.findings.find((f) => f.id === 'secret-confirmed-live');
  assert.match(live.masked, /…/);
  assert.ok(live.fingerprint);
});

test('deep mode with DNS proof (injected resolver)', async () => {
  const other = await startSampleApp({ backend: be, seed: 7 });
  try {
    const want = expectedValue(tokenFor(other.url));
    // localhost targets skip DNS; prove the resolver path with a hostname alias
    const { checkOwnership } = await import('../src/verify.js');
    const host = 'app.example.test';
    tokenFor(`https://${host}`);
    const res = await checkOwnership(`https://${host}`, {
      budget: { canRequest: () => false, requests: 0 },
      resolveTxt: async (name) => (name === `_peekleak.${host}` ? [[expectedValue(tokenFor(`https://${host}`))]] : []),
    });
    assert.equal(res.verified, true);
    assert.equal(res.method, 'dns');
    assert.ok(want.startsWith('peekleak-verify='));
  } finally {
    await other.close();
  }
});

test('third-party scripts are listed but not fetched', async () => {
  let thirdPartyHits = 0;
  const tp = createServer((q, s) => {
    thirdPartyHits++;
    s.end('x');
  });
  await new Promise((r) => tp.listen(0, 'localhost', r));
  const tpUrl = `http://localhost:${tp.address().port}/lib.js`;
  const site = await startSampleApp({ kind: 'clean', seed: 9 });
  site.setFile('/index.html', `<html><script src="${tpUrl}"></script><script src="/assets/index-B7xQ2kLm.js"></script></html>`);
  try {
    const r = await scan(site.url);
    assert.equal(thirdPartyHits, 0);
    assert.deepEqual(r.stats.thirdPartyHostsSkipped, [`localhost:${tp.address().port}`]);
  } finally {
    await site.close();
    tp.close();
  }
});

test('off-site redirects are not followed', async () => {
  const site = createServer((q, s) => s.writeHead(302, { location: 'http://example.invalid/' }).end());
  await new Promise((r) => site.listen(0, '127.0.0.1', r));
  try {
    const r = await scan(`http://127.0.0.1:${site.address().port}`);
    assert.equal(r.findings.length, 0);
    assert.match(r.errors[0].error, /HTTP 302/);
  } finally {
    site.close();
  }
});

test('request budget is respected', async () => {
  app.log.length = 0;
  const r = await scan(app.url, { budget: { maxRequests: 5 } });
  assert.ok(app.log.length <= 5);
  assert.ok(r.notes.some((n) => /budget/.test(n)));
});

test('huge responses are capped, not buffered whole', async () => {
  const big = createServer((q, s) => {
    s.writeHead(200, { 'content-type': 'text/html' });
    const chunk = Buffer.alloc(1 << 20, 'a');
    let n = 0;
    const pump = () => {
      while (n < 200 && s.write(chunk)) n++;
      if (n < 200) s.once('drain', pump);
      else s.end();
    };
    pump();
  });
  await new Promise((r) => big.listen(0, '127.0.0.1', r));
  try {
    const r = await scan(`http://127.0.0.1:${big.address().port}`, { budget: { maxFileBytes: 2 * 1024 * 1024 }, skipProbes: true });
    assert.ok(r.stats.bytes <= 2 * 1024 * 1024 + 65536);
  } finally {
    big.close();
  }
});

test('bare domains get https://, other schemes are refused', async () => {
  const { normalizeTarget } = await import('../src/scan.js');
  assert.equal(normalizeTarget('myapp.lovable.app'), 'https://myapp.lovable.app/');
  assert.throws(() => normalizeTarget('file:///etc/passwd'));
  assert.throws(() => normalizeTarget('ftp://x.com'));
  assert.throws(() => normalizeTarget(''));
});

test('verify instructions offer DNS for a domain but not for an IP or localhost', () => {
  assert.equal(instructions('https://shop.example.com').dns.name, '_peekleak.shop.example.com');
  assert.equal(instructions('http://127.0.0.1:5173').dns, null);
  assert.equal(instructions('http://localhost:3000').dns, null);
});
