// Pre-deploy folder scans, and the noise controls (keys, suppressions, baselines).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanDir, publicRoots } from '../src/dir.js';
import { applyTriage, findingKey, stablePath, loadConfig, baselineOf } from '../src/triage.js';
import { main } from '../src/cli.js';
import { makeFakes } from './helpers/fakes.js';

const F = makeFakes(5);
function tree(files) {
  const root = mkdtempSync(join(tmpdir(), 'pk-build-'));
  for (const [p, body] of Object.entries(files)) {
    mkdirSync(join(root, p, '..'), { recursive: true });
    writeFileSync(join(root, p), body);
  }
  return root;
}
function sink() {
  let s = '';
  return { write: (d) => (s += d), get text() { return s; } };
}

test('Vite/CRA output: whole folder is public; secrets, maps, .env and .git are reported', () => {
  const root = tree({
    'dist/index.html': '<script type="module" src="/assets/index-AbC123xy.js"></script>',
    'dist/assets/index-AbC123xy.js': `const k="${F.openai}";export{k};\n//# sourceMappingURL=index-AbC123xy.js.map`,
    'dist/assets/index-AbC123xy.js.map': JSON.stringify({ version: 3, sources: ['../src/admin.ts', '../node_modules/x/i.js'], sourcesContent: [`const svc="${F.supabaseServiceRole}"`, 'lib'], mappings: '' }),
    'dist/.env': `STRIPE_SECRET_KEY=${F.stripeLive}\n`,
    'dist/.env.example': 'STRIPE_SECRET_KEY=sk_live_your_key_here\n',
    'dist/.git/HEAD': 'ref: refs/heads/main\n',
  });
  const r = scanDir(join(root, 'dist'));
  assert.equal(r.mode, 'build');
  assert.match(r.build.framework, /static/);
  const ids = r.findings.map((f) => f.id);
  for (const want of ['openai-key', 'supabase-service-role', 'public-source-maps', 'exposed-env', 'exposed-git']) assert.ok(ids.includes(want), `expected ${want} in ${ids.join(', ')}`);
  assert.equal(r.findings.filter((f) => f.id === 'exposed-env').length, 1, '.env.example is not a leak');
  const openai = r.findings.find((f) => f.id === 'openai-key');
  assert.match(openai.location.source, /dist\/assets\/index-AbC123xy\.js$/);
  assert.equal(openai.location.line, 1);
  assert.ok(!JSON.stringify(r).includes(F.openai), 'no raw secret in the report');
});

test('Next.js output: only .next/static and public/ are scanned, server code is not', () => {
  const root = tree({
    '.next/static/chunks/app-1a2b3c4d.js': `fetch("https://api.groq.com",{headers:{Authorization:"Bearer ${F.groq}"}})`,
    '.next/server/app/page.js': `const s="${F.stripeLive}";`,
    '.next/cache/x.json': `{"k":"${F.anthropic}"}`,
    'public/robots.txt': 'User-agent: *',
  });
  const layout = publicRoots(root);
  assert.equal(layout.framework, 'Next.js');
  const r = scanDir(root);
  const ids = r.findings.map((f) => f.id);
  assert.ok(ids.includes('groq-key'), ids.join(', '));
  assert.ok(!ids.includes('stripe-secret-key'), 'server-only secret must not be reported');
  assert.ok(!ids.includes('anthropic-key'), 'build cache must not be reported');
  assert.ok(r.build.skipped.some((s) => s.endsWith('server')));
});

test('SvelteKit / React Router SSR output: client/ only', () => {
  const root = tree({ 'build/client/_app/start.js': `const k="${F.xai}"`, 'build/server/index.js': `const k="${F.stripeLive}"` });
  const r = scanDir(join(root, 'build'));
  assert.deepEqual(r.findings.filter((f) => f.severity !== 'info').map((f) => f.id), ['xai-key']);
});

test('Nuxt output: .output/public only', () => {
  const root = tree({ '.output/public/_nuxt/entry.js': `const k="${F.perplexity}"`, '.output/server/chunks/x.mjs': `const k="${F.stripeLive}"` });
  const r = scanDir(root);
  assert.deepEqual(r.findings.filter((f) => f.severity !== 'info').map((f) => f.id), ['perplexity-key']);
});

test('keys are stable across build hashes and preview hosts', () => {
  assert.equal(stablePath('https://pr-12.app.vercel.app/assets/index-AbC123xy.js'), '/assets/index-*.js');
  assert.equal(stablePath('https://app.example/assets/index-Zz9Yy8Xx.js'), '/assets/index-*.js');
  assert.equal(stablePath('dist/_next/static/chunks/page.0a1b2c3d4e.js'), 'dist/_next/static/chunks/page.*.js');
  const a = findingKey({ id: 'public-source-maps', location: { source: 'https://a.example/assets/index-AbC123xy.js.map' } });
  const b = findingKey({ id: 'public-source-maps', location: { source: 'https://b.example/assets/index-QqQqQq12.js.map' } });
  assert.equal(a, b);
  assert.equal(findingKey({ id: 'openai-key', fingerprint: 'abc', location: { source: 'x' } }), 'openai-key:abc');
});

const rep = () => ({
  target: 't',
  notes: [],
  findings: [
    { id: 'openai-key', fingerprint: 'f1', severity: 'critical', confidence: 'high', title: 'OpenAI API key', location: { source: 'dist/a-AbC123xy.js' } },
    { id: 'google-api-key', fingerprint: 'f2', severity: 'low', confidence: 'medium', title: 'Google API key', location: { source: 'dist/b.js' } },
    { id: 'public-source-maps', severity: 'medium', confidence: 'high', title: 'Source maps', location: { source: 'dist/legacy/x-1234567a.js.map' } },
    { id: 'page-loads-supabase-rows', kind: 'observed', table: 'products', severity: 'medium', confidence: 'high', title: 'rows', location: { source: '/' } },
  ],
});

test('suppressions need a reason, match by key, fingerprint or id+path, and expire', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pk-cfg-'));
  const bad = join(dir, 'bad.json');
  writeFileSync(bad, JSON.stringify({ ignore: [{ fingerprint: 'f2' }] }));
  assert.throws(() => loadConfig(bad), /needs a "reason"/);
  writeFileSync(bad, JSON.stringify({ ignore: [{ reason: 'because I said', expires: 'tomorrow', id: 'x' }] }));
  assert.throws(() => loadConfig(bad), /expires/);

  const r = rep();
  applyTriage(r, {
    today: '2027-01-15',
    config: {
      file: '.peekleak.json',
      ignore: [
        { fingerprint: 'f2', reason: 'Maps key restricted to our domain in Google Cloud' },
        { id: 'public-source-maps', path: 'dist/legacy/**', reason: 'legacy bundle, removed next sprint', expires: '2027-01-01' },
      ],
    },
  });
  assert.deepEqual(r.findings.map((f) => f.id), ['openai-key', 'page-loads-supabase-rows', 'public-source-maps'], 'proven (observed) ranks above validated at the same severity');
  assert.equal(r.triage.suppressed.length, 1);
  assert.equal(r.triage.expired.length, 1);
  assert.match(r.findings.find((f) => f.id === 'public-source-maps').note, /expired/);
  assert.equal(r.findings[0].evidence, 'validated');
});

test('baseline: only new findings remain; fixed ones are listed', () => {
  const first = rep();
  applyTriage(first, {});
  const base = baselineOf(first);
  base.findings = base.findings.filter((f) => f.id !== 'openai-key'); // pretend the key is new
  base.findings.push({ key: 'exposed-env:/.env', id: 'exposed-env', severity: 'critical', title: 'Environment file is public' });
  const next = rep();
  applyTriage(next, { baseline: base });
  assert.deepEqual(next.findings.map((f) => f.id), ['openai-key']);
  assert.equal(next.triage.known.length, 3);
  assert.deepEqual(next.triage.fixed.map((f) => f.key), ['exposed-env:/.env']);
});

test('CLI: folder scan, --write-baseline then --baseline turns a failing build green; bad config exits 2', async () => {
  const root = tree({ 'dist/assets/app-Qw12Er34.js': `const k="${F.openai}"` });
  const dist = join(root, 'dist');
  const base = join(root, 'baseline.json');
  let out = sink();
  assert.equal(await main([dist, '--compact'], { stdout: out, stderr: sink() }), 1);
  assert.match(out.text, /OpenAI API key/);
  out = sink();
  assert.equal(await main([dist, '--write-baseline', base, '--json'], { stdout: out, stderr: sink() }), 1);
  assert.equal(JSON.parse(readFileSync(base, 'utf8')).findings.length, 1);
  out = sink();
  assert.equal(await main([dist, '--baseline', base], { stdout: out, stderr: sink() }), 0, 'known finding no longer fails the build');
  assert.match(out.text, /1 already in the baseline/);
  // a rebuild with a new hash keeps the same key
  writeFileSync(join(dist, 'assets', 'app-Qw12Er34.js'), '');
  writeFileSync(join(dist, 'assets', 'app-Zx98Cv76.js'), `const k="${F.openai}"`);
  assert.equal(await main([dist, '--baseline', base], { stdout: sink(), stderr: sink() }), 0);
  // a new secret fails again
  writeFileSync(join(dist, 'assets', 'more.js'), `const k="${F.anthropic}"`);
  out = sink();
  assert.equal(await main([dist, '--baseline', base, '--compact'], { stdout: out, stderr: sink() }), 1);
  assert.match(out.text, /Anthropic/);
  assert.doesNotMatch(out.text, /OpenAI/);
  const cfg = join(root, 'cfg.json');
  writeFileSync(cfg, '{"ignore":[{"id":"x"}]}');
  const err = sink();
  assert.equal(await main([dist, '--config', cfg], { stdout: sink(), stderr: err }), 2);
  assert.match(err.text, /reason/);
});

test('SARIF from a folder scan uses repo-relative paths, stable fingerprints and severity scores', async () => {
  const root = tree({ 'dist/assets/app-Qw12Er34.js': `\n\nconst k="${F.openai}"` });
  const out = sink();
  const cwd = process.cwd();
  process.chdir(root);
  try {
    await main(['dist', '--sarif'], { stdout: out, stderr: sink() });
  } finally {
    process.chdir(cwd);
  }
  const s = JSON.parse(out.text);
  const res = s.runs[0].results[0];
  assert.equal(res.locations[0].physicalLocation.artifactLocation.uri, 'dist/assets/app-Qw12Er34.js');
  assert.equal(res.locations[0].physicalLocation.region.startLine, 3);
  assert.match(res.partialFingerprints['peekleak/v1'], /^openai-key:[0-9a-f]{12}$/);
  assert.equal(s.runs[0].tool.driver.rules[res.ruleIndex].properties['security-severity'], '9.5');
  assert.ok(!out.text.includes(F.openai));
});

test('monitor: first run lists everything, then only new findings; fixed ones are named; state holds no secrets', { timeout: 60000 }, async () => {
  const { startSampleApp } = await import('./helpers/sample-app.js');
  const a = await startSampleApp({ kind: 'clean', seed: 3 });
  const b = await startSampleApp({ kind: 'leaky', seed: 4 });
  const dir = mkdtempSync(join(tmpdir(), 'pk-mon-'));
  const cfg = join(dir, 'peekleak.json');
  const state = join(dir, 'state.json');
  writeFileSync(cfg, JSON.stringify({ targets: [{ url: a.url, name: 'marketing' }, { url: b.url, name: 'app' }], ignore: [{ id: 'exposed-git', reason: 'test: accepted for this run' }] }));
  const args = ['monitor', '--config', cfg, '--state', state, '--no-browser', '--json'];
  try {
    let out = sink();
    assert.equal(await main(args, { stdout: out, stderr: sink() }), 1, 'first run: leaky app fails');
    let r = JSON.parse(out.text);
    assert.equal(r.targets.length, 2);
    assert.ok(r.targets.every((t) => t.firstRun));
    assert.ok(r.findings.some((f) => f.site === 'app' && f.id === 'openai-key'));
    assert.ok(!r.findings.some((f) => f.id === 'exposed-git'), 'suppression applies in monitor mode');

    out = sink();
    assert.equal(await main(args, { stdout: out, stderr: sink() }), 0, 'second run: nothing new');
    r = JSON.parse(out.text);
    assert.equal(r.findings.length, 0);

    a.setFile('/assets/index-B7xQ2kLm.js', a.files['/assets/index-B7xQ2kLm.js'] + `\nconst x="${b.fakes.anthropic}";`);
    b.setFile('/.env', undefined);
    delete b.files['/.env'];
    out = sink();
    assert.equal(await main(args, { stdout: out, stderr: sink() }), 1, 'a new leak fails the run');
    r = JSON.parse(out.text);
    assert.deepEqual(r.findings.map((f) => `${f.site}:${f.id}`), ['marketing:anthropic-key']);
    assert.ok(r.targets.find((t) => t.name === 'app').fixed.some((t) => /Environment file/.test(t)), 'the removed .env is reported as fixed');
    const st = readFileSync(state, 'utf8');
    for (const v of [b.fakes.openai, b.fakes.anthropic, b.fakes.supabaseServiceRole]) assert.ok(!st.includes(v), 'state file holds no secrets');
  } finally {
    await a.close();
    await b.close();
  }
});
