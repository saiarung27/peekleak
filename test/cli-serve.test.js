import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync, execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { main, parseArgs } from '../src/cli.js';
import { createApp } from '../src/serve.js';
import { startSampleApp } from './helpers/sample-app.js';

process.env.PEEKLEAK_HOME = mkdtempSync(join(tmpdir(), 'pk-'));
process.env.NO_COLOR = '1';
const BIN = fileURLToPath(new URL('../bin/peekleak.js', import.meta.url));

let leaky, clean;
before(async () => {
  leaky = await startSampleApp({ kind: 'leaky', seed: 31 });
  clean = await startSampleApp({ kind: 'clean', seed: 32 });
});
after(async () => {
  await leaky.close();
  await clean.close();
});

function cap() {
  let s = '';
  return { write: (x) => (s += x), get text() { return s; }, isTTY: false };
}

test('exit code 1 when critical findings exist, 0 when clean', async () => {
  const o1 = cap();
  assert.equal(await main([leaky.url], { stdout: o1, stderr: cap() }), 1);
  assert.match(o1.text, /CRITICAL/);
  const o2 = cap();
  assert.equal(await main([clean.url], { stdout: o2, stderr: cap() }), 0);
  assert.match(o2.text, /0 issues|low/);
});

test('--fail-on controls the threshold', async () => {
  assert.equal(await main([clean.url, '--fail-on', 'info'], { stdout: cap(), stderr: cap() }), 1);
  assert.equal(await main([leaky.url, '--fail-on', 'none'], { stdout: cap(), stderr: cap() }), 0);
});

test('--json and --sarif are valid JSON', async () => {
  const j = cap();
  await main([leaky.url, '--json'], { stdout: j, stderr: cap() });
  const r = JSON.parse(j.text);
  assert.ok(r.findings.length > 5);
  assert.ok(r.findings.every((f) => !('value' in f)));
  const s = cap();
  await main([leaky.url, '--sarif'], { stdout: s, stderr: cap() });
  const sarif = JSON.parse(s.text);
  assert.equal(sarif.version, '2.1.0');
  assert.ok(sarif.runs[0].results.length > 5);
});

test('unreachable site exits 2', async () => {
  const e = cap();
  assert.equal(await main(['http://127.0.0.1:1'], { stdout: cap(), stderr: e }), 2);
});

test('bad options exit 2 with help', async () => {
  const e = cap();
  assert.equal(await main(['--nope'], { stdout: cap(), stderr: e }), 2);
  assert.match(e.text, /Unknown option/);
  assert.throws(() => parseArgs(['x', '--fail-on', 'bad']));
});

test('verify prints the file method (no DNS for an IP) and --check fails until the file is there', async () => {
  const o = cap();
  assert.equal(await main(['verify', clean.url], { stdout: o, stderr: cap() }), 0);
  const line = /(peekleak-verify=\S+)/.exec(o.text)[1];
  assert.doesNotMatch(o.text, /DNS TXT/);
  assert.equal(await main(['verify', clean.url, '--check'], { stdout: cap(), stderr: cap() }), 1);
  clean.setFile('/.well-known/peekleak-verify.txt', line);
  const ok = cap();
  assert.equal(await main(['verify', clean.url, '--check'], { stdout: ok, stderr: cap() }), 0);
  assert.match(ok.text, /Verified by file/);
});

test('the real binary runs (--version, scan)', async () => {
  const v = spawnSync(process.execPath, [BIN, '--version'], { encoding: 'utf8' });
  assert.equal(v.status, 0);
  assert.match(v.stdout, /^\d+\.\d+\.\d+/);
  // async spawn: the sample app lives in this process and must keep serving
  const s = await new Promise((resolve) => execFile(process.execPath, [BIN, leaky.url, '--json'], (err, stdout) => resolve({ status: err ? err.code : 0, stdout })));
  assert.equal(s.status, 1);
  assert.ok(JSON.parse(s.stdout).summary.critical >= 1);
});

test('web UI: token, host and origin checks', async () => {
  const app = createApp({ token: 'tok123', scanFn: async (url) => ({ url, findings: [] }) });
  const port = await app.listen(0);
  const base = `http://127.0.0.1:${port}`;
  try {
    assert.equal((await fetch(`${base}/`)).status, 403);
    const page = await fetch(`${base}/?t=tok123`);
    assert.equal(page.status, 200);
    assert.match(page.headers.get('content-security-policy'), /default-src 'none'/);
    const post = (headers) => fetch(`${base}/api/scan`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify({ url: 'https://a.test' }) });
    assert.equal((await post({})).status, 403);
    assert.equal((await post({ 'x-token': 'tok123', origin: 'https://evil.test' })).status, 403);
    const ok = await post({ 'x-token': 'tok123', origin: base });
    assert.equal(ok.status, 200);
    assert.equal((await ok.json()).url, 'https://a.test');
    // DNS rebinding: a foreign Host header is refused even with the token
    const { request } = await import('node:http');
    const status = await new Promise((resolve) => {
      const r = request({ host: '127.0.0.1', port, path: '/?t=tok123', headers: { host: 'evil.test' } }, (res) => resolve(res.statusCode));
      r.end();
    });
    assert.equal(status, 421);
  } finally {
    app.server.close();
  }
});
