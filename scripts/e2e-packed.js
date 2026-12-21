// End-to-end test of the real, packed package on its real path:
//   npm pack -> npm install -g <tarball> into a clean prefix -> run the installed
//   `peekleak` command, and `npx <tarball>`, against the local leaky sample app.
// Nothing leaves this machine: the sample app and its mock backend are local.
import { spawnSync, spawn } from 'node:child_process';
import { mkdtempSync, rmSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import assert from 'node:assert/strict';

const win = process.platform === 'win32';
// Windows can only start .cmd shims through a shell; everything else runs directly.
const run = (cmd, args, opts = {}) => {
  const r = spawnSync(cmd, args, { encoding: 'utf8', shell: win && /\.cmd$/i.test(cmd), ...opts });
  if (r.error) throw r.error;
  return r;
};
const root = resolve(new URL('..', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const work = mkdtempSync(join(tmpdir(), 'peekleak-e2e-'));
const npm = win ? 'npm.cmd' : 'npm';
const npx = win ? 'npx.cmd' : 'npx';
let app;
try {
  const p = run(npm, ['pack', '--pack-destination', work, '--ignore-scripts'], { cwd: root });
  assert.equal(p.status, 0, p.stderr);
  const tgz = join(work, readdirSync(work).find((f) => f.endsWith('.tgz')));
  console.log(`packed ${tgz}`);

  const prefix = join(work, 'prefix');
  const i = run(npm, ['install', '-g', '--prefix', prefix, '--no-audit', '--no-fund', tgz], { cwd: work });
  assert.equal(i.status, 0, i.stderr);
  const bin = win ? join(prefix, 'peekleak.cmd') : join(prefix, 'bin', 'peekleak');
  console.log(`installed to ${bin}`);

  const v = run(bin, ['--version'], { cwd: work });
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  assert.equal(v.stdout.trim(), pkg.version, 'installed command reports the package version');

  // Start the leaky sample app (local only, with its mock backend) and wait
  // until it listens. --verified publishes the ownership file, as an owner would.
  const home = join(work, 'home');
  app = spawn(process.execPath, [join(root, 'demo', 'sample-app.js'), '--verified'], { cwd: root, stdio: ['ignore', 'pipe', 'inherit'], env: { ...process.env, PEEKLEAK_HOME: home } });
  let endpoints = '';
  await new Promise((ok, bad) => {
    let out = '';
    app.stdout.on('data', (d) => {
      out += d;
      const m = /PEEKLEAK_ENDPOINTS='([^']+)'/.exec(out);
      if (m) {
        endpoints = m[1];
        ok();
      }
    });
    app.once('exit', (c) => bad(new Error(`sample app exited ${c}`)));
    setTimeout(() => bad(new Error('sample app did not start')), 15000);
  });
  const target = 'http://127.0.0.1:5173';
  const env = { ...process.env, PEEKLEAK_HOME: home, NO_COLOR: '1' };

  const check = (label, r) => {
    console.log(`\n--- ${label}: exit ${r.status} ---\n${r.stdout}`);
    assert.equal(r.status, 1, `${label}: findings at or above "high" exit 1 (stderr: ${r.stderr})`);
  };
  const text = run(bin, [target], { cwd: work, env });
  check('installed peekleak (text)', text);
  for (const want of ['OpenAI API key', 'Stripe (or Clerk) live secret key', 'Supabase service_role key', 'Environment file is public (/.env)', 'Git repository is public (/.git)', 'Google API key used to call Gemini']) {
    assert.ok(text.stdout.includes(want), `text report mentions "${want}"`);
  }

  const json = run(bin, [target, '--json'], { cwd: work, env });
  check('installed peekleak --json', { ...json, stdout: '(json, ' + json.stdout.length + ' bytes)' });
  const rep = JSON.parse(json.stdout);
  assert.ok(rep.summary.critical >= 5, `at least 5 critical findings (got ${rep.summary.critical})`);
  assert.ok(!/sk_live_[A-Za-z0-9]{20}|sk-proj-[A-Za-z0-9_-]{30}/.test(json.stdout), 'no full secret in JSON output');

  const nx = run(npx, ['--yes', '--package', tgz, 'peekleak', target, '--compact'], { cwd: work, env });
  check('npx <tarball> peekleak --compact', nx);

  const deep = run(bin, [target, '--deep', '--compact'], { cwd: work, env: { ...env, PEEKLEAK_ENDPOINTS: endpoints } });
  check('installed peekleak --deep (mock backend)', deep);
  for (const want of ['Supabase table "profiles" is readable by anyone', 'Firebase Realtime Database is readable by anyone', 'OpenAI API key, and it still works']) {
    assert.ok(deep.stdout.includes(want), `deep report mentions "${want}"`);
  }

  // Real browser on the real installed command: an app whose leaks only appear when its JavaScript runs.
  const { findChrome } = await import('../src/cdp.js');
  if (findChrome() || process.env.PEEKLEAK_REQUIRE_CHROME === '1') {
    const { startRuntimeApp, ROW_EMAILS } = await import('../test/helpers/runtime-app.js');
    const rt = await startRuntimeApp();
    try {
      // async spawn: the runtime app lives in this process and must keep serving.
      const r = await new Promise((ok) => {
        const c = spawn(bin, [rt.url, '--browser', 'on', '--json'], { cwd: work, env, shell: win });
        let stdout = '';
        let stderr = '';
        c.stdout.on('data', (d) => (stdout += d));
        c.stderr.on('data', (d) => (stderr += d));
        c.once('exit', (status) => ok({ status, stdout, stderr }));
      });
      assert.equal(r.status, 1, `browser run exits 1 (stderr: ${r.stderr})`);
      const br = JSON.parse(r.stdout);
      assert.ok(br.browser?.used, `browser used (${JSON.stringify(br.browser)})`);
      const ids = br.findings.map((f) => f.id);
      for (const want of ['openai-key', 'page-loads-supabase-rows', 'page-writes-on-load']) assert.ok(ids.includes(want), `browser run finds ${want} (got ${ids.join(', ')})`);
      assert.ok(!rt.log.some((l) => !['GET', 'HEAD'].includes(l.method)), 'browser run sent no write to the app');
      for (const v of [rt.fakes.openai, ...ROW_EMAILS]) assert.ok(!r.stdout.includes(v), 'no secret or row value in output');
      console.log(`\n--- installed peekleak --browser on: ${br.browser.version}, ${br.browser.pages.length} pages, ${br.browser.requests} requests, findings: ${ids.join(', ')}`);
    } finally {
      await rt.close();
    }
  } else console.log('\n(no Chrome here: browser end-to-end skipped)');

  const clean = run(bin, ['http://127.0.0.1:1', '--timeout', '3'], { cwd: work, env });
  assert.equal(clean.status, 2, 'unreachable site exits 2');
  console.log('\nunreachable site: exit 2 as expected');
  console.log('\nE2E OK: the packed package installs, runs and finds the planted leaks.');
} finally {
  app?.kill();
  rmSync(work, { recursive: true, force: true });
}
