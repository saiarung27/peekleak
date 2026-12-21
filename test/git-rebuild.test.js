// Rebuilding an exposed .git from a REAL repository made with the git CLI,
// served file-by-file over HTTP the way a misconfigured host serves it. Tests
// both loose objects and a packed repository (git gc, with deltas), a secret
// that a later commit deleted, and the full deep scan path.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, existsSync, statSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import http from 'node:http';
import { dumpGit, applyDelta } from '../src/gitdump.js';
import { Budget } from '../src/http.js';
import { scan } from '../src/scan.js';
import { tokenFor, expectedValue } from '../src/verify.js';
import { safeRelative, saveSources } from '../src/save.js';
import { makeFakes } from './helpers/fakes.js';

process.env.PEEKLEAK_HOME ||= mkdtempSync(join(tmpdir(), 'pk-home-'));
const F = makeFakes(77);
const hasGit = spawnSync('git', ['--version']).status === 0;
const gt = hasGit ? test : test.skip;

function git(cwd, ...args) {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.com', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.com', GIT_CONFIG_NOSYSTEM: '1', HOME: cwd } });
  if (r.status !== 0) throw new Error(r.stderr);
  return r.stdout.trim();
}

function makeRepo() {
  const dir = mkdtempSync(join(tmpdir(), 'pk-repo-'));
  git(dir, 'init', '-q', '-b', 'main');
  const big = Array.from({ length: 400 }, (_, i) => `export const row${i} = "value number ${i} for the delta test";`).join('\n');
  writeFileSync(join(dir, 'data.js'), big);
  writeFileSync(join(dir, 'config.js'), `export const stripe = "${F.stripeLive}";\n`);
  git(dir, 'add', '.');
  git(dir, 'commit', '-q', '-m', 'first version');
  writeFileSync(join(dir, 'data.js'), big + '\nexport const extra = 1;');
  writeFileSync(join(dir, 'config.js'), 'export const stripe = process.env.STRIPE_KEY;\n');
  git(dir, 'commit', '-qam', 'move the key to an env var');
  writeFileSync(join(dir, 'README.md'), '# app\n');
  git(dir, 'add', '.');
  git(dir, 'commit', '-q', '-m', `docs (temporary token ${F.github})`);
  return dir;
}

function serveDir(root, extra = {}) {
  return new Promise((resolve) => {
    const log = [];
    const s = http.createServer((req, res) => {
      const p = decodeURIComponent(new URL(req.url, 'http://x').pathname);
      log.push(p);
      if (extra[p] !== undefined) return res.writeHead(200, { 'content-type': 'text/plain' }).end(extra[p]);
      if (p.startsWith('/.git/') && !p.includes('..')) {
        const f = join(root, p);
        if (existsSync(f) && statSync(f).isFile()) return res.writeHead(200).end(readFileSync(f));
      }
      if (p === '/' || p === '/index.html') return res.writeHead(200, { 'content-type': 'text/html' }).end('<!doctype html><title>x</title><h1>hi</h1>');
      res.writeHead(404).end('not found');
    });
    s.listen(0, '127.0.0.1', () => resolve({ url: `http://127.0.0.1:${s.address().port}`, log, close: () => new Promise((r) => s.close(r)) }));
  });
}

let repo;
before(() => {
  if (hasGit) repo = makeRepo();
});
after(() => repo && rmSync(repo, { recursive: true, force: true }));

gt('rebuilds loose objects: current files, the deleted secret in history, commit messages', async () => {
  const srv = await serveDir(repo);
  try {
    const budget = new Budget({ allowPrivate: true });
    const g = await dumpGit(`${srv.url}/.git/`, { budget });
    budget.close();
    assert.equal(g.branch, 'main');
    assert.equal(g.commits, 3);
    assert.equal(g.packs, 0);
    const paths = g.files.map((f) => f.path).sort();
    assert.ok(paths.includes('README.md') && paths.includes('data.js') && paths.includes('config.js'));
    assert.ok(g.files.some((f) => f.text.includes(F.stripeLive)), 'old version with the key is recovered');
    assert.ok(g.messages.some((m) => m.text.includes(F.github)));
    assert.deepEqual(g.errors, []);
  } finally {
    await srv.close();
  }
});

gt('rebuilds a packed repository with deltas', async () => {
  const packed = mkdtempSync(join(tmpdir(), 'pk-packed-'));
  git(packed, 'clone', '-q', '--no-local', repo, 'r');
  const r = join(packed, 'r');
  git(r, 'gc', '-q', '--aggressive');
  git(r, 'update-server-info'); // writes objects/info/packs, as dumb HTTP hosting expects
  assert.ok(readdirSync(join(r, '.git', 'objects', 'pack')).some((f) => f.endsWith('.pack')));
  const srv = await serveDir(r);
  try {
    const budget = new Budget({ allowPrivate: true });
    const g = await dumpGit(`${srv.url}/.git/`, { budget });
    budget.close();
    assert.ok(g.packs >= 1, 'pack file used');
    assert.equal(g.commits, 3);
    const data = g.files.filter((f) => f.path === 'data.js');
    assert.equal(data.length, 2, 'both versions of data.js (one stored as a delta) are rebuilt');
    assert.ok(data.some((f) => f.text.endsWith('export const extra = 1;')));
    assert.ok(g.files.some((f) => f.text.includes(F.stripeLive)));
    assert.deepEqual(g.errors, []);
  } finally {
    await srv.close();
    rmSync(packed, { recursive: true, force: true });
  }
});

gt('deep scan of a site with a public .git reports the history secret, read-only; --save-sources writes the files safely', async () => {
  {
    const s3 = await new Promise((resolve) => {
      const holder = {};
      const server = http.createServer((req, res) => {
        const p = decodeURIComponent(new URL(req.url, 'http://x').pathname);
        if (req.method !== 'GET' && req.method !== 'HEAD') holder.write = true;
        if (p === '/.well-known/peekleak-verify.txt') return res.writeHead(200).end(expectedValue(tokenFor(holder.url)) + '\n');
        if (p.startsWith('/.git/') && !p.includes('..')) {
          const f = join(repo, p);
          if (existsSync(f) && statSync(f).isFile()) return res.writeHead(200).end(readFileSync(f));
        }
        if (p === '/') return res.writeHead(200, { 'content-type': 'text/html' }).end('<!doctype html><h1>hi</h1>');
        res.writeHead(404).end('nope');
      });
      server.listen(0, '127.0.0.1', () => {
        holder.url = `http://127.0.0.1:${server.address().port}`;
        resolve({ holder, close: () => new Promise((r) => server.close(r)) });
      });
    });
    const out = mkdtempSync(join(tmpdir(), 'pk-save-'));
    try {
      tokenFor(s3.holder.url);
      const r = await scan(s3.holder.url, { deep: true, browser: false, saveSources: out, budget: { maxRequests: 400 } });
      assert.equal(r.ownership.verified, true, JSON.stringify(r.ownership));
      const ids = r.findings.map((f) => f.id);
      assert.ok(ids.includes('git-history-rebuilt'), ids.join(', '));
      const stripe = r.findings.find((f) => f.id === 'stripe-secret-key');
      assert.ok(stripe, 'secret deleted in a later commit is still found');
      assert.match(stripe.location.source, /config\.js @ [0-9a-f]{7}$/);
      assert.ok(r.findings.some((f) => f.id === 'github-token' && /commit [0-9a-f]{7} message/.test(f.location.source)));
      assert.ok(!s3.holder.write, 'only GET/HEAD');
      assert.ok(!JSON.stringify(r).includes(F.stripeLive));
      assert.ok(existsSync(join(out, 'git', 'config.js')), 'recovered files saved for review');
    } finally {
      await s3.close();
      rmSync(out, { recursive: true, force: true });
    }
  }
});

test('saved paths can never escape the folder', () => {
  assert.equal(safeRelative('../../../etc/passwd'), 'etc/passwd');
  assert.equal(safeRelative('webpack://app/./src/App.tsx'), 'src/App.tsx');
  assert.equal(safeRelative('C:\\Windows\\system32\\x.dll'), 'Windows/system32/x.dll');
  assert.equal(safeRelative('/abs/path.js'), 'abs/path.js');
  assert.equal(safeRelative('a/\u001b[31mred'), 'a/_[31mred');
  assert.equal(safeRelative('aux.js'), '_aux.js');
  const dir = mkdtempSync(join(tmpdir(), 'pk-esc-'));
  const n = saveSources([{ path: '../../escape.txt', text: 'x' }, { path: 'src/a.js', text: 'a' }, { path: 'src/a.js', text: 'b' }], join(dir, 'out'));
  assert.equal(n, 3);
  assert.ok(!existsSync(join(dir, 'escape.txt')));
  assert.ok(existsSync(join(dir, 'out', 'escape.txt')));
  rmSync(dir, { recursive: true, force: true });
});

test('delta decoder rejects malformed input instead of reading out of range', () => {
  const base = Buffer.from('hello world');
  // src size 11, dst size 5, copy offset 0 size 5
  assert.equal(applyDelta(base, Buffer.from([11, 5, 0x91, 0, 5])).toString(), 'hello');
  assert.throws(() => applyDelta(base, Buffer.from([11, 5, 0x91, 50, 5])), /out of range/);
  assert.throws(() => applyDelta(base, Buffer.from([10, 5, 0x91, 0, 5])), /size mismatch/);
});
