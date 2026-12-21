// Network safety: private-address blocking (SSRF / DNS rebinding), proxies,
// decompression limits, timeouts, and terminal-safe output.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import zlib from 'node:zlib';
import { isPrivateAddress, isLocalHostname, guardedLookup, proxyFor } from '../src/net.js';
import { get, Budget } from '../src/http.js';
import { scan } from '../src/scan.js';
import { renderText, safe } from '../src/report.js';
import { parseArgs } from '../src/cli.js';
import { crawl } from '../src/crawl.js';
import { VERSION } from '../src/name.js';
import { readFileSync } from 'node:fs';

const listen = (handler) =>
  new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, '127.0.0.1', () => resolve({ server: s, port: s.address().port, close: () => new Promise((r) => s.close(r)) }));
  });

test('address classification: private, reserved and embedded-IPv4 forms are blocked; public ones are not', () => {
  const blocked = [
    '127.0.0.1', '127.255.255.254', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0',
    '192.0.2.10', '198.51.100.7', '203.0.113.9', '198.18.0.1', '224.0.0.1', '255.255.255.255',
    '::1', '::', 'fe80::1', 'fc00::1', 'fd12:3456::1', 'ff02::1', '2001:db8::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:169.254.169.254',
    '64:ff9b::a9fe:a9fe', '2002:c0a8:0101::1', '[::1]', 'not-an-ip',
  ];
  const allowed = ['8.8.8.8', '1.1.1.1', '93.184.216.34', '172.32.0.1', '100.128.0.1', '2606:4700::6810:84e5', '2001:4860:4860::8888', '::ffff:8.8.8.8', '64:ff9b::808:808'];
  for (const a of blocked) assert.equal(isPrivateAddress(a), true, `${a} should be blocked`);
  for (const a of allowed) assert.equal(isPrivateAddress(a), false, `${a} should be allowed`);
});

test('a target counts as local only when the user typed a local name', () => {
  for (const h of ['localhost', 'app.localhost', '127.0.0.1', '10.0.0.5', '[::1]', 'nas.local', 'api.internal', 'intranet', 'router.home.arpa']) assert.ok(isLocalHostname(h), h);
  for (const h of ['example.com', 'myapp.lovable.app', '8.8.8.8', 'localhost.evil.com', 'internal.example.com']) assert.ok(!isLocalHostname(h), h);
});

test('guarded lookup refuses a name if any of its addresses is private (rebinding, mixed records)', async () => {
  const fake = (map) => (host, opts, cb) => cb(null, map[host]);
  const lookup = guardedLookup({ resolver: fake({ 'ok.test': [{ address: '93.184.216.34', family: 4 }], 'meta.test': [{ address: '169.254.169.254', family: 4 }], 'mixed.test': [{ address: '93.184.216.34', family: 4 }, { address: '10.0.0.1', family: 4 }], 'v6.test': [{ address: '::ffff:127.0.0.1', family: 6 }] }) });
  const q = (h, o = {}) => new Promise((res) => lookup(h, o, (err, a, f) => res({ err, a, f })));
  assert.deepEqual((await q('ok.test')).a, '93.184.216.34');
  assert.deepEqual((await q('ok.test', { all: true })).a, [{ address: '93.184.216.34', family: 4 }]);
  for (const h of ['meta.test', 'mixed.test', 'v6.test']) assert.equal((await q(h)).err?.code, 'EBLOCKED', h);
  const open = guardedLookup({ allowPrivate: true, resolver: fake({ 'meta.test': [{ address: '169.254.169.254', family: 4 }] }) });
  const r = await new Promise((res) => open('meta.test', {}, (err, a) => res({ err, a })));
  assert.equal(r.a, '169.254.169.254');
});

test('the client refuses private IP literals and private DNS answers unless allowed, before connecting', async () => {
  let hits = 0;
  const s = await listen((req, res) => {
    hits++;
    res.end('hello');
  });
  try {
    const blockedIp = await get(`http://127.0.0.1:${s.port}/`, { budget: new Budget({ allowPrivate: false }) });
    assert.equal(blockedIp.ok, false);
    assert.match(blockedIp.error, /private or reserved address/);
    // A public-looking name whose DNS answer is loopback (DNS rebinding).
    const b = new Budget({ allowPrivate: false, resolver: (h, o, cb) => cb(null, [{ address: '127.0.0.1', family: 4 }]) });
    const rebound = await get(`http://rebind.example:${s.port}/`, { budget: b });
    b.close();
    assert.equal(rebound.ok, false);
    assert.match(rebound.error, /rebind\.example resolves to a private or reserved address \(127\.0\.0\.1\)/);
    assert.equal(hits, 0, 'no connection was made to the blocked address');
    const okB = new Budget({ allowPrivate: true, resolver: (h, o, cb) => cb(null, [{ address: '127.0.0.1', family: 4 }]) });
    const allowed = await get(`http://rebind.example:${s.port}/`, { budget: okB });
    okB.close();
    assert.equal(allowed.text, 'hello');
    assert.equal(hits, 1);
  } finally {
    await s.close();
  }
});

test('a scan of a public name that resolves to a private address is refused; --allow-private permits it', async () => {
  const s = await listen((req, res) => res.end('<html><body>hi</body></html>'));
  try {
    const resolver = (h, o, cb) => cb(null, [{ address: '127.0.0.1', family: 4 }]);
    const r = await scan(`http://shop.example:${s.port}/`, { skipProbes: true, budget: { resolver } });
    assert.equal(r.finalUrl, `http://shop.example:${s.port}/`);
    assert.match(r.errors[0].error, /private or reserved address/);
    const r2 = await scan(`http://shop.example:${s.port}/`, { skipProbes: true, allowPrivate: true, budget: { resolver } });
    assert.equal(r2.errors.length, 0);
  } finally {
    await s.close();
  }
});

test('redirects into a private address are refused even when same-site', async () => {
  const s = await listen((req, res) => {
    res.writeHead(302, { location: `http://evil.example:${s.port}/inner` });
    res.end();
  });
  try {
    let n = 0;
    const resolver = (h, o, cb) => cb(null, [{ address: n++ === 0 ? '127.0.0.1' : '127.0.0.1', family: 4 }]);
    const b = new Budget({ allowPrivate: false, resolver });
    const r = await get(`http://evil.example:${s.port}/`, { budget: b, allowRedirect: () => true });
    b.close();
    assert.equal(r.ok, false);
    assert.match(r.error, /private or reserved/);
  } finally {
    await s.close();
  }
});

test('gzip, deflate and brotli bodies are decoded; a decompression bomb is cut at the per-file cap', async () => {
  const text = 'const k = "hello";\n'.repeat(200);
  const bomb = zlib.gzipSync(Buffer.alloc(50 * 1024 * 1024, 0x61)); // 50 MB of "a" in ~50 KB
  const s = await listen((req, res) => {
    const enc = req.url.slice(1);
    if (enc === 'bomb') {
      res.writeHead(200, { 'content-encoding': 'gzip' });
      return res.end(bomb);
    }
    const body = enc === 'gzip' ? zlib.gzipSync(text) : enc === 'deflate' ? zlib.deflateSync(text) : enc === 'br' ? zlib.brotliCompressSync(text) : text;
    res.writeHead(200, enc === 'plain' ? {} : { 'content-encoding': enc });
    res.end(body);
  });
  try {
    const b = new Budget({ allowPrivate: true, maxFileBytes: 1024 * 1024 });
    for (const enc of ['plain', 'gzip', 'deflate', 'br']) assert.equal((await get(`http://127.0.0.1:${s.port}/${enc}`, { budget: b })).text, text, enc);
    const t = Date.now();
    const r = await get(`http://127.0.0.1:${s.port}/bomb`, { budget: b });
    assert.equal(r.truncated, true);
    assert.equal(r.body.length, 1024 * 1024);
    assert.ok(Date.now() - t < 5000);
    b.close();
  } finally {
    await s.close();
  }
});

test('broken servers (corrupt gzip, connection reset mid-body, garbage response) fail cleanly', async () => {
  const s = await listen((req, res) => {
    if (req.url === '/badgzip') {
      res.writeHead(200, { 'content-encoding': 'gzip' });
      return res.end(Buffer.from('this is not gzip at all'));
    }
    if (req.url === '/reset') {
      res.writeHead(200, { 'content-length': '100000' });
      res.write('x'.repeat(1000));
      return setTimeout(() => req.socket.destroy(), 20);
    }
    req.socket.end('NOT HTTP AT ALL\r\n\r\n');
  });
  try {
    const b = new Budget({ allowPrivate: true });
    for (const p of ['/badgzip', '/reset', '/garbage']) {
      const r = await get(`http://127.0.0.1:${s.port}${p}`, { budget: b });
      assert.equal(r.ok, false, p);
      assert.ok(r.error, `${p} reports an error`);
    }
    b.close();
  } finally {
    await s.close();
  }
});

test('a server that never finishes is cut off at the timeout', async () => {
  const s = await listen((req, res) => {
    res.writeHead(200);
    res.write('partial');
    // never ends
  });
  try {
    const b = new Budget({ allowPrivate: true, timeoutMs: 500 });
    const t = Date.now();
    const r = await get(`http://127.0.0.1:${s.port}/`, { budget: b });
    b.close();
    assert.equal(r.ok, false);
    assert.equal(r.error, 'TimeoutError');
    assert.ok(Date.now() - t < 3000);
  } finally {
    s.server.closeAllConnections();
    await s.close();
  }
});

test('HTTPS_PROXY / NO_PROXY are read the way curl and npm read them', () => {
  const env = { HTTPS_PROXY: 'http://proxy.corp:3128', no_proxy: 'localhost,.internal.corp,10.0.0.0/8,exact.com:8443' };
  assert.equal(proxyFor('https://example.com/', env)?.host, 'proxy.corp:3128');
  assert.equal(proxyFor('http://example.com/', env), null, 'HTTPS_PROXY is not used for http URLs');
  assert.equal(proxyFor('https://localhost:3000/', env), null);
  assert.equal(proxyFor('https://api.internal.corp/', env), null);
  assert.equal(proxyFor('https://internal.corp/', env), null);
  assert.equal(proxyFor('https://10.2.3.4/', env), null);
  assert.equal(proxyFor('https://exact.com:8443/', env), null);
  assert.notEqual(proxyFor('https://exact.com/', env), null, 'port in NO_PROXY must match');
  assert.equal(proxyFor('https://x.com/', { https_proxy: 'proxy:8080', NO_PROXY: '*' }), null);
  assert.equal(proxyFor('https://x.com/', { https_proxy: 'proxy:8080' }).href, 'http://proxy:8080/');
});

test('requests go through an HTTP CONNECT proxy when HTTPS_PROXY is set', async () => {
  // A tiny CONNECT proxy that records what it was asked to reach. The target
  // itself is plain TCP here, so the TLS handshake fails, which is fine: the
  // test only checks that the client asked the proxy, not the target, to connect.
  const asked = [];
  const proxy = http.createServer();
  proxy.on('connect', (req, sock) => {
    asked.push(req.url);
    sock.end('HTTP/1.1 403 Forbidden\r\n\r\n');
  });
  await new Promise((r) => proxy.listen(0, '127.0.0.1', r));
  try {
    const b = new Budget({ env: { HTTPS_PROXY: `http://127.0.0.1:${proxy.address().port}` } });
    const r = await get('https://far-away.example/x', { budget: b });
    b.close();
    assert.deepEqual(asked, ['far-away.example:443']);
    assert.equal(r.ok, false);
    assert.equal(r.error, 'EPROXY');
  } finally {
    await new Promise((r) => proxy.close(r));
  }
});

test('terminal output escapes control characters and bidi overrides from scanned content', () => {
  const evil = 'src/\x1b]8;;https://evil.test\x07click\x1b]8;;\x07\x1b[2J\u202Egnp.exe\n.ts';
  assert.ok(!/[\x00-\x1f\u202e]/.test(safe(evil)));
  const report = { target: 'http://a.test/', finalUrl: 'http://a.test/', mode: 'passive', durationMs: 1, stats: {}, summary: { medium: 1 }, notes: [], findings: [{ id: 'public-source-maps', severity: 'medium', title: 'Source maps are public', detail: evil, why: 'w', fix: 'f', location: { source: `http://a.test/a.js.map → ${evil}`, line: 1, col: 1 } }] };
  for (const compact of [false, true]) {
    const out = renderText(report, { compact });
    // Only the renderer's own color codes (ESC [ digits ; m) may appear.
    assert.ok(!/\x1b(?!\[[\d;]*m)/.test(out), 'no foreign escape sequences');
    assert.ok(!/[\x07\u202e]/.test(out));
  }
});

test('a hostile data: source map with broken percent-encoding does not crash the crawl', async () => {
  const s = await listen((req, res) => {
    if (req.url === '/') return res.end('<script src="/a.js"></script>');
    res.writeHead(200, { 'content-type': 'application/javascript' });
    res.end('console.log(1);\n//# sourceMappingURL=data:application/json,%E0%A4%A');
  });
  try {
    const b = new Budget({ allowPrivate: true });
    const c = await crawl(`http://127.0.0.1:${s.port}/`, { budget: b });
    b.close();
    assert.equal(c.jsCount, 1);
    assert.equal(c.sourceMaps.length, 0);
  } finally {
    await s.close();
  }
});

test('numeric options are validated', () => {
  for (const bad of [['--max-requests', 'x'], ['--timeout', '0'], ['--timeout', '-5'], ['--port', '70000'], ['--max-requests', '1.5']]) {
    assert.throws(() => parseArgs(['https://a.test', ...bad]), /whole number/, bad.join(' '));
  }
  assert.equal(parseArgs(['https://a.test', '--timeout', '30', '--allow-private']).allowPrivate, true);
});

test('the version shown is the version in package.json', () => {
  assert.equal(VERSION, JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version);
});

test('only GET and HEAD can be sent', async () => {
  await assert.rejects(get('http://127.0.0.1:1/', { method: 'POST' }), /only GET\/HEAD/);
  assert.equal((await get('file:///etc/passwd')).ok, false);
  void net;
});
