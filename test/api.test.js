// API surface checks: personal data to anonymous visitors, CORS with
// credentials, GraphQL introspection over GET; never POST, never action-like paths.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { jsonFields, endpointsFromCode } from '../src/api.js';
import { scan } from '../src/scan.js';
import { tokenFor, expectedValue } from '../src/verify.js';

process.env.PEEKLEAK_HOME ||= mkdtempSync(join(tmpdir(), 'pk-home-'));

test('jsonFields keeps field names and counts, never values', () => {
  const r = jsonFields('[{"id":1,"email":"a@b.c","profile":{"phone":"1"}},{"id":2}]');
  assert.deepEqual(r.fields.sort(), ['email', 'id', 'phone', 'profile']);
  assert.equal(r.rows, 2);
  assert.ok(!JSON.stringify(r).includes('a@b.c'));
  assert.equal(jsonFields('<html>'), null);
});

test('endpointsFromCode finds API paths, skips templates and traversal', () => {
  const files = [{ kind: 'js', text: 'fetch("/api/users");fetch(`/api/${x}`);fetch("/graphql");const a="/api/../etc";axios.get("/v1/orders/")' }];
  assert.deepEqual(endpointsFromCode(files, 'https://app.example/').sort(), ['https://app.example/api/users', 'https://app.example/graphql', 'https://app.example/v1/orders']);
});

test('deep: code-only endpoints get one anonymous GET (not action paths); GraphQL introspection over GET only', async () => {
  const log = [];
  const holder = {};
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    log.push(`${req.method} ${u.pathname}`);
    if (u.pathname === '/.well-known/peekleak-verify.txt') return res.end(expectedValue(tokenFor(holder.url)) + '\n');
    if (u.pathname === '/api/admin/users') return res.writeHead(200, { 'content-type': 'application/json' }).end('[{"id":1,"email":"x@example.com","password_hash":"$2b$..."}]');
    if (u.pathname === '/api/send-email') return res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}');
    if (u.pathname === '/graphql') {
      if (req.method === 'GET' && u.searchParams.get('query')?.includes('__schema')) return res.writeHead(200, { 'content-type': 'application/json' }).end('{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query","kind":"OBJECT"},{"name":"Secret","kind":"OBJECT"}]}}}');
      return res.writeHead(405).end();
    }
    if (u.pathname === '/') return res.writeHead(200, { 'content-type': 'text/html' }).end('<!doctype html><script>fetch("/api/admin/users");fetch("/api/send-email");fetch("/graphql",{method:"POST"});</script>');
    res.writeHead(404).end();
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  holder.url = `http://127.0.0.1:${srv.address().port}`;
  try {
    tokenFor(holder.url);
    const r = await scan(holder.url, { deep: true, browser: false });
    assert.equal(r.ownership.verified, true);
    const ids = r.findings.map((f) => f.id);
    assert.ok(ids.includes('api-personal-data-anonymous'), ids.join(', '));
    assert.match(r.findings.find((f) => f.id === 'api-personal-data-anonymous').detail, /email, password_hash/);
    assert.ok(ids.includes('graphql-introspection-open'));
    assert.ok(!log.includes('GET /api/send-email'), 'action-like endpoint must never be called');
    assert.ok(log.every((l) => l.startsWith('GET ') || l.startsWith('HEAD ')), log.join('\n'));
    assert.ok(r.api.endpoints.some((e) => e.url.endsWith('/api/send-email')), 'it is still listed in the API map');
    assert.ok(!JSON.stringify(r).includes('x@example.com'));
  } finally {
    srv.close();
  }
});
