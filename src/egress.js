// The browser's only way out to the network.
//
// A real browser resolves names and opens sockets itself, so the address guard
// in net.js would not see its traffic. peekleak therefore starts Chrome with
// this proxy as its only route (--proxy-server, no loopback bypass, and a host
// resolver that resolves nothing itself). Every connection the page tries to
// make arrives here as a CONNECT (https, wss) or an absolute-form request
// (plain http), and is checked the same way as peekleak's own requests:
//
//  - the name is resolved with guardedLookup and refused if any address is
//    private or reserved (unless the user pointed peekleak at a private site),
//    and the socket connects to exactly the address that was checked;
//  - byte and connection budgets apply;
//  - only peekleak's browser can use the proxy: it requires a random
//    per-scan credential, which the browser supplies through DevTools.
//
// When peekleak itself runs behind an HTTP(S) proxy (HTTPS_PROXY), connections
// are chained through it with CONNECT; then the upstream proxy resolves names
// and only IP literals can be checked here (same limit as http.js).

import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
import { guardedLookup, isPrivateAddress, proxyFor, BlockedAddressError } from './net.js';
import { tunnel } from './http.js';

/** Split "host:port" or "[v6]:port". Returns null if malformed. */
export function splitHostPort(s, defaultPort) {
  const m = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(s) || /^([^:[\]]+)(?::(\d{1,5}))?$/.exec(s);
  if (!m) return null;
  const port = m[2] ? Number(m[2]) : defaultPort;
  if (!port || port > 65535) return null;
  return { host: m[1].toLowerCase(), port };
}

/**
 * Start the proxy. Returns { port, username, password, close(), stats }.
 * `budget` is a Budget from http.js (allowPrivate, resolver, env, byte limit).
 */
export function startEgress({ budget, maxConnections = 400, connectTimeoutMs = 15000, onEvent = () => {} } = {}) {
  const username = 'peekleak';
  const password = crypto.randomBytes(18).toString('base64url');
  const expected = 'Basic ' + Buffer.from(`${username}:${password}`).toString('base64');
  const allowPrivate = !!budget?.allowPrivate;
  const lookup = guardedLookup({ allowPrivate, resolver: budget?.resolver });
  const env = budget?.env ?? process.env;
  const stats = { connections: 0, refused: [], hosts: new Set(), bytesIn: 0, bytesOut: 0 };
  const sockets = new Set();

  const authOk = (req) => {
    const got = String(req.headers['proxy-authorization'] || '');
    const a = Buffer.from(got);
    const b = Buffer.from(expected);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  };
  const refuse = (host, reason) => {
    if (stats.refused.length < 200) stats.refused.push({ host, reason });
    onEvent({ type: 'refused', host, reason });
  };
  const overBudget = () => stats.connections >= maxConnections || (budget && budget.bytes >= budget.maxBytes) || (budget && Date.now() > budget.deadline);

  /** Open a vetted TCP connection to host:port (directly or through the upstream proxy). */
  const dial = async (host, port, scheme) => {
    if (net.isIP(host) && !allowPrivate && isPrivateAddress(host)) throw new BlockedAddressError(host, host);
    const upstream = proxyFor(`${scheme}://${net.isIPv6(host) ? `[${host}]` : host}:${port}/`, env);
    if (upstream) return tunnel(upstream, host, port, connectTimeoutMs);
    return new Promise((resolve, reject) => {
      const s = net.connect({ host, port, lookup, timeout: connectTimeoutMs });
      s.once('connect', () => {
        s.setTimeout(0);
        resolve(s);
      });
      s.once('timeout', () => s.destroy(Object.assign(new Error('connect timeout'), { code: 'ETIMEDOUT' })));
      s.once('error', reject);
    });
  };

  const count = (s, dir) =>
    s.on('data', (d) => {
      stats[dir] += d.length;
      if (budget && dir === 'bytesIn') budget.bytes += d.length;
    });
  const track = (s) => {
    sockets.add(s);
    s.once('close', () => sockets.delete(s));
    s.on('error', () => {});
  };

  const server = http.createServer();
  server.on('connection', track);

  // https / wss: CONNECT host:port
  server.on('connect', async (req, client, head) => {
    const target = splitHostPort(req.url, 443);
    const deny = (code, text) => {
      client.end(`HTTP/1.1 ${code} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n${code === 407 ? 'Proxy-Authenticate: Basic realm="peekleak"\r\n' : ''}\r\n`);
    };
    if (!authOk(req)) return deny(407, 'Proxy Authentication Required');
    if (!target) return deny(400, 'Bad Request');
    if (overBudget()) {
      refuse(target.host, 'budget');
      return deny(503, 'Budget Exhausted');
    }
    stats.connections++;
    let upstream;
    try {
      upstream = await dial(target.host, target.port, 'https');
    } catch (e) {
      refuse(target.host, e.code === 'EBLOCKED' ? 'private address' : e.code || 'connect failed');
      return deny(e.code === 'EBLOCKED' ? 403 : 502, e.code === 'EBLOCKED' ? 'Forbidden' : 'Bad Gateway');
    }
    track(upstream);
    stats.hosts.add(`${target.host}:${target.port}`);
    onEvent({ type: 'connect', host: target.host, port: target.port });
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head?.length) upstream.write(head);
    count(upstream, 'bytesIn');
    count(client, 'bytesOut');
    upstream.pipe(client);
    client.pipe(upstream);
    const close = () => {
      upstream.destroy();
      client.destroy();
    };
    upstream.once('close', close);
    client.once('close', close);
  });

  // plain http: absolute-form request line
  server.on('request', async (req, res) => {
    if (!authOk(req)) {
      res.writeHead(407, { 'proxy-authenticate': 'Basic realm="peekleak"', connection: 'close' });
      return res.end();
    }
    let u;
    try {
      u = new URL(req.url);
    } catch {
      res.writeHead(400);
      return res.end();
    }
    if (u.protocol !== 'http:') {
      res.writeHead(400);
      return res.end();
    }
    // Defence in depth: the browser already fails writes before they leave it.
    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
      res.writeHead(405, { connection: 'close' });
      return res.end();
    }
    const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    const port = Number(u.port) || 80;
    if (overBudget()) {
      refuse(host, 'budget');
      res.writeHead(503);
      return res.end();
    }
    stats.connections++;
    const headers = { ...req.headers };
    delete headers['proxy-authorization'];
    delete headers['proxy-connection'];
    headers.connection = 'close';
    let sock;
    try {
      sock = await dial(host, port, 'http');
    } catch (e) {
      refuse(host, e.code === 'EBLOCKED' ? 'private address' : e.code || 'connect failed');
      res.writeHead(e.code === 'EBLOCKED' ? 403 : 502);
      return res.end();
    }
    track(sock);
    stats.hosts.add(`${host}:${port}`);
    // Through an upstream proxy `dial` already opened a CONNECT tunnel to
    // host:port, so an origin-form request works in both cases.
    const out = http.request({ createConnection: () => sock, method: req.method, path: u.pathname + u.search, headers });
    out.once('response', (r) => {
      res.writeHead(r.statusCode, r.rawHeaders);
      r.on('data', (d) => {
        stats.bytesIn += d.length;
        if (budget) budget.bytes += d.length;
      });
      r.pipe(res);
    });
    out.once('error', () => {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(out);
  });

  // ws:// upgrades are tunnelled with CONNECT by Chrome; refuse anything else.
  server.on('upgrade', (req, socket) => socket.end('HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n'));
  server.on('clientError', (e, socket) => socket.destroy());

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      resolve({
        port: server.address().port,
        username,
        password,
        stats,
        close: () =>
          new Promise((r) => {
            for (const s of sockets) s.destroy();
            server.close(() => r());
          }),
      });
    });
  });
}
