// The only HTTP client in peekleak. Read-only (GET/HEAD), hard limits on
// requests, bytes, time and redirects, and a connection-time address check
// (see net.js) so a hostile site can't steer it into a private network.

import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import net from 'node:net';
import zlib from 'node:zlib';
import { USER_AGENT } from './name.js';
import { guardedLookup, isPrivateAddress, proxyFor, BlockedAddressError } from './net.js';

export class Budget {
  constructor({
    maxRequests = 400,
    maxBytes = 120 * 1024 * 1024,
    maxFileBytes = 15 * 1024 * 1024,
    timeoutMs = 15000,
    deadlineMs = 120000,
    allowPrivate = false,
    resolver,
    env = process.env,
  } = {}) {
    this.maxRequests = maxRequests;
    this.maxBytes = maxBytes;
    this.maxFileBytes = maxFileBytes;
    this.timeoutMs = timeoutMs;
    this.deadline = Date.now() + deadlineMs;
    this.requests = 0;
    this.bytes = 0;
    this.truncated = [];
    this.allowPrivate = allowPrivate;
    this.resolver = resolver;
    this.env = env;
    this.agents = null;
  }
  canRequest() {
    return this.requests < this.maxRequests && this.bytes < this.maxBytes && Date.now() < this.deadline;
  }
  agentsFor() {
    if (!this.agents) {
      const lookup = guardedLookup({ allowPrivate: this.allowPrivate, resolver: this.resolver });
      const opts = { keepAlive: true, maxSockets: 8, lookup };
      this.agents = { 'http:': new http.Agent(opts), 'https:': new https.Agent(opts) };
    }
    return this.agents;
  }
  /** Close pooled connections so the process can exit promptly. */
  close() {
    if (!this.agents) return;
    for (const a of Object.values(this.agents)) a.destroy();
    this.agents = null;
  }
}

const DECODERS = {
  gzip: () => zlib.createGunzip(),
  'x-gzip': () => zlib.createGunzip(),
  deflate: () => zlib.createUnzip(),
  br: () => zlib.createBrotliDecompress(),
};

const errText = (e) => (e?.code === 'EBLOCKED' ? e.message : e?.code || e?.name || String(e));

function fail(url, error, status = 0) {
  return { ok: false, status, error, url, headers: new Headers(), body: Buffer.alloc(0), text: '' };
}

function toHeaders(raw) {
  const h = new Headers();
  for (let i = 0; i + 1 < raw.length; i += 2) {
    try {
      h.append(raw[i], raw[i + 1]);
    } catch {
      /* skip a header value fetch's Headers won't accept */
    }
  }
  return h;
}

/** Open a CONNECT tunnel through an HTTP(S) proxy and return the raw socket. */
export function tunnel(proxy, host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const mod = proxy.protocol === 'https:' ? https : http;
    const headers = { host: `${host}:${port}` };
    if (proxy.username) headers['proxy-authorization'] = `Basic ${Buffer.from(`${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`).toString('base64')}`;
    const req = mod.request({ host: proxy.hostname.replace(/^\[|\]$/g, ''), port: proxy.port || (proxy.protocol === 'https:' ? 443 : 80), method: 'CONNECT', path: `${host}:${port}`, headers, agent: false });
    const timer = setTimeout(() => req.destroy(Object.assign(new Error('proxy timeout'), { code: 'ETIMEDOUT' })), timeoutMs);
    req.once('connect', (res, socket) => {
      clearTimeout(timer);
      socket.on('error', () => {});
      if (res.statusCode === 200) resolve(socket);
      else {
        socket.destroy();
        reject(Object.assign(new Error(`proxy refused (HTTP ${res.statusCode})`), { code: 'EPROXY' }));
      }
    });
    req.once('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
    req.end();
  });
}

function once(url, { budget, headers, method, cap, timeoutMs }) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const isHttps = u.protocol === 'https:';
    const host = u.hostname.replace(/^\[|\]$/g, '');
    const port = Number(u.port) || (isHttps ? 443 : 80);
    const allowPrivate = budget?.allowPrivate ?? false;
    // IP literals never reach the DNS lookup, so check them here.
    if (net.isIP(host) && !allowPrivate && isPrivateAddress(host)) {
      resolve(fail(url, new BlockedAddressError(host, host).message));
      return;
    }
    const proxy = proxyFor(url, budget?.env ?? process.env);
    let settled = false;
    let req;
    let tunnelSocket;
    const done = (r) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (tunnelSocket) setImmediate(() => tunnelSocket.destroy());
      resolve(r);
    };
    const timer = setTimeout(() => {
      done(fail(url, 'TimeoutError'));
      req?.destroy();
    }, timeoutMs);

    const reqHeaders = { 'user-agent': USER_AGENT, accept: '*/*', 'accept-encoding': 'gzip, deflate, br', ...headers, host: u.host };
    const onResponse = (res) => {
      const out = { status: res.statusCode, url, headers: toHeaders(res.rawHeaders) };
      if (method === 'HEAD' || (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location)) {
        res.resume();
        res.once('end', () => done({ ...out, ok: res.statusCode >= 200 && res.statusCode < 300, body: Buffer.alloc(0), text: '', truncated: false }));
        res.once('error', () => done({ ...out, ok: res.statusCode >= 200 && res.statusCode < 300, body: Buffer.alloc(0), text: '', truncated: false }));
        return;
      }
      const enc = String(res.headers['content-encoding'] || '').trim().toLowerCase();
      const decoder = DECODERS[enc]?.();
      const stream = decoder ? res.pipe(decoder) : res;
      const chunks = [];
      let size = 0;
      let truncated = false;
      stream.on('data', (value) => {
        if (truncated) return;
        size += value.length;
        if (size > cap) {
          chunks.push(value.subarray(0, value.length - (size - cap)));
          truncated = true;
          finish();
          res.destroy();
          decoder?.destroy();
          return;
        }
        chunks.push(value);
      });
      const finish = () => {
        const body = Buffer.concat(chunks);
        done({ ...out, ok: res.statusCode >= 200 && res.statusCode < 300, contentType: String(res.headers['content-type'] || '').toLowerCase(), body, text: body.toString('utf8'), truncated });
      };
      stream.once('end', finish);
      stream.once('error', (e) => done(fail(url, errText(e), res.statusCode)));
      res.once('error', (e) => done(fail(url, errText(e), res.statusCode)));
      res.once('aborted', () => done(fail(url, 'ECONNRESET', res.statusCode)));
    };
    const onError = (e) => done(fail(url, errText(e)));

    const start = async () => {
      if (!proxy) {
        const mod = isHttps ? https : http;
        req = mod.request({ host, port, path: u.pathname + u.search, method, headers: reqHeaders, agent: budget ? budget.agentsFor()[u.protocol] : undefined, lookup: budget ? undefined : guardedLookup({ allowPrivate }), servername: net.isIP(host) ? undefined : host });
      } else if (isHttps) {
        // The proxy resolves the name, so the address check above only covers IP literals.
        let socket;
        try {
          socket = await tunnel(proxy, host, port, timeoutMs);
        } catch (e) {
          onError(e);
          return;
        }
        socket.on('error', () => {}); // errors surface on the TLS socket / request
        if (settled) {
          socket.destroy();
          return;
        }
        tunnelSocket = socket;
        // No `agent`: with an agent Node ignores createConnection and would dial (and resolve) directly.
        req = https.request({ host, port, path: u.pathname + u.search, method, headers: reqHeaders, createConnection: () => tls.connect({ socket, servername: net.isIP(host) ? undefined : host }) });
      } else {
        // Plain-http target through an http proxy: absolute-form request.
        const ph = { ...reqHeaders };
        if (proxy.username) ph['proxy-authorization'] = `Basic ${Buffer.from(`${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`).toString('base64')}`;
        req = (proxy.protocol === 'https:' ? https : http).request({ host: proxy.hostname.replace(/^\[|\]$/g, ''), port: proxy.port || (proxy.protocol === 'https:' ? 443 : 80), path: u.href, method, headers: ph, agent: false });
      }
      req.once('response', onResponse);
      req.once('error', onError);
      req.end();
    };
    start();
  });
}

/**
 * GET a URL with hard limits. Never sends anything but GET/HEAD.
 * Redirects are followed only when `allowRedirect(nextUrl)` says yes.
 */
export async function get(url, { budget, headers = {}, method = 'GET', maxBytes, allowRedirect = () => false, redirects = 5 } = {}) {
  if (method !== 'GET' && method !== 'HEAD') throw new Error('read-only client: only GET/HEAD allowed');
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return fail(url, 'invalid URL');
  }
  if (!/^https?:$/.test(parsed.protocol)) return fail(url, 'only http(s) URLs are fetched');
  if (budget && !budget.canRequest()) return { ...fail(url, 'budget exhausted') };
  if (budget) budget.requests++;
  const cap = Math.min(maxBytes ?? Infinity, budget?.maxFileBytes ?? 15 * 1024 * 1024);
  const res = await once(url, { budget, headers, method, cap, timeoutMs: budget?.timeoutMs ?? 15000 });
  if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
    let next;
    try {
      next = new URL(res.headers.get('location'), url).href;
    } catch {
      return { ...res, ok: false };
    }
    if (redirects > 0 && /^https?:$/.test(new URL(next).protocol) && allowRedirect(next)) {
      return get(next, { budget, headers, method, maxBytes, allowRedirect, redirects: redirects - 1 });
    }
    return { ok: false, status: res.status, redirect: next, url, headers: res.headers, body: Buffer.alloc(0), text: '' };
  }
  if (budget && res.body) {
    budget.bytes += res.body.length;
    if (res.truncated) budget.truncated.push(url);
  }
  return res;
}
