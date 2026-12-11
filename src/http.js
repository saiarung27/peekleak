import { USER_AGENT } from './name.js';

export class Budget {
  constructor({ maxRequests = 400, maxBytes = 120 * 1024 * 1024, maxFileBytes = 15 * 1024 * 1024, timeoutMs = 15000, deadlineMs = 120000 } = {}) {
    this.maxRequests = maxRequests;
    this.maxBytes = maxBytes;
    this.maxFileBytes = maxFileBytes;
    this.timeoutMs = timeoutMs;
    this.deadline = Date.now() + deadlineMs;
    this.requests = 0;
    this.bytes = 0;
    this.truncated = [];
  }
  canRequest() {
    return this.requests < this.maxRequests && this.bytes < this.maxBytes && Date.now() < this.deadline;
  }
}

/**
 * GET a URL with hard limits. Never sends anything but GET/HEAD.
 * Redirects are followed only when `allowRedirect(nextUrl)` says yes.
 */
export async function get(url, { budget, headers = {}, method = 'GET', maxBytes, allowRedirect = () => false, redirects = 5 } = {}) {
  if (method !== 'GET' && method !== 'HEAD') throw new Error('read-only client: only GET/HEAD allowed');
  if (budget && !budget.canRequest()) return { ok: false, status: 0, error: 'budget exhausted', url };
  if (budget) budget.requests++;
  const cap = Math.min(maxBytes ?? Infinity, budget?.maxFileBytes ?? 15 * 1024 * 1024);
  let res;
  try {
    res = await fetch(url, {
      method,
      redirect: 'manual',
      headers: { 'user-agent': USER_AGENT, accept: '*/*', ...headers },
      signal: AbortSignal.timeout(budget?.timeoutMs ?? 15000),
    });
  } catch (e) {
    return { ok: false, status: 0, error: e?.cause?.code || e?.name || String(e), url };
  }
  if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
    try {
      await res.body?.cancel();
    } catch {
      /* ignore */
    }
    const next = new URL(res.headers.get('location'), url).href;
    if (redirects > 0 && allowRedirect(next)) {
      return get(next, { budget, headers, method, maxBytes, allowRedirect, redirects: redirects - 1 });
    }
    return { ok: false, status: res.status, redirect: next, url, headers: res.headers, body: Buffer.alloc(0), text: '' };
  }
  const chunks = [];
  let size = 0;
  let truncated = false;
  if (method === 'GET' && res.body) {
    const reader = res.body.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > cap) {
          chunks.push(Buffer.from(value.subarray(0, value.length - (size - cap))));
          truncated = true;
          await reader.cancel();
          break;
        }
        chunks.push(Buffer.from(value));
      }
    } catch (e) {
      return { ok: false, status: res.status, error: e?.name || String(e), url };
    }
  }
  const body = Buffer.concat(chunks);
  if (budget) {
    budget.bytes += body.length;
    if (truncated) budget.truncated.push(url);
  }
  return {
    ok: res.ok,
    status: res.status,
    url,
    headers: res.headers,
    contentType: (res.headers.get('content-type') || '').toLowerCase(),
    body,
    text: body.toString('utf8'),
    truncated,
  };
}
