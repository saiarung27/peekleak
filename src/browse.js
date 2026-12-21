// Load the app in a real (headless) browser and record what it does: every
// script it runs, every request it makes, and the pages a visitor can reach
// by following same-site links. Many AI-built apps fetch their config and
// data only after JavaScript runs, so a plain fetch of the HTML misses them.
//
// Read-only by construction:
//  - the page may load anything with GET/HEAD; any other method (POST, PUT,
//    PATCH, DELETE) is recorded (URL, method, body size and top-level JSON
//    keys) and then failed before it leaves the browser, so nothing the app
//    does on load can write data;
//  - no clicks, typing, form submission or log-in; navigation only to
//    same-site links, skipping anything that looks like logout/delete;
//  - images, fonts and media are not downloaded;
//  - downloads, permission prompts and service workers are off;
//  - all traffic goes through the egress proxy (egress.js), which applies the
//    private-address guard and the byte budget.

import { launchChrome, findChrome, CdpError } from './cdp.js';
import { startEgress } from './egress.js';
import { sameSite } from './crawl.js';
import { USER_AGENT } from './name.js';

const SKIP_TYPES = new Set(['Image', 'Media', 'Font']);
const BODY_TYPES = new Set(['Script', 'Document', 'XHR', 'Fetch']);
const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const RISKY_LINK = /(?:^|[/_-])(log-?out|sign-?out|logoff|delete|remove|destroy|unsubscribe|cancel|deactivate|revoke|reset)(?:$|[/_.?-])/i;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Top-level JSON keys of a request body, never values. */
export function bodyShape(postData) {
  if (!postData) return null;
  try {
    const j = JSON.parse(postData);
    if (Array.isArray(j)) return { type: 'array', length: j.length, keys: j[0] && typeof j[0] === 'object' ? Object.keys(j[0]).slice(0, 30) : [] };
    if (j && typeof j === 'object') return { type: 'object', keys: Object.keys(j).slice(0, 30) };
    return { type: typeof j };
  } catch {
    return { type: 'text' };
  }
}

/** How a request authenticates, from header names and the JWT role claim. Never keeps values. */
export function authOf(headers = {}) {
  const h = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
  const out = { cookie: 'cookie' in h, apikey: 'apikey' in h || 'x-api-key' in h, bearer: false, role: null };
  const m = /^Bearer\s+(\S+)/i.exec(h.authorization || '');
  if (m) {
    out.bearer = true;
    const parts = m[1].split('.');
    if (parts.length === 3) {
      try {
        const p = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
        if (typeof p.role === 'string') out.role = p.role.slice(0, 40);
        else if (p.sub) out.role = 'user';
      } catch {
        /* not a JWT */
      }
    }
  }
  return out;
}

/** Same-site links worth visiting, in page order, without risky ones. */
export function pickLinks(hrefs, base, extraHosts = []) {
  const out = [];
  const seen = new Set();
  for (const raw of hrefs) {
    let u;
    try {
      u = new URL(raw, base);
    } catch {
      continue;
    }
    if (!/^https?:$/.test(u.protocol)) continue;
    u.hash = '';
    if (!sameSite(u.href, base, extraHosts) || new URL(base).host !== u.host) continue;
    if (RISKY_LINK.test(u.pathname + u.search)) continue;
    if (/\.(?:pdf|zip|png|jpe?g|gif|webp|svg|mp4|mp3|woff2?|ico|css|js|map|json|xml|txt)$/i.test(u.pathname)) continue;
    if (seen.has(u.href)) continue;
    seen.add(u.href);
    out.push(u.href);
  }
  return out;
}

/**
 * Crawl `target` in a headless browser.
 * Returns { used, version, pages, scripts, documents, responses, requests, blocked, errors, egress }.
 * `budget` is shared with the rest of the scan (requests and bytes count against it).
 */
export async function browse(target, { budget, extraHosts = [], maxPages = 8, navTimeoutMs = 15000, idleMs = 700, deadlineMs = 90000, chromePath, onProgress = () => {} } = {}) {
  const out = { used: false, version: null, pages: [], scripts: [], documents: [], responses: [], requests: [], blocked: [], errors: [], offsite: [] };
  const deadline = Math.min(Date.now() + deadlineMs, budget?.deadline ?? Infinity);
  let egress;
  let chrome;
  if (!chromePath && !findChrome()) {
    out.errors.push('no Chrome, Chromium or Edge found (set PEEKLEAK_CHROME to its path)');
    return out;
  }
  try {
    egress = await startEgress({ budget });
    chrome = await launchChrome({ path: chromePath, proxyPort: egress.port });
  } catch (e) {
    out.errors.push(e instanceof CdpError ? e.message : `browser: ${e.message}`);
    await egress?.close();
    return out;
  }
  out.used = true;
  out.version = chrome.version;
  const base = new URL(target);
  const inScope = (u) => sameSite(u, base.href, extraHosts);
  const reqs = new Map(); // networkId -> record
  const inflight = new Set();
  let lastActivity = Date.now();
  let mainFrame = null;
  let session;

  try {
    await chrome.send('Browser.setDownloadBehavior', { behavior: 'deny' }).catch(() => {});
    const { targetId } = await chrome.send('Target.createTarget', { url: 'about:blank' });
    ({ sessionId: session } = await chrome.send('Target.attachToTarget', { targetId, flatten: true }));
    const s = (m, p, t) => chrome.send(m, p, session, t);

    chrome.on('Fetch.authRequired', (p, sid) => {
      if (sid !== session) return;
      const ours = p.authChallenge?.source === 'Proxy';
      s('Fetch.continueWithAuth', { requestId: p.requestId, authChallengeResponse: ours ? { response: 'ProvideCredentials', username: egress.username, password: egress.password } : { response: 'CancelAuth' } }).catch(() => {});
    });

    chrome.on('Fetch.requestPaused', (p, sid) => {
      if (sid !== session) return;
      const { request, resourceType, requestId, networkId, frameId } = p;
      const method = String(request.method || 'GET').toUpperCase();
      const url = request.url;
      const fail = () => s('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }).catch(() => {});
      if (!/^https?:/i.test(url)) return void s('Fetch.continueRequest', { requestId }).catch(() => {});
      if (SKIP_TYPES.has(resourceType)) return void fail();
      if (resourceType === 'Document' && frameId === mainFrame && !inScope(url)) {
        if (out.offsite.length < 50) out.offsite.push(url);
        return void fail();
      }
      if (!READ_METHODS.has(method)) {
        if (out.blocked.length < 500) out.blocked.push({ method, url, type: resourceType, bodyBytes: request.postData ? Buffer.byteLength(request.postData) : 0, body: bodyShape(request.postData), auth: authOf(request.headers) });
        return void fail();
      }
      if (budget && !budget.canRequest()) return void fail();
      if (budget) budget.requests++;
      const rec = { id: networkId || requestId, method, url, type: resourceType, auth: authOf(request.headers), status: null, mime: null, headers: {}, page: out.pages[out.pages.length - 1] || target };
      reqs.set(rec.id, rec);
      if (out.requests.length < 2000) out.requests.push(rec);
      s('Fetch.continueRequest', { requestId }).catch(() => {});
    });

    chrome.on('Network.requestWillBeSent', (p, sid) => {
      if (sid !== session) return;
      inflight.add(p.requestId);
      lastActivity = Date.now();
    });
    chrome.on('Network.responseReceived', (p, sid) => {
      if (sid !== session) return;
      const rec = reqs.get(p.requestId);
      if (!rec) return;
      rec.status = p.response.status;
      rec.mime = p.response.mimeType;
      const h = Object.fromEntries(Object.entries(p.response.headers || {}).map(([k, v]) => [k.toLowerCase(), String(v).slice(0, 300)]));
      for (const k of ['content-range', 'access-control-allow-origin', 'access-control-allow-credentials', 'content-type', 'sourcemap', 'x-sourcemap']) if (h[k]) rec.headers[k] = h[k];
    });
    const finished = async (p, sid, failed) => {
      if (sid !== session) return;
      inflight.delete(p.requestId);
      lastActivity = Date.now();
      const rec = reqs.get(p.requestId);
      if (!rec || failed || !BODY_TYPES.has(rec.type)) return;
      if (rec.status < 200 || rec.status >= 300) return;
      if (budget && p.encodedDataLength > budget.maxFileBytes) return;
      try {
        const b = await s('Network.getResponseBody', { requestId: p.requestId }, 10000);
        const text = b.base64Encoded ? Buffer.from(b.body, 'base64').toString('utf8') : b.body;
        const item = { url: rec.url, text, headers: rec.headers, rec };
        if (rec.type === 'Script') {
          if (inScope(rec.url)) out.scripts.push(item);
        } else if (rec.type === 'Document') out.documents.push(item);
        else out.responses.push(item);
      } catch {
        /* body evicted or request gone; skip */
      }
    };
    chrome.on('Network.loadingFinished', (p, sid) => finished(p, sid, false));
    chrome.on('Network.loadingFailed', (p, sid) => finished(p, sid, true));

    await s('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }], handleAuthRequests: true });
    await s('Network.enable', { maxTotalBufferSize: 100 * 1024 * 1024, maxResourceBufferSize: budget?.maxFileBytes ?? 15 * 1024 * 1024 });
    await s('Network.setBypassServiceWorker', { bypass: true }).catch(() => {});
    await s('Network.setUserAgentOverride', { userAgent: `${chrome.version.replace(/^HeadlessChrome/, 'Mozilla/5.0 Chrome')} ${USER_AGENT}` }).catch(() => {});
    await s('Page.enable');
    await s('Page.setLifecycleEventsEnabled', { enabled: true }).catch(() => {});
    await s('Page.setInterceptFileChooserDialog', { enabled: true }).catch(() => {});
    chrome.on('Page.javascriptDialogOpening', (p, sid) => sid === session && s('Page.handleJavaScriptDialog', { accept: false }).catch(() => {}));
    const tree = await s('Page.getFrameTree');
    mainFrame = tree.frameTree.frame.id;

    const waitIdle = async (until) => {
      while (Date.now() < until && Date.now() < deadline) {
        if (inflight.size === 0 && Date.now() - lastActivity >= idleMs) return true;
        await sleep(100);
      }
      return false;
    };

    const queue = [base.href];
    const visited = new Set();
    while (queue.length && out.pages.length < maxPages && Date.now() < deadline && (!budget || budget.canRequest())) {
      const url = queue.shift();
      if (visited.has(url)) continue;
      visited.add(url);
      out.pages.push(url);
      onProgress({ type: 'page', url });
      lastActivity = Date.now();
      try {
        const nav = await s('Page.navigate', { url }, navTimeoutMs);
        if (nav.errorText && out.pages.length === 1) out.errors.push(`browser could not open ${url}: ${nav.errorText}`);
      } catch (e) {
        out.errors.push(`browser navigation to ${url}: ${e.message}`);
        continue;
      }
      await waitIdle(Date.now() + navTimeoutMs);
      // The rendered DOM (scripts may write config into it) and the links a visitor could follow.
      try {
        const r = await s(
          'Runtime.evaluate',
          { expression: `JSON.stringify({ href: location.href, html: document.documentElement ? document.documentElement.outerHTML.slice(0, 4000000) : '', links: [...document.querySelectorAll('a[href]')].slice(0, 500).map(a => a.getAttribute('href')) })`, returnByValue: true, timeout: 5000 },
          8000,
        );
        const v = JSON.parse(r.result?.value || '{}');
        if (v.html) out.documents.push({ url: `${v.href || url} (rendered)`, text: v.html, rendered: true });
        for (const l of pickLinks(v.links || [], v.href || url, extraHosts)) if (!visited.has(l) && !queue.includes(l)) queue.push(l);
      } catch {
        /* page busy or navigated away */
      }
    }
    await waitIdle(Date.now() + 2000);
    // Let in-flight body reads finish.
    await sleep(200);
  } catch (e) {
    out.errors.push(`browser: ${e.message}`);
  } finally {
    out.egress = { connections: egress.stats.connections, hosts: [...egress.stats.hosts], refused: egress.stats.refused.slice(0, 50), bytesIn: egress.stats.bytesIn };
    await chrome.close();
    await egress.close();
  }
  for (const r of out.requests) delete r.id;
  return out;
}
