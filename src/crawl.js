import { get } from './http.js';

export function sameSite(url, target, extraHosts = []) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (!/^https?:$/.test(u.protocol)) return false;
  const t = new URL(target);
  if (u.host === t.host) return true;
  if (u.hostname.endsWith('.' + t.hostname) && u.protocol === t.protocol) return true;
  return extraHosts.includes(u.host) || extraHosts.includes(u.hostname);
}

const ATTR = (name) => new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');

export function discoverFromHtml(html, baseUrl) {
  const out = new Set();
  let base = baseUrl;
  const baseTag = /<base\b[^>]*>/i.exec(html);
  if (baseTag) {
    const h = ATTR('href').exec(baseTag[0]);
    if (h) base = safeUrl(h[1] ?? h[2] ?? h[3], baseUrl) || baseUrl;
  }
  for (const tag of html.match(/<script\b[^>]*>/gi) || []) {
    const s = ATTR('src').exec(tag);
    if (s) add(out, s[1] ?? s[2] ?? s[3], base);
  }
  for (const tag of html.match(/<link\b[^>]*>/gi) || []) {
    const rel = (ATTR('rel').exec(tag) || [])[0] || '';
    const as = (ATTR('as').exec(tag) || [])[0] || '';
    if (/modulepreload/i.test(rel) || (/preload|prefetch/i.test(rel) && /script/i.test(as))) {
      const h = ATTR('href').exec(tag);
      if (h) add(out, h[1] ?? h[2] ?? h[3], base);
    }
  }
  // Inline module scripts importing chunks
  for (const [, body] of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)) {
    for (const u of discoverFromJs(body, base)) out.add(u);
  }
  return [...out];
}

function safeUrl(p, base) {
  try {
    return new URL(p.replace(/&amp;/g, '&'), base).href;
  } catch {
    return null;
  }
}
function add(set, p, base) {
  const u = safeUrl(p, base);
  if (u) set.add(u);
}

const JS_PATH = /["'`]((?:\.{1,2}\/|\/)?[A-Za-z0-9_@~\-./]{0,300}?[A-Za-z0-9_~-]+\.m?js)(?:\?[^"'`\s]{0,100})?["'`]/g;

/** Find other JS files a bundle loads: static/dynamic imports, Vite mapDeps, Next manifests, webpack chunk maps. */
export function discoverFromJs(js, jsUrl) {
  const out = new Set();
  const origin = new URL(jsUrl).origin;
  JS_PATH.lastIndex = 0;
  let m;
  let n = 0;
  while ((m = JS_PATH.exec(js)) && n < 2000) {
    n++;
    const p = m[1];
    if (/node_modules|^\/\//.test(p)) continue;
    if (p.startsWith('./') || p.startsWith('../')) add(out, p, jsUrl);
    else if (p.startsWith('/')) add(out, p, origin);
    else if (p.includes('/') || /[-.][A-Za-z0-9_-]{6,}\.m?js$/.test(p)) {
      if (p.startsWith('static/')) add(out, '/_next/' + p, origin);
      else {
        add(out, p, jsUrl);
        add(out, '/' + p, origin);
      }
    }
  }
  // webpack: "static/chunks/"+e+"."+{12:"ab12cd",34:"ef56"}[e]+".js"
  const WP = /["']([\w/.-]{0,100})["']\s*\+\s*([\w$]{1,3})\s*\+\s*["']\.["']\s*\+\s*\{([^{}]{1,200000})\}\[\2\]\s*\+\s*["']\.js["']/g;
  while ((m = WP.exec(js))) {
    const prefix = m[1];
    for (const [, id, hash] of m[3].matchAll(/["']?([\w-]+)["']?\s*:\s*["']([0-9a-f]{6,32})["']/g)) {
      const p = `${prefix}${id}.${hash}.js`;
      if (p.startsWith('static/')) add(out, '/_next/' + p, origin);
      else add(out, p.startsWith('/') ? p : '/' + p, origin);
    }
  }
  return [...out].filter((u) => u !== jsUrl);
}

function looksLikeJs(res) {
  if (!res.ok) return false;
  if (/javascript|ecmascript/.test(res.contentType)) return true;
  const head = res.text.slice(0, 200).trimStart();
  return head.length > 0 && !head.startsWith('<');
}

export function sourceMapRef(js, res, jsUrl) {
  const h = res?.headers?.get?.('sourcemap') || res?.headers?.get?.('x-sourcemap');
  if (h) return safeUrl(h, jsUrl);
  const all = [...js.slice(-5000).matchAll(/[#@]\s*sourceMappingURL=([^\s'"*]+)/g)];
  if (all.length) return safeUrl(all[all.length - 1][1], jsUrl);
  return null;
}

export function parseSourceMap(text) {
  try {
    const j = JSON.parse(text.replace(/^\)\]\}'[^\n]*\n/, ''));
    const sources = [];
    const add = (map) => {
      const srcs = map.sources || [];
      const contents = map.sourcesContent || [];
      for (let i = 0; i < srcs.length; i++) sources.push({ path: String(srcs[i]), content: typeof contents[i] === 'string' ? contents[i] : null });
    };
    if (Array.isArray(j.sections)) {
      for (const s of j.sections) if (s && s.map) add(s.map);
    } else add(j);
    return { sources };
  } catch {
    return null;
  }
}

const isLibrary = (p) => /node_modules|^webpack\/|\(webpack\)|^vite\/|\/@vite\/|\.vite\/deps|\/next\/dist\//.test(p);

/**
 * Find, fetch and parse the source map of one script, adding the map to
 * `result.sourceMaps` and its own (non-library) sources to `result.files`.
 * `res` only needs `headers.get()` (for the SourceMap header).
 */
export async function ingestSourceMap(u, text, res, { budget, scope, mapsSeen, result }) {
  const ref = sourceMapRef(text, res, u) || `${u.split('?')[0]}.map`;
  if (mapsSeen.has(ref)) return;
  mapsSeen.add(ref);
  let mapText = null;
  let mapUrl = ref;
  if (ref.startsWith('data:')) {
    const b = /^data:[^,]*;base64,(.*)$/.exec(ref);
    try {
      mapText = b ? Buffer.from(b[1], 'base64').toString('utf8') : decodeURIComponent(ref.replace(/^data:[^,]*,/, ''));
    } catch {
      mapText = null; // malformed percent-encoding in a hostile data: URL
    }
    mapUrl = `${u} (inline source map)`;
  } else if (scope(ref)) {
    const mr = await get(ref, { budget, allowRedirect: scope });
    if (mr.ok && mr.text.trimStart().startsWith('{')) mapText = mr.text;
  }
  if (!mapText) return;
  const sm = parseSourceMap(mapText);
  if (!sm) return;
  const own = sm.sources.filter((s) => !isLibrary(s.path));
  result.sourceMaps.push({ url: mapUrl, total: sm.sources.length, own: own.map((s) => s.path), withContent: own.filter((s) => s.content).length });
  for (const s of own) {
    if (s.content) result.files.push({ url: `${mapUrl} → ${s.path}`, kind: 'source', text: s.content });
  }
}

/**
 * Crawl a site the way a browser would: the page, its scripts, the scripts they
 * import, and any published source maps. Only same-site URLs are fetched.
 */
export async function crawl(target, { budget, extraHosts = [], maxJs = 250, onProgress = () => {} } = {}) {
  const result = { files: [], sourceMaps: [], thirdParty: new Set(), errors: [], finalUrl: target, page: null };
  const allow = (u) => sameSite(u, target, extraHosts);
  const page = await get(target, { budget, allowRedirect: (u) => allow(u) || new URL(u).hostname === new URL(target).hostname.replace(/^www\./, '') || new URL(u).hostname === 'www.' + new URL(target).hostname });
  result.page = page;
  if (!page.ok) {
    result.errors.push({ url: target, error: page.error || `HTTP ${page.status}` });
    return result;
  }
  result.finalUrl = page.url;
  const base = page.url;
  const scope = (u) => sameSite(u, base, extraHosts);
  result.files.push({ url: base, kind: 'html', text: page.text });

  const queue = [];
  const seen = new Set([base]);
  const enqueue = (u) => {
    const clean = u.split('#')[0];
    if (seen.has(clean)) return;
    seen.add(clean);
    if (!scope(clean)) {
      result.thirdParty.add(new URL(clean).host);
      return;
    }
    queue.push(clean);
  };
  for (const u of discoverFromHtml(page.text, base)) enqueue(u);
  // Inline source map in HTML scripts is rare; skip.

  let jsCount = 0;
  const mapsSeen = new Set();
  const worker = async () => {
    while (queue.length && jsCount < maxJs && budget.canRequest()) {
      const u = queue.shift();
      const res = await get(u, { budget, allowRedirect: scope });
      if (!looksLikeJs(res)) continue;
      jsCount++;
      onProgress({ type: 'js', url: u });
      result.files.push({ url: u, kind: 'js', text: res.text, truncated: res.truncated });
      for (const d of discoverFromJs(res.text, u)) enqueue(d);
      await ingestSourceMap(u, res.text, res, { budget, scope, mapsSeen, result });
    }
  };
  // Workers pick up new queue items as they are discovered; loop until stable.
  while (queue.length && jsCount < maxJs && budget.canRequest()) {
    await Promise.all(Array.from({ length: 6 }, worker));
  }
  result.jsCount = jsCount;
  result.thirdParty = [...result.thirdParty];
  result.mapsSeen = mapsSeen;
  result.scope = scope;
  return result;
}
