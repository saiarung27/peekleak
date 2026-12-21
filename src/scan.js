import { Budget } from './http.js';
import { crawl, ingestSourceMap, sameSite } from './crawl.js';
import { scanText, SEV_RANK } from './detect.js';
import { probe } from './probes.js';
import { findSupabase, findFirebase, platformFindings } from './platforms.js';
import { checkOwnership } from './verify.js';
import { runDeep } from './deep.js';
import { NAME, VERSION } from './name.js';
import { isLocalHostname } from './net.js';
import { analyzeBrowse } from './observed.js';

const BACKEND_HOST = /(?:\.supabase\.co|\.supabase\.in|\.firebaseio\.com|\.firebasedatabase\.app|firestore\.googleapis\.com|\.cloudfunctions\.net|\.run\.app)$/;

export function normalizeTarget(input) {
  let s = String(input || '').trim();
  if (!s) throw new Error('Give me a web address, like https://myapp.lovable.app');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = `https://${s}`;
  const u = new URL(s);
  if (!/^https?:$/.test(u.protocol)) throw new Error('Only http(s) addresses can be checked.');
  u.hash = '';
  return u.href;
}

/**
 * Scan a site. Default mode is passive: it fetches what a browser would fetch,
 * plus a short list of well-known paths. `deep: true` adds backend checks and
 * requires ownership proof.
 */
export async function scan(input, opts = {}) {
  const started = Date.now();
  const target = normalizeTarget(input);
  // Private addresses are reachable only if the user pointed us at one.
  const allowPrivate = !!opts.allowPrivate || isLocalHostname(new URL(target).hostname);
  const budget = new Budget({ allowPrivate, ...(opts.budget || {}) });
  try {
    return await scanWith(target, budget, opts, started);
  } finally {
    budget.close();
  }
}

async function scanWith(target, budget, opts, started) {
  const onProgress = opts.onProgress || (() => {});
  onProgress({ type: 'start', url: target });

  const c = await crawl(target, { budget, extraHosts: opts.allowHosts || [], onProgress });
  const site = c.finalUrl;
  const report = {
    tool: { name: NAME, version: VERSION },
    target,
    finalUrl: site,
    startedAt: new Date(started).toISOString(),
    mode: opts.deep ? 'deep' : 'passive',
    findings: [],
    stats: {},
    errors: c.errors,
    notes: [],
  };
  if (!c.page?.ok) {
    report.durationMs = Date.now() - started;
    return report;
  }

  // Real browser: run the app's JavaScript, record scripts and requests it makes.
  let observedFindings = [];
  if (opts.browser) {
    onProgress({ type: 'phase', name: 'browser' });
    const { browse } = await import('./browse.js');
    const b = await browse(site, { budget, extraHosts: opts.allowHosts || [], maxPages: opts.maxPages || 8, chromePath: opts.chromePath, onProgress });
    report.browser = summarizeBrowser(b, site, opts.allowHosts || []);
    if (!b.used) {
      if (opts.browser === 'required') report.errors.push({ url: site, error: b.errors[0] || 'browser not available' });
      else report.notes.push(`Static crawl only: ${b.errors[0] || 'no browser available'}. Install Chrome or set PEEKLEAK_CHROME to see what the app loads at run time.`);
    } else {
      for (const e of b.errors) report.notes.push(e);
      const known = new Set(c.files.map((f) => f.url));
      const scope = (u) => sameSite(u, site, opts.allowHosts || []);
      for (const sc of b.scripts) {
        if (known.has(sc.url)) continue;
        known.add(sc.url);
        c.files.push({ url: sc.url, kind: 'js', text: sc.text, viaBrowser: true });
        c.jsCount = (c.jsCount || 0) + 1;
        await ingestSourceMap(sc.url, sc.text, { headers: new Headers(sc.headers || {}) }, { budget, scope, mapsSeen: c.mapsSeen || new Set(), result: c });
      }
      for (const d of b.documents) if (!known.has(d.url)) c.files.push({ url: d.url, kind: 'html', text: d.text, viaBrowser: true });
      for (const r of b.responses) {
        let host = '';
        try {
          host = new URL(r.url).hostname;
        } catch {
          continue;
        }
        if (scope(r.url) || BACKEND_HOST.test(host)) c.files.push({ url: r.url, kind: 'response', text: r.text, viaBrowser: true, transient: true });
      }
      const a = analyzeBrowse(b);
      observedFindings = a.findings;
      report.observed = a.observed;
    }
  }

  onProgress({ type: 'phase', name: 'secrets' });
  const secrets = [];
  for (const f of c.files) {
    for (const s of scanText(f.text, f.url, { kind: f.kind === 'source' ? 'source-map' : f.kind === 'response' ? 'response' : 'bundle' })) {
      s.location.truncated = !!f.truncated || undefined;
      secrets.push(s);
    }
  }
  // Same secret in several files -> one finding with several locations.
  const bySecret = new Map();
  for (const s of secrets) {
    const k = `${s.id}:${s.fingerprint}`;
    const prev = bySecret.get(k);
    if (prev) prev.alsoAt.push(s.location);
    else bySecret.set(k, { ...s, alsoAt: [] });
  }
  const secretFindings = [...bySecret.values()];

  if (c.sourceMaps.length) {
    const own = c.sourceMaps.reduce((n, m) => n + m.own.length, 0);
    report.findings.push({
      id: 'public-source-maps',
      kind: 'exposure',
      severity: own > 0 ? 'medium' : 'low',
      confidence: 'high',
      title: `Source maps are public (${c.sourceMaps.length} map${c.sourceMaps.length > 1 ? 's' : ''}, ${own} of your own source files)`,
      detail: c.sourceMaps.flatMap((m) => m.own).slice(0, 6).join(', ') + (own > 6 ? ', …' : ''),
      why: 'Anyone can read your original, unminified source code, comments included.',
      fix: 'Turn off production source maps (Vite: build.sourcemap = false) or upload them to your error tracker instead of serving them.',
      location: { source: c.sourceMaps[0].url },
    });
  }

  onProgress({ type: 'phase', name: 'files' });
  const exposed = opts.skipProbes ? [] : await probe(site, { budget });
  for (const e of exposed) {
    for (const s of e.secrets || []) {
      const k = `${s.id}:${s.fingerprint}`;
      if (bySecret.has(k)) bySecret.get(k).alsoAt.push(s.location);
      else {
        bySecret.set(k, { ...s, alsoAt: [] });
        secretFindings.push(bySecret.get(k));
      }
    }
  }

  const supabase = findSupabase(c.files);
  const firebase = findFirebase(c.files);
  report.platforms = {
    supabase: supabase.map((s) => ({ url: s.url, ref: s.ref })),
    firebase: firebase.configs.map((f) => ({ projectId: f.projectId, databaseURL: f.databaseURL, storageBucket: f.storageBucket })),
    firestoreCollectionsInCode: firebase.collections,
  };

  report.findings.push(...secretFindings, ...exposed.map(({ secrets: _s, ...e }) => e), ...platformFindings({ supabase, firebase }), ...observedFindings);

  if (opts.deep) {
    onProgress({ type: 'phase', name: 'ownership' });
    const own = await checkOwnership(site, { budget, resolveTxt: opts.resolveTxt });
    report.ownership = own;
    if (own.verified) {
      onProgress({ type: 'phase', name: 'deep' });
      const d = await runDeep({ files: c.files, supabase, firebase, secrets: secretFindings, siteOrigin: new URL(site).origin, budget, endpoints: opts.endpoints, observed: report.observed });
      // A deep confirmation (Gemini enabled, key still live) replaces the passive
      // finding for the same key, keeping its masked value, fingerprint and other places.
      for (const f of d.findings) {
        if (!f.replaces) continue;
        const old = report.findings.find((o) => o.fingerprint === f.replaces);
        if (old) {
          for (const k of ['masked', 'fingerprint', 'alsoAt', 'how']) if (old[k] !== undefined && f[k] === undefined) f[k] = old[k];
          report.findings = report.findings.filter((o) => o.fingerprint !== f.replaces);
        }
        delete f.replaces;
      }
      report.findings.push(...d.findings);
      Object.assign(report.stats, d.stats);
    } else {
      report.notes.push(`Deep checks skipped: ownership not proven (${own.reason}). Run "${NAME} verify ${site}" for steps.`);
    }
  } else if (supabase.length || firebase.configs.length || secretFindings.some((s) => s.id === 'google-api-key')) {
    report.notes.push(`Backend access rules can't be seen from outside. To test them, start with:`, `  ${NAME} verify ${site}`);
  }

  for (const f of report.findings) {
    delete f.value; // never keep raw secret values in a report
    delete f.offset;
    if (f.alsoAt && !f.alsoAt.length) delete f.alsoAt;
  }
  report.findings.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || a.title.localeCompare(b.title));
  report.stats = {
    ...report.stats,
    requests: budget.requests,
    bytes: budget.bytes,
    pages: report.browser?.pages?.length || 1,
    scripts: c.jsCount || 0,
    sourceMaps: c.sourceMaps.length,
    sourceFilesFromMaps: c.files.filter((f) => f.kind === 'source').length,
    scriptsOnlySeenByBrowser: c.files.filter((f) => f.kind === 'js' && f.viaBrowser).length,
    thirdPartyHostsSkipped: c.thirdParty,
    truncatedFiles: budget.truncated.length,
  };
  report.summary = Object.fromEntries(Object.keys(SEV_RANK).map((k) => [k, report.findings.filter((f) => f.severity === k).length]));
  if (!budget.canRequest()) report.notes.push('Stopped early: request, size or time budget reached. Results may be incomplete.');
  report.durationMs = Date.now() - started;
  onProgress({ type: 'done' });
  return report;
}

/** What goes in the report about the browser run: counts, hosts and paths, never bodies or query strings. */
function summarizeBrowser(b, site, extraHosts) {
  if (!b.used) return { used: false, reason: b.errors[0] || 'not available' };
  const thirdParty = new Set();
  for (const r of b.requests) {
    try {
      if (!sameSite(r.url, site, extraHosts)) thirdParty.add(new URL(r.url).host);
    } catch {
      /* ignore */
    }
  }
  const strip = (u) => {
    try {
      const x = new URL(u);
      return x.origin + x.pathname;
    } catch {
      return '(invalid url)';
    }
  };
  return {
    used: true,
    version: b.version,
    pages: b.pages.map(strip),
    requests: b.requests.length,
    scripts: b.scripts.length,
    blockedWrites: b.blocked.map((w) => ({ method: w.method, url: strip(w.url), bodyKeys: w.body?.keys || [] })).slice(0, 50),
    thirdPartyHosts: [...thirdParty].sort(),
    offsiteNavigationsBlocked: b.offsite.length,
    refusedConnections: b.egress?.refused || [],
  };
}
