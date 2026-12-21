// The app's own API surface: which backend endpoints it calls, and three
// read-only checks on them.
//
//  1. Personal data to anonymous visitors: JSON the app's own endpoints sent
//     to the browser (no login) whose fields look personal. Passive: these are
//     responses any visitor receives. Values are never kept, only field names.
//  2. CORS that trusts any website with credentials (deep mode only): one GET
//     with a made-up Origin to endpoints the app itself called with GET. If the reply echoes
//     that origin and allows credentials, any website a logged-in user visits
//     can read the API as that user.
//  3. GraphQL introspection open: a GET with the standard introspection query
//     (never POST). Deep mode only.
//
// Endpoints found only in code (never called by the page) are probed only in
// deep mode, only with GET, and never if the path looks like it does something
// (delete, send, run, webhook, ...).

import { get } from './http.js';
import { sameSite } from './crawl.js';

const PERSONAL = /^(e?-?mail|email_address|phone|phone_number|mobile|address|street|zip|postcode|postal_code|ssn|dob|date_of_birth|birth_?date|password|password_hash|passwd|api_?key|access_token|refresh_token|stripe_customer_id|card_number|iban|salary|ip_address|first_name|last_name|full_name)$/i;
const ACTION_WORD = /(?:^|[/_.-])(delete|remove|destroy|logout|log-out|signout|sign-out|login|log-in|signin|sign-in|signup|sign-up|register|send|resend|email|notify|notification|run|exec|execute|trigger|cron|job|webhook|hook|callback|pay|payment|charge|checkout|refund|reset|invite|publish|deploy|upload|import|export|sync|purge|revoke|cancel|subscribe|unsubscribe|confirm|verify|verification|complete|request|change|provision|dismiss|accept|acceptance|approve|approving|reject|deny|hit|track|event|collect|beacon|ping|create|update|set|toggle|enable|disable|claim|redeem|generate|issue|rotate|refresh|retry|restore|archive|start|stop|vote|like|follow|order|buy|book|reserve|submit|apply|transfer|withdraw|mint|seed|migrate|reindex|flush|clear|kill)(?:$|[/_.?-])/i;
const CORS_PROBE_ORIGIN = 'https://peekleak-cors-check.invalid';

/** Field names of a JSON value, two levels deep, never values. */
export function jsonFields(text) {
  let j;
  try {
    j = JSON.parse(text);
  } catch {
    return null;
  }
  const fields = new Set();
  let rows = 0;
  const visit = (o, depth) => {
    if (!o || typeof o !== 'object' || depth > 2) return;
    if (Array.isArray(o)) {
      if (depth === 0) rows = o.length;
      for (const x of o.slice(0, 20)) visit(x, depth + 1);
      return;
    }
    for (const [k, v] of Object.entries(o).slice(0, 200)) {
      fields.add(k);
      if (v && typeof v === 'object') visit(v, depth + 1);
    }
  };
  visit(j, 0);
  return { fields: [...fields], rows };
}

/** Endpoint-looking strings in code: /api/... paths and same-site URLs passed to fetch/axios. */
export function endpointsFromCode(files, site) {
  const out = new Set();
  const origin = new URL(site).origin;
  for (const f of files) {
    if (f.kind !== 'js' && f.kind !== 'source' && f.kind !== 'html') continue;
    for (const m of f.text.matchAll(/["'`](\/(?:api|graphql|trpc|rest|v\d)\b[A-Za-z0-9_\-./]{0,120})["'`]/g)) {
      if (/\$\{|\.\.|\/\//.test(m[1])) continue;
      out.add(origin + m[1].replace(/\/+$/, ''));
      if (out.size > 200) return [...out];
    }
  }
  return [...out];
}

function isGraphQL(url, body) {
  return /graphql/i.test(new URL(url).pathname) || (body?.keys || []).includes('query');
}

/**
 * Build the API map and run the checks.
 * `browse` is the browse() result (or null), `files` the crawl files.
 */
export async function checkApi({ site, browse, files, budget, deep = false, extraHosts = [] }) {
  const findings = [];
  const inScope = (u) => sameSite(u, site, extraHosts);
  const map = new Map(); // key method+path -> entry
  const pathKey = (u) => {
    const x = new URL(u);
    return `${x.origin}${x.pathname.replace(/\/\d+(?=\/|$)/g, '/:id').replace(/\/[0-9a-f]{8}-[0-9a-f-]{27,}(?=\/|$)/gi, '/:id')}`;
  };
  const add = (method, url, from, extra = {}) => {
    let k;
    try {
      k = `${method} ${pathKey(url)}`;
    } catch {
      return null;
    }
    const e = map.get(k) || { method, url: pathKey(url), from: new Set(), anonymous: false, status: null };
    e.from.add(from);
    Object.assign(e, extra);
    map.set(k, e);
    return e;
  };
  const isApi = (r) => ['XHR', 'Fetch'].includes(r.type);
  for (const r of browse?.requests || []) {
    if (!isApi(r) || !inScope(r.url)) continue;
    add(r.method, r.url, 'browser', { anonymous: !r.auth.cookie && !r.auth.bearer, status: r.status, cors: r.headers['access-control-allow-origin'] || null });
  }
  for (const w of browse?.blocked || []) {
    if (!inScope(w.url)) continue;
    add(w.method, w.url, 'browser (blocked write)', { graphql: isGraphQL(w.url, w.body) });
  }
  for (const u of endpointsFromCode(files, site)) if (!map.has(`GET ${pathKey(u)}`) && ![...map.keys()].some((k) => k.endsWith(' ' + pathKey(u)))) add('?', u, 'code');

  // 1. personal data in anonymous JSON responses from the app's own endpoints
  const personal = [];
  for (const resp of browse?.responses || []) {
    if (!inScope(resp.url) || resp.rec.method !== 'GET' || resp.rec.auth.cookie || resp.rec.auth.bearer) continue;
    if (/\/rest\/v1\//.test(resp.url)) continue; // Supabase is reported separately
    const shape = jsonFields(resp.text);
    if (!shape) continue;
    const p = shape.fields.filter((f) => PERSONAL.test(f));
    if (p.length) personal.push({ url: pathKey(resp.url), fields: p, rows: shape.rows, page: resp.rec.page });
  }
  for (const p of personal) {
    findings.push({
      id: 'api-personal-data-anonymous',
      kind: 'observed',
      severity: 'high',
      confidence: 'high',
      title: `Your API sends personal-looking fields to visitors who aren't logged in (${new URL(p.url).pathname})`,
      detail: `Fields: ${p.fields.join(', ')}${p.rows ? `; ${p.rows} records in one response` : ''}. Called by ${p.page}.`,
      why: 'Anyone can read these fields from the network response, even if the page never shows them.',
      fix: 'Return only the fields the page needs, and require a logged-in user (and check that they own the records) for anything personal.',
      location: { source: p.url },
      table: p.url,
    });
  }

  // 2. CORS that reflects any origin with credentials, on endpoints the page itself GETs (deep only)
  const corsTargets = deep ? [...map.values()].filter((e) => e.method === 'GET' && e.from.has('browser') && !ACTION_WORD.test(new URL(e.url).pathname)).slice(0, 10) : [];
  const corsBad = [];
  for (const e of corsTargets) {
    if (!budget.canRequest()) break;
    const r = await get(e.url, { budget, headers: { origin: CORS_PROBE_ORIGIN }, maxBytes: 64 * 1024 });
    const acao = r.headers?.get?.('access-control-allow-origin');
    const acac = r.headers?.get?.('access-control-allow-credentials');
    e.corsReflects = acao === CORS_PROBE_ORIGIN;
    if (acao === CORS_PROBE_ORIGIN && /^true$/i.test(acac || '')) corsBad.push(e.url);
  }
  if (corsBad.length) {
    findings.push({
      id: 'api-cors-any-origin-credentials',
      kind: 'deep',
      severity: 'high',
      confidence: 'high',
      title: `Your API lets any website read it as the logged-in user (${corsBad.length} endpoint${corsBad.length > 1 ? 's' : ''})`,
      detail: `${corsBad.map((u) => new URL(u).pathname).slice(0, 5).join(', ')} echo any Origin and allow credentials.`,
      why: 'A malicious page a user of yours visits can call these endpoints with their cookies and read the answers.',
      fix: 'Allow only your own origins in Access-Control-Allow-Origin (a fixed list, not a copy of the request header) when credentials are allowed.',
      location: { source: corsBad[0] },
      table: corsBad.map((u) => new URL(u).pathname).join(','),
    });
  }

  // 3. GraphQL introspection (deep only, GET only)
  if (deep) {
    const gql = [...map.values()].filter((e) => /graphql/i.test(new URL(e.url).pathname) || e.graphql).slice(0, 3);
    for (const e of gql) {
      if (!budget.canRequest()) break;
      const q = encodeURIComponent('query PeekleakIntrospection{__schema{queryType{name} mutationType{name} types{name kind}}}');
      const r = await get(`${e.url}?query=${q}`, { budget, headers: { accept: 'application/json', 'apollo-require-preflight': 'true' }, maxBytes: 2 * 1024 * 1024 });
      let types = null;
      try {
        types = JSON.parse(r.text)?.data?.__schema?.types;
      } catch {
        /* not JSON */
      }
      e.introspection = Array.isArray(types) ? 'open' : r.status === 405 || r.status === 400 ? 'needs POST (not tested)' : 'closed';
      if (Array.isArray(types)) {
        const own = types.filter((t) => t.kind === 'OBJECT' && !t.name.startsWith('__'));
        findings.push({
          id: 'graphql-introspection-open',
          kind: 'deep',
          severity: 'medium',
          confidence: 'high',
          title: `GraphQL schema is public (${new URL(e.url).pathname}, ${own.length} object types)`,
          detail: `Introspection answers without login. Types include: ${own.slice(0, 10).map((t) => t.name).join(', ')}${own.length > 10 ? ', …' : ''}.`,
          why: 'Anyone gets a full map of your data model and every query and mutation to try, including ones the UI never uses.',
          fix: 'Turn off introspection in production (or require auth for it), and make sure every resolver checks who is asking.',
          location: { source: e.url },
          table: e.url,
        });
      }
    }
    // Endpoints found only in code: one anonymous GET each, never action-like paths.
    const fromCode = [...map.values()].filter((e) => e.method === '?' && !ACTION_WORD.test(new URL(e.url).pathname) && !/graphql/i.test(e.url)).slice(0, 25);
    for (const e of fromCode) {
      if (!budget.canRequest()) break;
      const r = await get(e.url, { budget, maxBytes: 512 * 1024 });
      e.status = r.status;
      if (!r.ok || !/json/.test(r.contentType || '')) continue;
      e.anonymous = true;
      const shape = jsonFields(r.text);
      const p = shape?.fields.filter((f) => PERSONAL.test(f)) || [];
      if (p.length)
        findings.push({
          id: 'api-personal-data-anonymous',
          kind: 'deep',
          severity: 'high',
          confidence: 'high',
          title: `Your API sends personal-looking fields to visitors who aren't logged in (${new URL(e.url).pathname})`,
          detail: `Fields: ${p.join(', ')}${shape.rows ? `; ${shape.rows} records in one response` : ''}. Found in your code; answered a request with no login.`,
          why: 'Anyone can call this endpoint directly and read these fields.',
          fix: 'Require a logged-in user (and check that they own the records) and return only the fields needed.',
          location: { source: e.url },
          table: e.url,
        });
    }
  }

  const endpoints = [...map.values()].map((e) => ({ method: e.method, url: e.url, from: [...e.from], status: e.status, anonymous: e.anonymous || undefined, corsReflectsAnyOrigin: e.corsReflects || undefined, introspection: e.introspection }));
  return { findings, endpoints };
}
