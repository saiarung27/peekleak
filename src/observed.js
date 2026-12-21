// Findings from what the browser saw the app do (browse.js). Everything here
// is passive: these are requests the app itself made for an anonymous visitor.
// Response bodies are inspected in memory for shape (row count, column names)
// and never stored or printed.

const PII = /^(e?-?mail|email_address|phone|phone_number|mobile|address|street|zip|postcode|postal_code|ssn|dob|date_of_birth|birth_?date|password|password_hash|passwd|secret|token|api_?key|access_token|refresh_token|stripe_customer_id|card|iban|salary|ip|ip_address|first_name|last_name|full_name|lat|lng|latitude|longitude)$/i;

/** Supabase project ref and REST table for a URL, or null. */
export function supabaseRest(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  const m = /^\/rest\/v1\/([^/?#]+)$/.exec(u.pathname);
  if (!m || m[1] === '') return null;
  const table = decodeURIComponent(m[1]);
  if (table.startsWith('rpc')) return null;
  return { host: u.host, table };
}

export function supabaseRpc(url) {
  try {
    const m = /^\/rest\/v1\/rpc\/([^/?#]+)$/.exec(new URL(url).pathname);
    return m ? decodeURIComponent(m[1]) : null;
  } catch {
    return null;
  }
}

/** Row count and column names of a PostgREST JSON response, from the body and Content-Range. */
export function rowShape(text, headers = {}) {
  let rows = null;
  let columns = [];
  try {
    const j = JSON.parse(text);
    if (Array.isArray(j)) {
      rows = j.length;
      const first = j.find((r) => r && typeof r === 'object' && !Array.isArray(r));
      if (first) columns = Object.keys(first).slice(0, 40);
    } else if (j && typeof j === 'object' && !('code' in j && 'message' in j)) {
      rows = 1;
      columns = Object.keys(j).slice(0, 40);
    }
  } catch {
    return null;
  }
  const total = /\/(\d+)$/.exec(headers['content-range'] || '');
  return { rows, total: total ? Number(total[1]) : null, columns };
}

/** Firestore REST (documents) responses: document count and field names. */
export function firestoreShape(url, text) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (!/firestore\.googleapis\.com$/.test(u.hostname)) return null;
  const m = /\/documents\/([^/?#:]+)/.exec(u.pathname);
  if (!m) return null;
  try {
    const j = JSON.parse(text);
    const docs = Array.isArray(j.documents) ? j.documents : Array.isArray(j) ? j.map((x) => x.document).filter(Boolean) : j.fields ? [j] : [];
    const fields = new Set();
    for (const d of docs.slice(0, 20)) for (const k of Object.keys(d.fields || {})) fields.add(k);
    return { collection: decodeURIComponent(m[1]), rows: docs.length, columns: [...fields].slice(0, 40) };
  } catch {
    return null;
  }
}

const loggedOut = (auth) => !auth.cookie && (!auth.bearer || auth.role === 'anon' || auth.role === null);

/**
 * Build findings from a browse() result. Returns { findings, observed }.
 * `observed` feeds later phases (deep checks, API mapping).
 */
export function analyzeBrowse(b) {
  const findings = [];
  const observed = { supabaseTables: new Set(), supabaseRpcs: new Set(), storageBuckets: new Set(), firestoreCollections: new Set(), hosts: new Set() };
  const byTable = new Map();
  for (const r of b.requests) {
    try {
      observed.hosts.add(new URL(r.url).host);
    } catch {
      /* ignore */
    }
    const rest = supabaseRest(r.url);
    if (rest) observed.supabaseTables.add(rest.table);
    const rpc = supabaseRpc(r.url);
    if (rpc) observed.supabaseRpcs.add(rpc);
    const bucket = /\/storage\/v1\/object\/(?:public\/|sign\/|authenticated\/)?([^/?#]+)\//.exec(r.url);
    if (bucket) observed.storageBuckets.add(decodeURIComponent(bucket[1]));
  }
  for (const w of b.blocked) {
    const rpc = supabaseRpc(w.url);
    if (rpc) observed.supabaseRpcs.add(rpc);
    const rest = supabaseRest(w.url);
    if (rest) observed.supabaseTables.add(rest.table);
  }
  for (const resp of b.responses) {
    const rest = supabaseRest(resp.url);
    if (rest && resp.rec.method === 'GET' && loggedOut(resp.rec.auth)) {
      const shape = rowShape(resp.text, resp.headers);
      if (shape && shape.rows > 0) {
        const prev = byTable.get(rest.table) || { table: rest.table, host: rest.host, rows: 0, total: null, columns: new Set(), pages: new Set() };
        prev.rows = Math.max(prev.rows, shape.rows);
        if (shape.total != null) prev.total = Math.max(prev.total ?? 0, shape.total);
        for (const c of shape.columns) prev.columns.add(c);
        prev.pages.add(resp.rec.page);
        byTable.set(rest.table, prev);
      }
    }
    const fs = firestoreShape(resp.url, resp.text);
    if (fs) {
      observed.firestoreCollections.add(fs.collection);
      if (fs.rows > 0 && loggedOut(resp.rec.auth)) {
        const key = `firestore:${fs.collection}`;
        const prev = byTable.get(key) || { table: fs.collection, firestore: true, rows: 0, total: null, columns: new Set(), pages: new Set() };
        prev.rows = Math.max(prev.rows, fs.rows);
        for (const c of fs.columns) prev.columns.add(c);
        prev.pages.add(resp.rec.page);
        byTable.set(key, prev);
      }
    }
  }
  for (const t of byTable.values()) {
    const cols = [...t.columns];
    const personal = cols.filter((c) => PII.test(c));
    const n = t.total ?? t.rows;
    findings.push({
      id: t.firestore ? 'page-loads-firestore-docs' : 'page-loads-supabase-rows',
      kind: 'observed',
      severity: personal.length ? 'high' : 'medium',
      confidence: 'high',
      title: `Your page sends ${t.firestore ? 'documents' : 'rows'} from ${t.firestore ? 'collection' : 'table'} "${t.table}" to every visitor (${n}${t.total != null ? ' in total' : ' seen'}, no login)`,
      detail: `Columns seen: ${cols.slice(0, 12).join(', ')}${cols.length > 12 ? ', …' : ''}${personal.length ? `. Personal-looking: ${personal.join(', ')}` : ''}. Loaded by ${[...t.pages].slice(0, 3).join(', ')}.`,
      why: personal.length
        ? 'Anyone who opens the page receives these records, including fields that look personal. Hiding them in the UI does not help; they are in the network response.'
        : 'Anyone who opens the page receives these records. That may be intended (public content); if not, the data is exposed.',
      fix: t.firestore
        ? 'Tighten Firestore security rules so this collection is readable only by the users who should see it, and query only the fields the page needs.'
        : 'Enable row-level security on this table with policies that limit rows to their owners, or move the read behind your own server. Select only the columns the page shows.',
      location: { source: [...t.pages][0] },
      rows: n,
      columns: cols,
    });
  }
  // Analytics beacons and real-user-monitoring pings are writes too, but not worth a finding.
  const meaningful = b.blocked.filter((w) => !isTelemetry(w));
  if (meaningful.length) {
    const sample = meaningful.slice(0, 5).map((w) => `${w.method} ${pathOf(w.url)}`);
    findings.push({
      id: 'page-writes-on-load',
      kind: 'observed',
      severity: 'info',
      confidence: 'high',
      title: `The app tried ${meaningful.length} write request${meaningful.length > 1 ? 's' : ''} while loading; peekleak blocked ${meaningful.length > 1 ? 'them' : 'it'}`,
      detail: sample.join(', ') + (meaningful.length > 5 ? ', …' : ''),
      why: 'peekleak never lets a scan change data, so these requests were recorded and not sent. Endpoints the app writes to without login are worth checking.',
      fix: 'No action needed for the scan. Make sure each of these endpoints checks who is calling.',
      location: { source: b.pages[0] },
    });
  }
  return { findings, observed: Object.fromEntries(Object.entries(observed).map(([k, v]) => [k, [...v]])) };
}

const TELEMETRY_HOST = /(?:^|\.)(google-analytics\.com|analytics\.google\.com|googletagmanager\.com|doubleclick\.net|segment\.(?:io|com)|mixpanel\.com|amplitude\.com|posthog\.com|plausible\.io|sentry\.io|ingest\.sentry\.io|datadoghq\.com|browser-intake-datadoghq\.com|newrelic\.com|nr-data\.net|hotjar\.(?:com|io)|clarity\.ms|fullstory\.com|logrocket\.(?:io|com)|vercel-insights\.com|vitals\.vercel-insights\.com|cloudflareinsights\.com)$/i;
const TELEMETRY_PATH = /\/(cdn-cgi\/rum|_vercel\/(?:insights|speed-insights)|beacon|collect|telemetry|analytics(?:\/|$)|rum(?:\/|$)|track(?:ing)?(?:\/|$)|events?(?:\/|$)|hit(?:\/|$)|ingest|metrics|vitals|log(?:s)?(?:\/|$)|pixel|ping(?:\/|$))/i;

/** A write that is an analytics beacon or monitoring ping, not app data. */
export function isTelemetry(w) {
  if (w.type === 'Ping' || w.type === 'CSPViolationReport') return true;
  try {
    const u = new URL(w.url);
    return TELEMETRY_HOST.test(u.hostname) || TELEMETRY_PATH.test(u.pathname);
  } catch {
    return false;
  }
}

/** host + path, no query (queries can carry keys). */
export function pathOf(url) {
  try {
    const u = new URL(url);
    return `${u.host}${u.pathname}`;
  } catch {
    return '(invalid url)';
  }
}
