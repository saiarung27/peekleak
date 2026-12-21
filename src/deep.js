// Deep checks: run only after ownership is proven. Every request is a
// read-only GET/HEAD using keys the site already gives every visitor (or that
// were found leaked). Results are counts and status codes only: row data,
// documents and file contents are never read or printed.

import { get } from './http.js';

export const DEFAULT_ENDPOINTS = {
  firestore: 'https://firestore.googleapis.com',
  firebaseStorage: 'https://firebasestorage.googleapis.com',
  gemini: 'https://generativelanguage.googleapis.com',
  openai: 'https://api.openai.com',
  anthropic: 'https://api.anthropic.com',
};

function json(res) {
  try {
    return JSON.parse(res.text);
  } catch {
    return null;
  }
}

export function supabaseNamesFromCode(files) {
  const tables = new Set();
  const buckets = new Set();
  for (const f of files) {
    for (const m of f.text.matchAll(/\.from\(\s*["'`]([A-Za-z0-9_]{1,63})["'`]\s*\)/g)) {
      const pre = f.text.slice(Math.max(0, m.index - 12), m.index);
      if (/storage/.test(pre)) buckets.add(m[1]);
      else tables.add(m[1]);
    }
  }
  return { tables: [...tables], buckets: [...buckets] };
}

async function deepSupabase(project, codeNames, budget) {
  const out = [];
  const h = { apikey: project.anonKey, authorization: `Bearer ${project.anonKey}` };
  const base = project.url;
  const spec = await get(`${base}/rest/v1/`, { budget, headers: { ...h, accept: 'application/openapi+json' } });
  const specJson = spec.ok ? json(spec) : null;
  const fromSpec = specJson?.paths ? Object.keys(specJson.paths).filter((p) => p !== '/' && !p.startsWith('/rpc/')).map((p) => p.slice(1)) : [];
  const rpcs = specJson?.paths ? Object.keys(specJson.paths).filter((p) => p.startsWith('/rpc/')).map((p) => p.slice(5)) : [];
  const tables = [...new Set([...fromSpec, ...codeNames.tables])].slice(0, 60);
  const readable = [];
  const empty = [];
  for (const t of tables) {
    const r = await get(`${base}/rest/v1/${encodeURIComponent(t)}?select=*`, { budget, method: 'HEAD', headers: { ...h, prefer: 'count=exact' } });
    if (r.status !== 200 && r.status !== 206) continue;
    const cr = r.headers?.get?.('content-range') || '';
    const total = /\/(\d+)$/.exec(cr);
    const n = total ? Number(total[1]) : null;
    if (n === 0) empty.push(t);
    else readable.push({ table: t, rows: n });
  }
  // Column names come from the same public API description; no rows are read.
  const PERSONAL = /^(e?-?mail|email_address|phone|phone_number|mobile|address|street|zip|postcode|postal_code|ssn|dob|date_of_birth|birth_?date|password|password_hash|passwd|secret|token|api_?key|access_token|refresh_token|stripe_customer_id|card|iban|salary|ip|ip_address|first_name|last_name|full_name)$/i;
  const columnsOf = (t) => Object.keys(specJson?.definitions?.[t]?.properties || {}).slice(0, 60);
  for (const t of readable) {
    const cols = columnsOf(t.table);
    const personal = cols.filter((c) => PERSONAL.test(c));
    out.push({
      id: 'supabase-table-readable',
      kind: 'deep',
      severity: 'critical',
      confidence: 'high',
      title: `Supabase table "${t.table}" is readable by anyone`,
      detail: (t.rows == null ? 'Rows come back with only the public key.' : `${t.rows} row${t.rows === 1 ? '' : 's'} come back with only the public key.`) + (cols.length ? ` Columns: ${cols.slice(0, 12).join(', ')}${cols.length > 12 ? ', …' : ''}.` : '') + (personal.length ? ` Personal-looking: ${personal.join(', ')}.` : ''),
      rows: t.rows,
      columns: cols,
      why: 'Anyone who opens your site has this key, so anyone can download this table.',
      fix: `Turn on Row Level Security for "${t.table}" (alter table ${t.table} enable row level security;) and add policies that only return a user's own rows.`,
      location: { source: `${base}/rest/v1/${t.table}` },
    });
  }
  if (empty.length) {
    out.push({
      id: 'supabase-table-open-empty',
      kind: 'deep',
      severity: 'low',
      confidence: 'medium',
      title: `${empty.length} Supabase table${empty.length > 1 ? 's answer' : ' answers'} the public key with 0 rows`,
      detail: empty.slice(0, 10).join(', '),
      why: 'Either RLS is on and hides every row (good), or the table is open and just empty today. From outside these look the same.',
      fix: 'Check in the Supabase dashboard that RLS is enabled on these tables.',
      location: { source: `${base}/rest/v1/` },
    });
  }
  if (rpcs.length) {
    out.push({
      id: 'supabase-rpc-exposed',
      kind: 'deep',
      severity: 'medium',
      confidence: 'medium',
      title: `${rpcs.length} database function${rpcs.length > 1 ? 's are' : ' is'} callable with the public key`,
      detail: rpcs.slice(0, 10).join(', '),
      why: 'Functions marked SECURITY DEFINER run with full rights and skip RLS. Not called by this tool.',
      fix: 'Revoke execute from anon on functions that should not be public, or make them SECURITY INVOKER.',
      location: { source: `${base}/rest/v1/` },
    });
  }
  const buckets = await get(`${base}/storage/v1/bucket`, { budget, headers: h });
  const bj = buckets.ok ? json(buckets) : null;
  if (Array.isArray(bj) && bj.length) {
    const pub = bj.filter((b) => b.public);
    out.push({
      id: 'supabase-buckets-listable',
      kind: 'deep',
      severity: pub.length ? 'high' : 'medium',
      confidence: 'high',
      title: `Storage bucket list is readable with the public key (${bj.length})`,
      detail: `${pub.length} public: ${pub.map((b) => b.name).slice(0, 8).join(', ') || 'none'}.`,
      why: 'Public buckets serve any file to anyone who can guess or list its path.',
      fix: 'Make buckets private unless every file in them is meant to be public, and restrict storage.objects policies.',
      location: { source: `${base}/storage/v1/bucket` },
    });
  }
  const auth = await get(`${base}/auth/v1/settings`, { budget, headers: h });
  const aj = auth.ok ? json(auth) : null;
  if (aj && aj.disable_signup === false && aj.mailer_autoconfirm === true) {
    out.push({
      id: 'supabase-open-signup',
      kind: 'deep',
      severity: 'medium',
      confidence: 'high',
      title: 'Anyone can sign up instantly, without confirming an email',
      detail: 'Sign-ups are open and email confirmation is off.',
      why: 'Policies that allow any "authenticated" user are then effectively public: an attacker just makes an account.',
      fix: 'Turn on email confirmation, and write policies that check auth.uid(), not just that a user is signed in.',
      location: { source: `${base}/auth/v1/settings` },
    });
  }
  return { findings: out, tested: tables.length };
}

async function deepFirebase(fb, endpoints, budget) {
  const out = [];
  for (const c of fb.configs) {
    if (c.databaseURL) {
      const r = await get(`${c.databaseURL.replace(/\/$/, '')}/.json?shallow=true`, { budget });
      const j = r.ok ? json(r) : undefined;
      if (r.ok && j !== null && j !== undefined) {
        const keys = typeof j === 'object' ? Object.keys(j).length : 1;
        out.push({ id: 'firebase-rtdb-readable', kind: 'deep', severity: 'critical', confidence: 'high', title: 'Firebase Realtime Database is readable by anyone', detail: `The whole database answers without signing in (${keys} top-level key${keys === 1 ? '' : 's'}).`, why: 'Anyone can download all of it with one request.', fix: 'Set rules so ".read" is never true at the root; require auth and check auth.uid.', location: { source: c.databaseURL } });
      }
    }
    const readable = [];
    for (const coll of fb.collections.slice(0, 30)) {
      const u = `${endpoints.firestore}/v1/projects/${encodeURIComponent(c.projectId)}/databases/(default)/documents/${encodeURIComponent(coll)}?pageSize=1&mask.fieldPaths=__name__&key=${encodeURIComponent(c.apiKey)}`;
      const r = await get(u, { budget });
      const j = r.ok ? json(r) : null;
      if (j && Array.isArray(j.documents) && j.documents.length) readable.push(coll);
    }
    for (const coll of readable) {
      out.push({ id: 'firestore-collection-readable', kind: 'deep', severity: 'critical', confidence: 'high', title: `Firestore collection "${coll}" is readable by anyone`, detail: 'Documents come back without signing in.', why: 'Anyone can download this collection.', fix: `Fix the rules for /${coll}/{doc}: require request.auth and match the owner.`, location: { source: `firestore:${c.projectId}/${coll}` } });
    }
    if (c.storageBucket) {
      const r = await get(`${endpoints.firebaseStorage}/v0/b/${encodeURIComponent(c.storageBucket)}/o?maxResults=1`, { budget });
      const j = r.ok ? json(r) : null;
      if (j && (Array.isArray(j.items) || Array.isArray(j.prefixes))) {
        out.push({ id: 'firebase-storage-listable', kind: 'deep', severity: 'high', confidence: 'high', title: 'Firebase Storage files can be listed by anyone', detail: `Bucket ${c.storageBucket} lists its files without signing in.`, why: 'Uploaded files (often user photos and documents) can be found and downloaded.', fix: 'Set storage rules so list/read need request.auth.', location: { source: `gs://${c.storageBucket}` } });
      }
    }
  }
  return out;
}

async function deepKeys(secrets, siteOrigin, endpoints, budget) {
  const out = [];
  const done = new Set();
  for (const s of secrets) {
    if (done.has(s.fingerprint)) continue;
    done.add(s.fingerprint);
    if (s.id === 'google-api-key') {
      const url = `${endpoints.gemini}/v1beta/models?pageSize=1&key=${encodeURIComponent(s.value)}`;
      let r = await get(url, { budget });
      let viaReferer = false;
      if (r.status === 403 && /REFERRER|referer/i.test(r.text)) {
        r = await get(url, { budget, headers: { referer: `${siteOrigin}/` } });
        viaReferer = true;
      }
      if (r.ok) {
        out.push({
          id: 'gemini-enabled-public-key',
          replaces: s.fingerprint,
          kind: 'deep',
          severity: 'critical',
          confidence: 'high',
          title: 'Gemini API answers this public Google key',
          detail: `${s.masked}${viaReferer ? '. It is limited to your website address, but any script can send a fake Referer header.' : '.'}`,
          why: 'Anyone can run Gemini on your billing account. This is how five-figure surprise bills happen.',
          fix: 'Remove the Generative Language API from this key\'s allowed APIs today, and call Gemini only from a server with a separate key.',
          location: s.location,
        });
      }
    }
    if (s.id === 'openai-key' || s.id === 'openai-project-key-unmarked') {
      const r = await get(`${endpoints.openai}/v1/models`, { budget, headers: { authorization: `Bearer ${s.value}` } });
      if (r.status === 200) out.push(liveKey('OpenAI', s));
    }
    if (s.id === 'anthropic-key') {
      const r = await get(`${endpoints.anthropic}/v1/models`, { budget, headers: { 'x-api-key': s.value, 'anthropic-version': '2023-06-01' } });
      if (r.status === 200) out.push(liveKey('Anthropic', s));
    }
  }
  return out;
}

function liveKey(provider, s) {
  return { id: 'secret-confirmed-live', replaces: s.fingerprint, kind: 'deep', severity: 'critical', confidence: 'high', title: `${provider} API key, and it still works`, detail: `${s.masked} answered a free "list models" call just now.`, why: 'It is usable right now by anyone who views your site, on your bill.', fix: 'Revoke it in the provider dashboard now, then move the call to a server.', location: s.location };
}

export async function runDeep({ files, supabase, firebase, secrets, siteOrigin, budget, endpoints = {}, observed = null }) {
  const ep = { ...DEFAULT_ENDPOINTS, ...endpoints };
  const codeNames = supabaseNamesFromCode(files);
  // Names the browser saw the app use at run time, which the code may build dynamically.
  if (observed) {
    codeNames.tables = [...new Set([...codeNames.tables, ...(observed.supabaseTables || [])])];
    codeNames.buckets = [...new Set([...codeNames.buckets, ...(observed.storageBuckets || [])])];
    firebase = { ...firebase, collections: [...new Set([...(firebase.collections || []), ...(observed.firestoreCollections || [])])] };
  }
  const findings = [];
  let tablesTested = 0;
  for (const p of supabase) {
    const r = await deepSupabase(p, codeNames, budget);
    findings.push(...r.findings);
    tablesTested += r.tested;
  }
  findings.push(...(await deepFirebase(firebase, ep, budget)));
  findings.push(...(await deepKeys(secrets, siteOrigin, ep, budget)));
  return { findings, stats: { supabaseTablesTested: tablesTested } };
}
