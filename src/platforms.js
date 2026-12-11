// Detect backend-as-a-service configs (Supabase, Firebase) in the code a
// browser downloads. These are public by design; what matters is whether the
// database rules behind them hold. Default mode only reports what was found;
// the deep check (after ownership proof) tests the rules.

import { decodeJwtPayload } from './util.js';

const JWT = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}/g;

function originOf(u) {
  const m = /^https?:\/\/[^/?#"'`\s]+/.exec(u);
  return m ? m[0] : null;
}

/** Work out which URL a Supabase key belongs to, strongest evidence first. */
export function supabaseUrlFor(text, index, ref) {
  const before = text.slice(Math.max(0, index - 600), index);
  const around = text.slice(Math.max(0, index - 800), index + 800);
  // 1. Named env var: VITE_SUPABASE_URL:"https://..."
  const named = /SUPABASE_URL["']?\s*[:=]\s*["'`](https?:\/\/[^"'`\s]+)["'`]/.exec(around);
  if (named) return originOf(named[1]);
  // 2. createClient("https://...", "<key>") - URL literal right before the key argument
  const arg = /["'`](https?:\/\/[^"'`\s]{4,300})["'`]\s*,\s*["'`]$/.exec(before);
  if (arg) return originOf(arg[1]);
  // 3. The project ref inside the JWT
  if (ref) return `https://${ref}.supabase.co`;
  // 4. Any supabase.co URL nearby
  const any = /https:\/\/[a-z0-9]{8,40}\.supabase\.(?:co|in)/.exec(around);
  return any ? any[0] : null;
}

export function findSupabase(files) {
  const projects = new Map();
  for (const f of files) {
    const t = f.text;
    for (const m of t.matchAll(JWT)) {
      const p = decodeJwtPayload(m[0]);
      if (!p || !(String(p.iss || '').includes('supabase') || p.ref) || p.role !== 'anon') continue;
      const url = supabaseUrlFor(t, m.index, p.ref);
      if (!url) continue;
      if (!projects.has(url)) projects.set(url, { url, ref: p.ref || null, anonKey: m[0], foundIn: f.url });
    }
    // New-style publishable keys
    for (const m of t.matchAll(/\bsb_publishable_[A-Za-z0-9_-]{20,}/g)) {
      const url = supabaseUrlFor(t, m.index, null);
      if (!url) continue;
      if (!projects.has(url)) projects.set(url, { url, ref: (/^https:\/\/([a-z0-9]+)\.supabase\.co/.exec(url) || [])[1] || null, anonKey: m[0], foundIn: f.url });
    }
  }
  return [...projects.values()];
}

const FB_FIELD = (name) => new RegExp(`["']?${name}["']?\\s*:\\s*["'\`]([^"'\`]{1,300})["'\`]`);

export function findFirebase(files) {
  const configs = new Map();
  const collections = new Set();
  const rtdbPaths = new Set();
  for (const f of files) {
    const t = f.text;
    for (const m of t.matchAll(/["']?apiKey["']?\s*:\s*["'`](AIza[0-9A-Za-z_-]{35})["'`]/g)) {
      const ctx = t.slice(Math.max(0, m.index - 600), m.index + 900);
      const projectId = (FB_FIELD('projectId').exec(ctx) || [])[1];
      if (!projectId) continue;
      const cfg = {
        apiKey: m[1],
        projectId,
        authDomain: (FB_FIELD('authDomain').exec(ctx) || [])[1] || null,
        databaseURL: (FB_FIELD('databaseURL').exec(ctx) || [])[1] || null,
        storageBucket: (FB_FIELD('storageBucket').exec(ctx) || [])[1] || null,
        foundIn: f.url,
      };
      if (!configs.has(projectId)) configs.set(projectId, cfg);
    }
    // Firestore collection names used by the app: collection(db,"users"), .collection("users"), doc(db,"users",id)
    for (const m of t.matchAll(/\b(?:collection|collectionGroup)\(\s*[\w$.]+\s*,\s*["'`]([A-Za-z0-9_-]{1,64})["'`]/g)) collections.add(m[1]);
    for (const m of t.matchAll(/\.collection\(\s*["'`]([A-Za-z0-9_-]{1,64})["'`]/g)) collections.add(m[1]);
    for (const m of t.matchAll(/\bdoc\(\s*[\w$.]+\s*,\s*["'`]([A-Za-z0-9_-]{1,64})["'`]\s*,/g)) collections.add(m[1]);
    for (const m of t.matchAll(/\bref\(\s*[\w$.]+\s*,\s*["'`]([A-Za-z0-9_/-]{1,100})["'`]/g)) rtdbPaths.add(m[1].split('/')[0]);
  }
  return { configs: [...configs.values()], collections: [...collections].slice(0, 50), rtdbPaths: [...rtdbPaths].filter(Boolean).slice(0, 30) };
}

export function platformFindings({ supabase, firebase }) {
  const out = [];
  for (const s of supabase) {
    out.push({
      id: 'supabase-project',
      kind: 'platform',
      title: `Supabase project${s.ref ? ` ${s.ref}` : ''} found`,
      severity: 'info',
      confidence: 'high',
      detail: `${s.url}, with its public key. Any table without Row Level Security can be read by anyone who has this key, which is everyone.`,
      why: 'The key is public by design. Your data is only as safe as your RLS policies.',
      fix: 'Turn on RLS for every table. Run a deep check (after proving you own the site) to see which tables answer.',
      location: { source: s.foundIn },
    });
  }
  for (const c of firebase.configs) {
    out.push({
      id: 'firebase-project',
      kind: 'platform',
      title: `Firebase project ${c.projectId} found`,
      severity: 'info',
      confidence: 'high',
      detail: `Config with apiKey, projectId${c.databaseURL ? ', databaseURL' : ''}${c.storageBucket ? ', storageBucket' : ''}.${firebase.collections.length ? ` The code uses ${firebase.collections.length} Firestore collection${firebase.collections.length > 1 ? 's' : ''}: ${firebase.collections.slice(0, 8).join(', ')}.` : ''}`,
      why: 'Public by design. Your data is only as safe as your Firestore, Realtime Database and Storage security rules.',
      fix: 'Never ship rules like "allow read, write: if true". Run a deep check to test them.',
      location: { source: c.foundIn },
    });
  }
  return out;
}
