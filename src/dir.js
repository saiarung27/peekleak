// Pre-deploy check: scan a build output folder (dist/, build/, .next/, ...)
// before it ships, entirely offline. Only the part of the folder that a host
// serves to browsers is scanned, so server-only code (Next.js .next/server,
// SvelteKit build/server, Nuxt .output/server) doesn't raise false alarms:
// a secret there is not public.

import { readdirSync, readFileSync, statSync, existsSync, lstatSync } from 'node:fs';
import { join, relative, sep, basename, resolve } from 'node:path';
import { scanText, SEV_RANK } from './detect.js';
import { parseSourceMap } from './crawl.js';
import { findSupabase, findFirebase, platformFindings } from './platforms.js';
import { NAME, VERSION } from './name.js';
import { saveSources as saveSourcesSync } from './save.js';

/** Path for reports: relative to the working folder when inside it (as code scanning expects), absolute otherwise. */
function show(p) {
  const r = relative(process.cwd(), p);
  return (!r ? '.' : r.startsWith('..') || resolve(r) !== resolve(p) ? p : r).split(sep).join('/');
}

const TEXT_EXT = /\.(?:m?js|cjs|jsx|ts|tsx|html?|json|map|txt|xml|webmanifest|css|svg|env|ya?ml|toml|ini|conf|md)$/i;
const MAX_FILE = 15 * 1024 * 1024;
const MAX_FILES = 20000;

/**
 * Which folders of a build output are served publicly, and which framework
 * layout that is. Returns { framework, roots: [abs paths], skipped: [abs paths] }.
 */
export function publicRoots(dir) {
  const abs = resolve(dir);
  const has = (...p) => existsSync(join(abs, ...p));
  const name = basename(abs);
  // Next.js: only .next/static is sent to browsers (served as /_next/static); public/ sits next to .next.
  if (name === '.next' || has('.next')) {
    const next = name === '.next' ? abs : join(abs, '.next');
    const roots = [join(next, 'static')];
    const pub = name === '.next' ? join(abs, '..', 'public') : join(abs, 'public');
    if (existsSync(pub)) roots.push(pub);
    if (existsSync(join(name === '.next' ? join(abs, '..') : abs, 'out'))) roots.push(join(name === '.next' ? join(abs, '..') : abs, 'out'));
    return { framework: 'Next.js', roots: roots.filter((r) => existsSync(r)), skipped: [join(next, 'server'), join(next, 'cache')] };
  }
  // Vercel Build Output API
  if (has('.vercel', 'output', 'static')) return { framework: 'Vercel output', roots: [join(abs, '.vercel', 'output', 'static')], skipped: [join(abs, '.vercel', 'output', 'functions')] };
  if (name === 'output' && has('static') && has('config.json')) return { framework: 'Vercel output', roots: [join(abs, 'static')], skipped: [join(abs, 'functions')] };
  // Nuxt / Nitro
  if (has('.output', 'public')) return { framework: 'Nuxt', roots: [join(abs, '.output', 'public')], skipped: [join(abs, '.output', 'server')] };
  if (name === '.output' && has('public')) return { framework: 'Nuxt', roots: [join(abs, 'public')], skipped: [join(abs, 'server')] };
  // SvelteKit (adapter-node), Remix/React Router v7, Astro SSR: client/ is public, server/ is not
  if (has('client') && has('server')) return { framework: 'SvelteKit / React Router / Astro (SSR)', roots: [join(abs, 'client')], skipped: [join(abs, 'server')] };
  // Vite, Create React App, Astro static, plain static sites: the whole folder is public.
  return { framework: 'static (whole folder is public)', roots: [abs], skipped: [] };
}

function walk(root, out, skipped, budget) {
  let entries;
  try {
    entries = readdirSync(root, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    if (out.length >= MAX_FILES) return;
    const p = join(root, e.name);
    if (skipped.some((s) => p === s || p.startsWith(s + sep))) continue;
    if (e.isSymbolicLink()) continue; // never follow links out of the folder
    if (e.isDirectory()) {
      if (e.name === 'node_modules') continue;
      walk(p, out, skipped, budget);
    } else if (e.isFile()) out.push(p);
  }
}

/** Scan a build folder. The report has the same shape as a URL scan (mode "build"). */
export function scanDir(dir, { onProgress = () => {}, saveSources: saveTo = null } = {}) {
  const started = Date.now();
  const abs = resolve(dir);
  if (!existsSync(abs) || !statSync(abs).isDirectory()) throw new Error(`${dir} is not a folder`);
  const layout = publicRoots(abs);
  const files = [];
  for (const r of layout.roots) walk(r, files, layout.skipped);
  const report = {
    tool: { name: NAME, version: VERSION },
    target: abs,
    finalUrl: abs,
    startedAt: new Date(started).toISOString(),
    mode: 'build',
    build: { framework: layout.framework, publicRoots: layout.roots.map(show), skipped: layout.skipped.filter((s) => existsSync(s)).map(show) },
    findings: [],
    stats: {},
    errors: [],
    notes: [],
  };
  if (!layout.roots.length) {
    report.errors.push({ url: abs, error: `no public output found for ${layout.framework}` });
    return report;
  }
  const rel = show;
  const scanned = [];
  const bySecret = new Map();
  const maps = [];
  const exposures = [];
  let bytes = 0;
  for (const p of files) {
    const name = basename(p);
    if (/^\.env(\..*)?$/.test(name) && !/\.example$|\.sample$|\.template$/.test(name)) exposures.push({ kind: 'env', path: p });
    if (name === '.git' || p.includes(`${sep}.git${sep}`)) {
      if (name === 'HEAD' || name === 'config') exposures.push({ kind: 'git', path: p });
      continue;
    }
    if (!TEXT_EXT.test(name) && !/^\.env/.test(name)) continue;
    let st;
    try {
      st = lstatSync(p);
    } catch {
      continue;
    }
    if (st.size > MAX_FILE) {
      report.notes.push(`Skipped ${rel(p)} (${Math.round(st.size / 1e6)} MB, over the 15 MB limit).`);
      continue;
    }
    const text = readFileSync(p, 'utf8');
    bytes += text.length;
    onProgress({ type: 'js', url: rel(p) });
    scanned.push({ url: rel(p), kind: name.endsWith('.map') ? 'map' : 'js', text });
    if (name.endsWith('.map')) {
      const sm = parseSourceMap(text);
      if (sm) {
        const own = sm.sources.filter((s) => !/node_modules|^webpack\/|\(webpack\)|^vite\/|\/@vite\/|\.vite\/deps|\/next\/dist\//.test(s.path));
        maps.push({ path: rel(p), own: own.map((s) => s.path) });
        for (const s of own) if (s.content) scanned.push({ url: `${rel(p)} → ${s.path}`, kind: 'source', text: s.content });
      }
    }
  }
  for (const f of scanned) {
    for (const s of scanText(f.text, f.url, { kind: f.kind === 'source' ? 'source-map' : 'bundle' })) {
      const k = `${s.id}:${s.fingerprint}`;
      const prev = bySecret.get(k);
      if (prev) prev.alsoAt.push(s.location);
      else bySecret.set(k, { ...s, alsoAt: [] });
    }
  }
  report.findings.push(...bySecret.values());
  if (maps.length) {
    const own = maps.reduce((n, m) => n + m.own.length, 0);
    report.findings.push({
      id: 'public-source-maps',
      kind: 'exposure',
      severity: own > 0 ? 'medium' : 'low',
      confidence: 'high',
      title: `Source maps would be published (${maps.length} map${maps.length > 1 ? 's' : ''}, ${own} of your own source files)`,
      detail: maps.flatMap((m) => m.own).slice(0, 6).join(', ') + (own > 6 ? ', …' : ''),
      why: 'Once deployed, anyone can read your original, unminified source code, comments included.',
      fix: 'Turn off production source maps (Vite: build.sourcemap = false; Next.js: productionBrowserSourceMaps = false) or upload them to your error tracker and delete them from the output.',
      location: { source: maps[0].path },
    });
  }
  for (const e of exposures) {
    report.findings.push({
      id: e.kind === 'env' ? 'exposed-env' : 'exposed-git',
      kind: 'exposure',
      severity: e.kind === 'env' ? 'critical' : 'high',
      confidence: 'high',
      title: e.kind === 'env' ? `An environment file would be published (${rel(e.path)})` : `A Git repository would be published (${rel(e.path)})`,
      why: e.kind === 'env' ? 'Every key in it becomes downloadable by anyone.' : 'Anyone can download your full source code and history.',
      fix: e.kind === 'env' ? 'Remove it from the build output (check your copy step and the public/ folder) and rotate any secrets it contains.' : 'Make sure the .git folder is not copied into the build output.',
      location: { source: rel(e.path) },
    });
  }
  if (saveTo) {
    const files = scanned.filter((f) => f.kind === 'source').map((f) => ({ path: `maps/${f.url.split(' → ').pop()}`, text: f.text }));
    report.notes.push(`Saved ${saveSourcesSync(files, saveTo)} recovered source files to ${saveTo}.`);
  }
  const textFiles = scanned.map((f) => ({ url: f.url, text: f.text }));
  const supabase = findSupabase(textFiles);
  const firebase = findFirebase(textFiles);
  report.platforms = { supabase: supabase.map((s) => ({ url: s.url, ref: s.ref })), firebase: firebase.configs.map((f) => ({ projectId: f.projectId })) };
  report.findings.push(...platformFindings({ supabase, firebase }));
  for (const f of report.findings) {
    delete f.value;
    delete f.offset;
    if (f.alsoAt && !f.alsoAt.length) delete f.alsoAt;
  }
  report.findings.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || a.title.localeCompare(b.title));
  report.stats = { files: scanned.length, bytes, sourceMaps: maps.length, scripts: scanned.filter((f) => /\.m?js$|\.cjs$/.test(f.url)).length };
  report.summary = Object.fromEntries(Object.keys(SEV_RANK).map((k) => [k, report.findings.filter((f) => f.severity === k).length]));
  if (files.length >= MAX_FILES) report.notes.push(`Stopped at ${MAX_FILES} files.`);
  report.durationMs = Date.now() - started;
  return report;
}
