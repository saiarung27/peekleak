// Watch several sites you own: scan each one, compare with what was found
// last time, and report only what is new (plus what got fixed). Designed to
// run on a schedule in CI; the state file is small JSON you can cache or commit
// (it holds finding keys and titles, never secret values).

import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { scan } from './scan.js';
import { applyTriage, sortFindings } from './triage.js';
import { SEV_RANK } from './detect.js';
import { NAME, VERSION } from './name.js';

export function loadTargets(cfg) {
  const list = Array.isArray(cfg.targets) ? cfg.targets : [];
  if (!list.length) throw new Error(`${cfg.file || 'config'}: add a "targets" list, e.g. { "targets": ["https://app.example.com"] }`);
  return list.map((t, i) => {
    const o = typeof t === 'string' ? { url: t } : t;
    if (!o || typeof o.url !== 'string' || !/^https?:\/\//.test(o.url)) throw new Error(`${cfg.file || 'config'}: targets[${i}] needs a "url" starting with http:// or https://`);
    return { url: o.url, name: o.name || new URL(o.url).origin, deep: !!o.deep };
  });
}

/**
 * Run every target. Returns a combined report:
 *   { mode: 'monitor', targets: [{ name, url, new: [...], open, fixed: [...], error }], findings: [all new], summary, ... }
 */
export async function monitor(cfg, { statePath, scanOpts = {}, onProgress = () => {}, scanFn = scan } = {}) {
  const started = Date.now();
  const targets = loadTargets(cfg);
  const state = statePath && existsSync(statePath) ? JSON.parse(readFileSync(statePath, 'utf8')) : { targets: {} };
  state.targets ||= {};
  const out = { tool: { name: NAME, version: VERSION }, mode: 'monitor', target: `${targets.length} site${targets.length === 1 ? '' : 's'}`, startedAt: new Date(started).toISOString(), targets: [], findings: [], notes: [], errors: [] };
  for (const t of targets) {
    onProgress({ type: 'target', url: t.url });
    let r;
    try {
      r = await scanFn(t.url, { ...scanOpts, deep: t.deep || scanOpts.deep });
    } catch (e) {
      out.targets.push({ name: t.name, url: t.url, error: e.message });
      out.errors.push({ url: t.url, error: e.message });
      continue;
    }
    if (r.errors?.length && !r.finalUrl) {
      out.targets.push({ name: t.name, url: t.url, error: r.errors[0].error });
      out.errors.push(...r.errors);
      continue; // keep the old state: an outage is not a fix
    }
    if (!r.findings.length && r.errors?.length) {
      out.targets.push({ name: t.name, url: t.url, error: r.errors[0].error });
      out.errors.push(...r.errors);
      continue;
    }
    applyTriage(r, { config: cfg });
    const prev = state.targets[t.name];
    const known = new Set((prev?.findings || []).map((f) => f.key));
    const now = r.findings.map((f) => ({ key: f.key, id: f.id, severity: f.severity, title: f.title }));
    const fresh = prev ? r.findings.filter((f) => !known.has(f.key)) : r.findings;
    const fixed = prev ? prev.findings.filter((f) => !now.some((n) => n.key === f.key)) : [];
    for (const f of fresh) f.site = t.name;
    out.findings.push(...fresh);
    out.targets.push({ name: t.name, url: t.url, firstRun: !prev, new: fresh.length, open: now.length, fixed: fixed.map((f) => f.title), suppressed: r.triage?.suppressed?.length || 0 });
    state.targets[t.name] = { url: t.url, lastRun: new Date().toISOString(), findings: now };
  }
  if (statePath) writeFileSync(statePath, JSON.stringify(state, null, 2) + '\n');
  out.findings = sortFindings(out.findings);
  out.summary = Object.fromEntries(Object.keys(SEV_RANK).map((k) => [k, out.findings.filter((f) => f.severity === k).length]));
  out.stats = {};
  out.durationMs = Date.now() - started;
  for (const t of out.targets) {
    if (t.error) out.notes.push(`${t.name}: could not scan (${t.error}); previous results kept.`);
    else out.notes.push(`${t.name}: ${t.firstRun ? `first run, ${t.open} open` : `${t.new} new, ${t.open} open`}${t.fixed?.length ? `, fixed: ${t.fixed.join('; ')}` : ''}${t.suppressed ? `, ${t.suppressed} ignored on purpose` : ''}.`);
  }
  return out;
}
