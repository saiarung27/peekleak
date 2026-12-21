// Keeping noise down so people keep listening:
//  - every finding gets a stable key, the same across runs, preview deploys
//    and rebuilds (secret fingerprint, or rule + path with build hashes removed);
//  - a suppression file (.peekleak.json) silences specific findings, each with
//    a required reason and an optional expiry date after which it comes back;
//  - a baseline file records what is known today, so CI and monitoring report
//    only what is new;
//  - findings proven by a live response (deep checks, data the browser saw)
//    rank above format matches of the same severity.

import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { SEV_RANK } from './detect.js';
import { NAME, VERSION } from './name.js';

const HASHY = /([-._])[A-Za-z0-9_]{6,16}(?=\.(?:m?js|cjs|css)(?:\.map)?(?:$|[?#\s]))/g;

/** Path part of a location that survives redeploys: no origin, no query, no build hash. */
export function stablePath(source) {
  let s = String(source || '');
  const [first, ...rest] = s.split(' → ');
  let p = first;
  try {
    const u = new URL(first);
    if (/^https?:$/.test(u.protocol)) p = u.pathname;
  } catch {
    /* a file path or label */
  }
  p = p.replace(HASHY, '$1*');
  s = [p, ...rest].join(' → ');
  return s;
}

export function findingKey(f) {
  if (f.fingerprint) return `${f.id}:${f.fingerprint}`;
  if (f.table) return `${f.id}:${f.table}`;
  return `${f.id}:${stablePath(f.location?.source)}`;
}

/** How a finding is backed: proven by a live answer, validated (checksum/JWT/structure), or a format match. */
export function evidenceOf(f) {
  if (f.kind === 'deep' || f.kind === 'observed') return 'proven';
  return f.confidence === 'high' ? 'validated' : 'format';
}
const EVIDENCE_RANK = { proven: 2, validated: 1, format: 0 };

export function sortFindings(findings) {
  return findings.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || EVIDENCE_RANK[evidenceOf(b)] - EVIDENCE_RANK[evidenceOf(a)] || a.title.localeCompare(b.title));
}

function globToRegex(g) {
  let re = '';
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === '*' && g[i + 1] === '*') {
      re += '.*';
      i++;
    } else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`);
}

/** Read and validate a suppression config. Throws with a clear message on mistakes. */
export function loadConfig(path) {
  const file = path || (existsSync('.peekleak.json') ? '.peekleak.json' : null);
  if (!file) return { ignore: [], file: null };
  let j;
  try {
    j = JSON.parse(readFileSync(file, 'utf8'));
  } catch (e) {
    throw new Error(`${file}: not valid JSON (${e.message})`);
  }
  const ignore = Array.isArray(j.ignore) ? j.ignore : [];
  ignore.forEach((e, i) => {
    const at = `${file}: ignore[${i}]`;
    if (!e || typeof e !== 'object') throw new Error(`${at} must be an object`);
    if (!e.reason || typeof e.reason !== 'string' || e.reason.trim().length < 5) throw new Error(`${at} needs a "reason" (why this is safe to ignore)`);
    if (!e.key && !e.fingerprint && !e.id) throw new Error(`${at} needs "key", "fingerprint" or "id" (with optional "path")`);
    if (e.expires && !/^\d{4}-\d{2}-\d{2}$/.test(e.expires)) throw new Error(`${at}: "expires" must be a date like 2027-03-31`);
    if (e.path && typeof e.path !== 'string') throw new Error(`${at}: "path" must be a glob string`);
  });
  return { ...j, ignore, file };
}

function matches(e, f, key) {
  if (e.key && e.key !== key) return false;
  if (e.fingerprint && e.fingerprint !== f.fingerprint) return false;
  if (e.id && e.id !== f.id) return false;
  if (e.path && !globToRegex(e.path).test(stablePath(f.location?.source))) return false;
  return true;
}

export function loadBaseline(path) {
  let j;
  try {
    j = JSON.parse(readFileSync(path, 'utf8'));
  } catch (e) {
    throw new Error(`${path}: can't read baseline (${e.code === 'ENOENT' ? 'file not found; create it with --write-baseline' : e.message})`);
  }
  if (!Array.isArray(j.findings)) throw new Error(`${path}: not a ${NAME} baseline`);
  return j;
}

export function baselineOf(report) {
  return {
    tool: { name: NAME, version: VERSION },
    createdAt: new Date().toISOString(),
    target: report.target,
    findings: report.findings.map((f) => ({ key: f.key || findingKey(f), id: f.id, severity: f.severity, title: f.title })),
  };
}

export function writeBaseline(report, path) {
  writeFileSync(path, JSON.stringify(baselineOf(report), null, 2) + '\n');
}

/**
 * Apply keys, suppressions and a baseline to a report, in place.
 * Suppressed and known findings move out of `findings` into `triage`, so exit
 * codes and outputs reflect only what still needs attention.
 */
export function applyTriage(report, { config = { ignore: [] }, baseline = null, today = new Date().toISOString().slice(0, 10) } = {}) {
  const triage = { suppressed: [], expired: [], known: [], fixed: [] };
  const keep = [];
  for (const f of report.findings) {
    f.key = findingKey(f);
    f.evidence = evidenceOf(f);
    const rule = config.ignore.find((e) => matches(e, f, f.key));
    if (rule) {
      if (rule.expires && rule.expires < today) {
        f.note = `Was ignored until ${rule.expires} ("${rule.reason}"); that has expired.`;
        triage.expired.push({ key: f.key, expires: rule.expires });
      } else {
        triage.suppressed.push({ key: f.key, title: f.title, severity: f.severity, reason: rule.reason, expires: rule.expires || null });
        continue;
      }
    }
    if (baseline && baseline.findings.some((b) => b.key === f.key)) {
      triage.known.push({ key: f.key, title: f.title, severity: f.severity });
      continue;
    }
    keep.push(f);
  }
  if (baseline) {
    const seen = new Set(report.findings.map((f) => f.key));
    triage.fixed = baseline.findings.filter((b) => !seen.has(b.key)).map((b) => ({ key: b.key, title: b.title, severity: b.severity }));
  }
  report.findings = sortFindings(keep);
  report.triage = triage;
  report.summary = Object.fromEntries(Object.keys(SEV_RANK).map((k) => [k, report.findings.filter((f) => f.severity === k).length]));
  const n = [];
  if (triage.suppressed.length) n.push(`${triage.suppressed.length} ignored by ${config.file || 'config'}`);
  if (baseline) n.push(`${triage.known.length} already in the baseline`);
  if (n.length) report.notes.push(`Not shown: ${n.join(', ')}.`);
  if (triage.fixed.length) report.notes.push(`Fixed since the baseline: ${triage.fixed.map((f) => f.title).slice(0, 5).join('; ')}${triage.fixed.length > 5 ? ', …' : ''}.`);
  return report;
}
