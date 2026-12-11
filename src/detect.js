import { RULES, PUBLIC_KEY_PATTERNS } from './rules.js';
import { decodedVariants } from './normalize.js';
import { entropy, looksLikePlaceholder, mask, fingerprint, lineCol } from './util.js';

const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
export { SEV_RANK };

function contextAround(text, index, len, radius) {
  return text.slice(Math.max(0, index - radius), Math.min(text.length, index + len + radius));
}

/** Run every rule over one piece of text. Returns raw hits (not yet de-duplicated). */
export function runRules(text, { origText = text, offsetBase = null, how = 'plain' } = {}) {
  const hits = [];
  for (const rule of RULES) {
    rule.re.lastIndex = 0;
    let m;
    let guard = 0;
    while ((m = rule.re.exec(text))) {
      if (++guard > 5000) break;
      if (m[0].length === 0) {
        rule.re.lastIndex++;
        continue;
      }
      const value = rule.group ? m[rule.group] : m[0];
      if (!value) continue;
      if (looksLikePlaceholder(value)) continue;
      if (rule.id === 'env-secret-var' && PUBLIC_KEY_PATTERNS.some((p) => p.test(value))) continue;
      if (rule.minEntropy && entropy(value) < rule.minEntropy) continue;
      // For decoded variants, judge context by the original file around where the literal sat.
      const ctxText = offsetBase != null ? origText : text;
      const ctxIndex = offsetBase ?? m.index;
      if (rule.context && !rule.context.test(contextAround(ctxText, ctxIndex, m[0].length, 300))) continue;

      let out = {
        id: rule.id,
        title: rule.title,
        severity: rule.severity,
        confidence: rule.confidence || 'high',
        why: rule.why,
        fix: rule.fix,
        meta: {},
      };
      if (rule.validate) {
        const v = rule.validate(m[0], text, m.index, m, { ctxText, ctxIndex });
        if (v === null) continue;
        if (v.titleSuffix) out.title += v.titleSuffix;
        out = { ...out, ...v, meta: { ...out.meta, ...(v.meta || {}) } };
        delete out.titleSuffix;
      }
      if (rule.escalateIfNear) {
        const e = rule.escalateIfNear;
        const ctx = contextAround(ctxText, ctxIndex, m[0].length, e.within);
        const near = e.re.exec(ctx);
        if (near && entropy(near[0]) >= (e.minEntropy || 0) && !looksLikePlaceholder(near[0])) {
          out.severity = e.severity;
          out.note = e.note;
        }
      }
      const shown = rule.maskValue ? rule.maskValue(value, text, m.index) : value;
      hits.push({
        ...out,
        ruleId: rule.id,
        value,
        masked: rule.maskValue ? shown.split(/\r?\n|\\n/)[0] : mask(value, prefixLen(value)),
        fingerprint: fingerprint(value),
        offset: offsetBase ?? m.index,
        how,
        _orig: origText,
      });
    }
  }
  return hits;
}

function prefixLen(v) {
  const p = /^(sk-ant-[a-z0-9]+-|sk-(?:proj|svcacct|admin|or-v1)-|sk-|(?:sk|rk|pk)_(?:live|test)_|sb_secret_|gh[pousr]_|github_pat_|xox[a-z]-|AKIA|ASIA|AIza|SG\.|re_|gsk_|xai-|r8_|hf_|pplx-|pcsk_|npm_|shp[a-z]{2}_|eyJ|[a-z+]+:\/\/)/.exec(v);
  return p ? p[0].length : 4;
}

/**
 * Scan a file's text, including de-obfuscated variants, and return findings
 * with locations. `source` is a label (URL or path) for reporting.
 */
export function scanText(text, source, { kind = 'file' } = {}) {
  const hits = runRules(text);
  for (const v of decodedVariants(text)) {
    for (const h of runRules(v.text, { origText: text, offsetBase: v.offset, how: v.how })) hits.push(h);
  }
  // When two rules match the same characters, keep the more specific rule
  // (earlier in RULES) and drop the other.
  const order = new Map(RULES.map((r, i) => [r.id, i]));
  const rank = (h) => order.get(h.ruleId) ?? 999;
  hits.sort((a, b) => rank(a) - rank(b));
  const kept = [];
  for (const h of hits) {
    const clash = kept.some((k) => k.offset === h.offset && k.how === h.how && (k.value.includes(h.value) || h.value.includes(k.value)));
    if (!clash) kept.push(h);
  }
  const findings = [];
  const seen = new Map();
  for (const h of kept) {
    const key = `${h.id}:${h.fingerprint}`;
    const prev = seen.get(key);
    if (prev) {
      // Prefer the plain-text hit over a decoded one for the location.
      if (prev.how !== 'plain' && h.how === 'plain') Object.assign(prev, locate(h, text, source));
      continue;
    }
    const f = { ...h, ...locate(h, text, source), kind };
    delete f._orig;
    delete f.ruleId;
    seen.set(key, f);
    findings.push(f);
  }
  // A value matched by a provider rule shouldn't also be reported by the generic env-var rule.
  const providerFps = new Set(findings.filter((f) => f.id !== 'env-secret-var').map((f) => f.fingerprint));
  return findings.filter((f) => f.id !== 'env-secret-var' || !containsProvider(f, findings, providerFps));
}

function containsProvider(f, all, fps) {
  if (fps.has(f.fingerprint)) return true;
  return all.some((g) => g !== f && g.id !== 'env-secret-var' && f.value.includes(g.value));
}

function locate(h, text, source) {
  const { line, col } = lineCol(text, h.offset);
  return { location: { source, line, col }, how: h.how };
}
