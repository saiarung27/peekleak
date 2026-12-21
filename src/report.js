import { NAME, VERSION } from './name.js';

const useColor = () => process.stdout.isTTY && !process.env.NO_COLOR && process.env.TERM !== 'dumb';
const c = (code) => (s) => (useColor() ? `\x1b[${code}m${s}\x1b[0m` : s);
const red = c('31;1'), yellow = c('33;1'), blue = c('36'), dim = c('2'), bold = c('1'), green = c('32;1'), magenta = c('35;1');

const SEV_LABEL = {
  critical: (s) => red(s),
  high: (s) => magenta(s),
  medium: (s) => yellow(s),
  low: (s) => blue(s),
  info: (s) => dim(s),
};

// Terminal-safe text. Reports quote attacker-controlled strings (source map
// paths, file names, page URLs). Control characters could rewrite the terminal
// (ANSI escapes, OSC 8 links, clearing the screen) and bidi overrides could
// reorder what is shown, so both are replaced by visible escapes.
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
export function safe(v) {
  return String(v ?? '').replace(UNSAFE, (ch) => {
    const n = ch.codePointAt(0);
    return n <= 0xff ? `\\x${n.toString(16).padStart(2, '0')}` : `\\u${n.toString(16).padStart(4, '0')}`;
  });
}

function where(loc) {
  if (!loc) return '';
  return safe(`${loc.source}${loc.line ? `:${loc.line}:${loc.col}` : ''}`);
}

export function renderText(r, { verbose = false, compact = false } = {}) {
  const out = [];
  out.push('');
  out.push(bold(`${NAME} ${VERSION}`) + dim(r.mode === 'build' ? ` · what this build would publish: ${safe(r.target)}` : ` · what an attacker can see at ${safe(r.finalUrl || r.target)}`));
  out.push('');
  if (r.errors?.length && !r.findings.length) {
    for (const e of r.errors) out.push(red(`Could not load ${safe(e.url)}: ${safe(e.error)}`));
    out.push('');
    return out.join('\n');
  }
  const shown = r.findings.filter((f) => verbose || f.severity !== 'info');
  const hidden = r.findings.length - shown.length;
  if (!shown.length) {
    out.push(green('  Nothing exposed that this tool recognises.'));
    out.push(dim('  That is not proof of safety; see "What this can\'t see" in the README.'));
  }
  if (compact) {
    for (const f of shown) {
      const tag = SEV_LABEL[f.severity](`${f.severity.toUpperCase().padEnd(8)}`);
      const loc = f.location?.source ? shortLoc(f.location) : '';
      let m = f.masked ? safe(f.masked.replace(/ \(\d+ chars\)$/, '')) : '';
      if (m.length > 34) m = m.slice(0, 33) + '…';
      out.push(`  ${tag} ${safe(f.title)}${m ? dim(`  ${m}`) : ''}${loc ? dim(`  ${safe(loc)}`) : ''}`);
    }
    if (shown.length) out.push('');
  }
  for (const f of compact ? [] : shown) {
    const tag = SEV_LABEL[f.severity](`${f.severity.toUpperCase().padEnd(8)}`);
    out.push(`  ${tag} ${bold(safe(f.title))}${f.site ? dim(`  (${safe(f.site)})`) : ''}`);
    if (f.masked) out.push(`           ${dim('value')}  ${safe(f.masked)}${f.how && f.how !== 'plain' ? dim(`  (hidden as ${safe(f.how)})`) : ''}`);
    if (f.detail) out.push(`           ${dim('found')}  ${safe(f.detail)}`);
    if (f.location) out.push(`           ${dim('where')}  ${where(f.location)}${f.alsoAt?.length ? dim(` (+${f.alsoAt.length} more)`) : ''}`);
    if (f.note) out.push(`           ${dim('note ')}  ${safe(f.note)}`);
    out.push(`           ${dim('risk ')}  ${safe(f.why)}`);
    out.push(`           ${dim('fix  ')}  ${safe(f.fix)}`);
    if (f.key && verbose) out.push(`           ${dim('key  ')}  ${dim(safe(f.key))}`);
    if (f.confidence === 'medium') out.push(`           ${dim('       format match only; double-check before you rotate')}`);
    out.push('');
  }
  const s = r.summary || {};
  const parts = ['critical', 'high', 'medium', 'low'].filter((k) => s[k]).map((k) => SEV_LABEL[k](`${s[k]} ${k}`));
  out.push(`  ${parts.length ? parts.join(dim(' · ')) : green('0 issues')}${hidden ? dim(` · ${hidden} info (use --verbose)`) : ''}`);
  const st = r.stats || {};
  if (r.mode === 'monitor') {
    for (const n of r.notes || []) out.push(dim(`  ${safe(n)}`));
    out.push(dim(`  Checked ${safe(r.target)} in ${(r.durationMs / 1000).toFixed(1)}s. Only new findings are listed above.`));
    out.push('');
    return out.join('\n');
  }
  if (r.mode === 'build') {
    out.push(dim(`  Checked ${st.files || 0} files (${safe(r.build?.framework || '')}: ${safe((r.build?.publicRoots || []).join(', '))}) offline in ${(r.durationMs / 1000).toFixed(1)}s.`));
    if (r.build?.skipped?.length) out.push(dim(`  Not scanned (server-only, never sent to browsers): ${safe(r.build.skipped.join(', '))}`));
    for (const n of r.notes || []) out.push(dim(`  ${safe(n)}`));
    out.push('');
    return out.join('\n');
  }
  const pages = st.pages || 1;
  const how = r.browser?.used ? ` with ${safe(String(r.browser.version || 'Chrome').split('/').slice(0, 2).join(' '))}, ${r.browser.requests} browser requests${r.browser.blockedWrites?.length ? `, ${r.browser.blockedWrites.length} write${r.browser.blockedWrites.length === 1 ? '' : 's'} blocked` : ''}` : '';
  out.push(dim(`  Checked ${pages} page${pages === 1 ? '' : 's'}${how}, ${st.scripts || 0} script${st.scripts === 1 ? '' : 's'}, ${st.sourceMaps || 0} source map${st.sourceMaps === 1 ? '' : 's'} and ${r.mode === 'deep' ? 'your backend' : 'common leaked files'} in ${(r.durationMs / 1000).toFixed(1)}s (${st.requests} requests, read-only).`));
  const eps = r.api?.endpoints || [];
  if (eps.length) {
    const called = eps.filter((e) => e.from.some((x) => x.startsWith('browser')));
    out.push(dim(`  API map: ${eps.length} endpoint${eps.length === 1 ? '' : 's'} (${called.length} called by the page, ${eps.length - called.length} only in code, marked ?)${verbose ? ':' : '; --verbose or --json lists them.'}`));
    if (verbose) for (const e of eps.slice(0, 40)) out.push(dim(`    ${e.method.padEnd(6)} ${safe(e.url)}${e.status ? `  ${e.status}` : ''}${e.from.includes('browser (blocked write)') ? '  (write, blocked)' : ''}`));
  }
  for (const n of r.notes || []) out.push(dim(`  ${safe(n)}`));
  out.push('');
  return out.join('\n');
}

function shortLoc(loc) {
  let s = loc.source;
  try {
    const u = new URL(s.split(' → ')[0]);
    s = u.pathname.split('/').pop() + (s.includes(' → ') ? ` → ${s.split(' → ')[1].split('/').pop()}` : '');
  } catch {
    /* not a URL */
  }
  return s + (loc.line ? `:${loc.line}` : '');
}

export function renderJson(r) {
  return JSON.stringify(r, null, 2);
}

const SARIF_LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'none' };

const SECURITY_SEVERITY = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '0.0' };

/** Turn a location into a SARIF artifact URI: repo-relative paths stay as they are, URLs stay URLs. */
function sarifUri(source, fallback) {
  const s = String(source || fallback || '').split(' → ')[0];
  return s.replace(/ \(.*\)$/, '');
}

export function renderSarif(r) {
  const rules = new Map();
  for (const f of r.findings) {
    if (rules.has(f.id)) continue;
    rules.set(f.id, {
      id: f.id,
      name: f.id.replace(/(^|-)([a-z])/g, (_, d, c) => c.toUpperCase()),
      shortDescription: { text: f.title.replace(/ \(.*\)$/, '').replace(/"[^"]*"/g, '…') },
      fullDescription: { text: f.why },
      help: { text: f.fix, markdown: `**Risk:** ${f.why}\n\n**Fix:** ${f.fix}` },
      defaultConfiguration: { level: SARIF_LEVEL[f.severity] },
      properties: { tags: ['security', f.kind || 'secret'], 'security-severity': SECURITY_SEVERITY[f.severity], precision: f.confidence === 'high' ? 'high' : 'medium' },
    });
  }
  return JSON.stringify(
    {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: NAME, version: VERSION, semanticVersion: VERSION, informationUri: `https://github.com/saiarung27/${NAME}`, rules: [...rules.values()] } },
          automationDetails: { id: `${NAME}/${r.mode === 'build' ? 'build' : 'site'}/` },
          results: r.findings.map((f) => ({
            ruleId: f.id,
            ruleIndex: [...rules.keys()].indexOf(f.id),
            level: SARIF_LEVEL[f.severity],
            message: { text: `${f.title}${f.masked ? `: ${f.masked}` : ''}. ${f.why} Fix: ${f.fix}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: sarifUri(f.location?.source, r.finalUrl) },
                  ...(f.location?.line ? { region: { startLine: f.location.line, startColumn: f.location.col || 1 } } : {}),
                },
              },
            ],
            partialFingerprints: { [`${NAME}/v1`]: f.key || `${f.id}:${f.fingerprint || f.location?.source || ''}` },
            properties: { severity: f.severity, confidence: f.confidence, evidence: f.evidence },
          })),
        },
      ],
    },
    null,
    2,
  );
}

/** Markdown for a GitHub job summary or PR comment. Masked values only. */
export function renderMarkdown(r) {
  const esc = (v) => String(v ?? '').replace(/[|<>`*_[\]]/g, (c) => `\\${c}`).replace(/\r?\n/g, ' ');
  const out = [];
  const what = r.mode === 'build' ? `build output \`${esc(r.target).replace(/\\/g, '')}\`` : esc(r.finalUrl || r.target);
  const s = r.summary || {};
  const counts = ['critical', 'high', 'medium', 'low'].filter((k) => s[k]).map((k) => `${s[k]} ${k}`);
  out.push(`### ${NAME}: ${counts.length ? counts.join(', ') : 'no issues found'}`);
  out.push('');
  out.push(`Scanned ${what} with ${NAME} ${VERSION}.`);
  out.push('');
  const shown = r.findings.filter((f) => f.severity !== 'info');
  if (shown.length) {
    out.push('| Severity | Finding | Where | Fix |');
    out.push('|---|---|---|---|');
    for (const f of shown.slice(0, 50)) out.push(`| ${f.severity} | ${esc(f.title)}${f.masked ? ` (${esc(f.masked)})` : ''} | ${esc(f.location?.source || '')}${f.location?.line ? `:${f.location.line}` : ''} | ${esc(f.fix)} |`);
    if (shown.length > 50) out.push(`| | …and ${shown.length - 50} more | | |`);
    out.push('');
  }
  for (const n of r.notes || []) out.push(`- ${esc(n)}`);
  return out.join('\n') + '\n';
}
