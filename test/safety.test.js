// Fuzz and adversarial tests: the scanner reads hostile input from the
// internet, so it must never crash, hang or print a secret.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../src/detect.js';
import { parseSourceMap, discoverFromHtml, discoverFromJs } from '../src/crawl.js';
import { makeFakes, rng } from './helpers/fakes.js';
import { renderText, renderJson, renderSarif } from '../src/report.js';

const timed = (fn) => {
  const t = Date.now();
  fn();
  return Date.now() - t;
};

test('pathological inputs finish fast (no catastrophic backtracking)', () => {
  const n = 2_000_000;
  const cases = {
    as: 'a'.repeat(n),
    quotes: '"'.repeat(n),
    escapes: '"' + '\\'.repeat(n),
    jwtPrefix: 'eyJ'.repeat(n / 3),
    jwtDots: ('eyJ' + 'a'.repeat(20) + '.').repeat(n / 24),
    skDash: 'sk-'.repeat(n / 3),
    skProj: ('sk-proj-' + 'A'.repeat(300)).repeat(n / 308),
    digitsArray: '[' + '115,'.repeat(n / 4) + '1]',
    charCodes: 'fromCharCode(' + '99,'.repeat(n / 3) + ')',
    dbUrls: 'postgres://a:'.repeat(n / 13),
    plus: '"a"+'.repeat(n / 4),
    commas: '["a",'.repeat(n / 5) + ']',
    b64: 'A'.repeat(n),
    privateKey: '-----BEGIN PRIVATE KEY-----'.repeat(n / 27),
    envVars: 'VITE_SECRET_TOKEN:"'.repeat(n / 19),
    aws: 'AKIA'.repeat(n / 4),
    urls: 'https://hooks.slack.com/services/T'.repeat(n / 34),
  };
  for (const [name, input] of Object.entries(cases)) {
    const ms = timed(() => scanText(input, 'x.js'));
    assert.ok(ms < 8000, `${name} took ${ms}ms`);
  }
});

test('random mutations of a real-looking bundle never crash', () => {
  const f = makeFakes(5);
  const base = `import{a}from"./v.js";const e={VITE_SUPABASE_ANON_KEY:"${f.supabaseAnon}",VITE_OPENAI_API_KEY:"${f.openai}"};const k="${f.stripeLive.slice(0, 9)}"+"${f.stripeLive.slice(9)}";export{e,k};//# sourceMappingURL=a.js.map`;
  const r = rng(99);
  const alphabet = `"'\`\\+,[](){}.:;=\n/*AaZz09_-eyJsk$% \u0000￿`;
  for (let i = 0; i < 3000; i++) {
    let s = base.split('');
    const muts = 1 + Math.floor(r() * 8);
    for (let j = 0; j < muts; j++) {
      const pos = Math.floor(r() * s.length);
      const op = r();
      if (op < 0.33) s.splice(pos, 1);
      else if (op < 0.66) s.splice(pos, 0, alphabet[Math.floor(r() * alphabet.length)]);
      else s[pos] = alphabet[Math.floor(r() * alphabet.length)];
    }
    s = s.join('');
    const hits = scanText(s, 'fuzz.js');
    for (const h of hits) {
      assert.ok(h.location.line >= 1 && h.location.col >= 1);
      assert.equal(typeof h.masked, 'string');
    }
    discoverFromJs(s, 'https://a.test/assets/x.js');
    discoverFromHtml(s, 'https://a.test/');
    parseSourceMap(s);
  }
});

test('random bytes never crash any parser', () => {
  const r = rng(7);
  for (let i = 0; i < 500; i++) {
    const len = Math.floor(r() * 5000);
    const buf = Buffer.alloc(len);
    for (let j = 0; j < len; j++) buf[j] = Math.floor(r() * 256);
    const s = buf.toString('latin1');
    scanText(s, 'r');
    parseSourceMap(s);
    discoverFromHtml(s, 'https://a.test/');
    discoverFromJs(s, 'https://a.test/x.js');
  }
});

test('hostile source maps: deep nesting, wrong types, huge arrays', () => {
  assert.equal(parseSourceMap('{"sources":5,"sourcesContent":"x"}').sources.length, 0);
  assert.equal(parseSourceMap('{"sections":[null,{"map":{"sources":["a"],"sourcesContent":[1]}}]}').sources[0].content, null);
  assert.equal(parseSourceMap('['.repeat(100000)), null);
  assert.equal(parseSourceMap(")]}'\n" + JSON.stringify({ sources: ['a.ts'], sourcesContent: ['x'] })).sources.length, 1);
});

test('property: no renderer ever prints a detected secret', () => {
  for (let seed = 1; seed <= 40; seed++) {
    const f = makeFakes(seed);
    const secrets = Object.entries(f).filter(([k]) => !['supabaseRef', 'otherJwt', 'stripePublishable', 'awsSecret', 'envSecret'].includes(k)).map(([, v]) => v);
    const text = secrets.map((v, i) => `const v${i}=${JSON.stringify(v)};`).join('\n');
    const findings = scanText(text, 'p.js').map(({ value, ...rest }) => rest);
    const report = { target: 'x', finalUrl: 'x', mode: 'passive', findings, summary: {}, stats: {}, notes: [], durationMs: 1 };
    const out = renderText(report, { verbose: true }) + renderJson(report) + renderSarif(report);
    for (const v of secrets) {
      assert.ok(!out.includes(v), `seed ${seed} leaked ${v.slice(0, 10)}`);
      // and no 24-char window of the secret's random part
      const tail = v.slice(-28, -4);
      if (tail.length === 24) assert.ok(!out.includes(tail), `seed ${seed} partial leak ${v.slice(0, 10)}`);
    }
  }
});
