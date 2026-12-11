import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../src/detect.js';
import { extractLiterals, unescapeJs } from '../src/normalize.js';
import { makeFakes } from './helpers/fakes.js';

const f = makeFakes(21);
const key = f.anthropic;
const found = (t) => scanText(t, 't.js').some((h) => h.id === 'anthropic-key');
const hex = (s) => [...s].map((c) => '\\x' + c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
const uni = (s) => [...s].map((c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')).join('');

test('plain, single and template quotes', () => {
  assert.ok(found(`a="${key}"`));
  assert.ok(found(`a='${key}'`));
  assert.ok(found('a=`' + key + '`'));
  assert.ok(found(key)); // bare, e.g. in HTML text
});

test('split across string concatenation', () => {
  const p = [key.slice(0, 9), key.slice(9, 40), key.slice(40)];
  assert.ok(found(`k="${p[0]}"+"${p[1]}"+"${p[2]}"`));
  assert.ok(found(`k = '${p[0]}' +\n  '${p[1]}' + '${p[2]}'`));
});

test('array joined with empty string', () => {
  const p = [key.slice(0, 20), key.slice(20, 60), key.slice(60)];
  assert.ok(found(`k=["${p[0]}","${p[1]}","${p[2]}"].join("")`));
});

test('hex and unicode escapes', () => {
  assert.ok(found(`k="${hex(key)}"`));
  assert.ok(found(`k="${uni(key)}"`));
});

test('base64 (atob / Buffer.from)', () => {
  assert.ok(found(`k=atob("${Buffer.from(key).toString('base64')}")`));
  assert.ok(found(`k=Buffer.from("${Buffer.from(key).toString('base64url')}","base64").toString()`));
});

test('reversed string', () => {
  assert.ok(found(`k="${[...key].reverse().join('')}".split("").reverse().join("")`));
});

test('char codes', () => {
  assert.ok(found(`k=String.fromCharCode(${[...key].map((c) => c.charCodeAt(0)).join(',')})`));
});

test('url-encoded', () => {
  assert.ok(found(`u="${encodeURIComponent('x=' + key).replace(/-/g, '%2D')}"`));
});

test('inside JSON (source map sourcesContent / config files)', () => {
  assert.ok(found(JSON.stringify({ sourcesContent: [`const k = "${key}";\n`] })));
});

test('documented misses stay missed (keeps the README honest)', () => {
  // XOR / custom ciphers and runtime-computed pieces are out of reach for static scanning.
  const xored = [...key].map((c) => c.charCodeAt(0) ^ 7);
  assert.equal(found(`k=[${xored.join(',')}].map(c=>String.fromCharCode(c^7)).join("")`), false);
});

test('literal extractor is linear and survives unterminated strings', () => {
  const t0 = Date.now();
  const big = '"' + 'a\\'.repeat(200000) + "'".repeat(100000) + '`'.repeat(3);
  extractLiterals(big);
  assert.ok(Date.now() - t0 < 2000);
  assert.deepEqual(extractLiterals(`a="x" b='y\\'z' c=\`q\``).map((l) => l.body), ['x', "y\\'z", 'q']);
});

test('unescapeJs handles all escape forms', () => {
  assert.equal(unescapeJs('\\x41\\u0042\\u{43}\\n\\t\\\\\\"'), 'ABC\n\t\\"');
});
