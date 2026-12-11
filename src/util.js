import { createHash } from 'node:crypto';

/** Shannon entropy in bits per character. */
export function entropy(s) {
  if (!s) return 0;
  const counts = new Map();
  for (const ch of s) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  const n = [...s].length;
  for (const c of counts.values()) {
    const p = c / n;
    h -= p * Math.log2(p);
  }
  return h;
}

/**
 * Mask a secret so the full value can never be reconstructed from output.
 * Shows a short prefix (enough to identify the provider) and the last 4 chars.
 */
export function mask(value, keepPrefix = 0) {
  const s = String(value);
  if (s.length <= 8) return '*'.repeat(s.length);
  const pre = Math.min(Math.max(keepPrefix, 4), Math.floor(s.length / 4), 12);
  const post = s.length >= 24 ? 4 : 2;
  return `${s.slice(0, pre)}…${s.slice(-post)} (${s.length} chars)`;
}

/** Short, non-reversible fingerprint so the same secret can be tracked across runs. */
export function fingerprint(value) {
  return createHash('sha256').update(String(value)).digest('hex').slice(0, 12);
}

export function lineCol(text, offset) {
  let line = 1;
  let last = -1;
  for (let i = text.indexOf('\n'); i !== -1 && i < offset; i = text.indexOf('\n', i + 1)) {
    line++;
    last = i;
  }
  return { line, col: offset - last };
}

const PLACEHOLDER_WORDS = /(example|sample|your[_-]?|placeholder|changeme|change[_-]me|dummy|redacted|insert|replace|xxxx|\*\*\*|<[a-z_ -]+>|\$\{|\{\{|\.\.\.|…|lorem|foobar|fake|notreal|not[_-]a[_-]real)/i;

/** True if a candidate looks like a docs placeholder rather than a real secret. */
export function looksLikePlaceholder(s) {
  if (PLACEHOLDER_WORDS.test(s)) return true;
  if (/(.)\1{5,}/.test(s)) return true; // aaaaaa, 000000
  // Sequential runs like abcdefgh or 12345678
  const lower = s.toLowerCase();
  if (/abcdefgh|bcdefghi|12345678|23456789|qwertyui/.test(lower)) return true;
  return false;
}

export function b64urlDecode(s) {
  try {
    return Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
  } catch {
    return null;
  }
}

export function decodeJwtPayload(jwt) {
  const parts = jwt.split('.');
  if (parts.length !== 3) return null;
  const json = b64urlDecode(parts[1]);
  if (!json) return null;
  try {
    const v = JSON.parse(json);
    return v && typeof v === 'object' ? v : null;
  } catch {
    return null;
  }
}

/** CRC32 (IEEE), used for GitHub token checksums. */
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
export function crc32(str) {
  let c = 0xffffffff;
  const buf = Buffer.from(str, 'utf8');
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
const B62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
export function base62(n, width) {
  let s = '';
  do {
    s = B62[n % 62] + s;
    n = Math.floor(n / 62);
  } while (n > 0);
  return s.padStart(width, '0');
}
