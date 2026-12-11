// De-obfuscation passes. Each yields {text, offset} where offset is the
// position in the original file the decoded text came from, so findings point
// at a real location. Passes are linear-time and size-capped so hostile input
// can't make the scanner hang.

const MAX_DECODED = 4096;

/**
 * Linear-time string literal extractor. Not a full JS parser: comments and
 * regex literals can confuse it, but it never backtracks, so worst case is
 * O(n). Literals longer than MAX_LITERAL are skipped (consumed, not returned).
 */
const MAX_LITERAL = 16384;
export function extractLiterals(text, limit = 2_000_000) {
  const out = [];
  const n = text.length;
  let i = 0;
  while (i < n && out.length < limit) {
    const c = text.charCodeAt(i);
    if (c !== 34 && c !== 39 && c !== 96) {
      i++;
      continue;
    }
    const start = i;
    let j = i + 1;
    let closed = false;
    while (j < n) {
      const d = text.charCodeAt(j);
      if (d === 92) {
        j += 2;
        continue;
      }
      if (d === c) {
        closed = true;
        break;
      }
      if (d === 10 && c !== 96) break;
      j++;
    }
    if (closed && j - start - 1 <= MAX_LITERAL) {
      out.push({ start, end: j + 1, body: text.slice(start + 1, j) });
    }
    i = closed ? j + 1 : start + 1;
  }
  return out;
}

export function unescapeJs(s) {
  if (!s.includes('\\')) return s;
  return s.replace(/\\(u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([0-7]{1,3})|(.))/gs, (all, _w, uBrace, u4, x2, oct, ch) => {
    try {
      if (uBrace) return String.fromCodePoint(parseInt(uBrace, 16));
      if (u4) return String.fromCharCode(parseInt(u4, 16));
      if (x2) return String.fromCharCode(parseInt(x2, 16));
      if (oct) return oct === '0' ? '\0' : String.fromCharCode(parseInt(oct, 8));
    } catch {
      return '';
    }
    return { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v' }[ch] ?? ch;
  });
}

function printableRatio(s) {
  if (!s.length) return 0;
  let p = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 32 && c < 127) || c === 10 || c === 13 || c === 9) p++;
  }
  return p / s.length;
}

function tryBase64(s) {
  if (s.length < 24 || s.length > 8192) return null;
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(s)) return null;
  // Pure hex or pure letters are almost never base64-wrapped secrets.
  if (/^[0-9a-f]+$/i.test(s)) return null;
  let out;
  try {
    out = Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('latin1');
  } catch {
    return null;
  }
  if (out.length < 16 || printableRatio(out) < 0.95) return null;
  return out;
}

/**
 * Yield decoded variants of string content found in a JS/HTML/JSON text.
 * Raw text is scanned separately by the caller.
 */
export function* decodedVariants(text) {
  if (text.length > 30_000_000) return;
  const literals = extractLiterals(text);

  for (let i = 0; i < literals.length; i++) {
    const lit = literals[i];
    const raw = lit.body;
    const val = unescapeJs(raw);

    // 1. Escaped literals: "sk-..." or "\x73k-..."
    if (val !== raw && val.length <= MAX_DECODED) yield { text: val, offset: lit.start, how: 'escaped string' };

    // 2. Base64 literals, incl. atob("...") / Buffer.from("...","base64")
    const b = tryBase64(val);
    if (b) yield { text: b, offset: lit.start, how: 'base64' };

    // 3. Reversed strings: "...".split("").reverse().join("")
    const after = text.slice(lit.end, lit.end + 40);
    if (/^\s*\.split\(\s*(["'`])\1\s*\)\s*\.reverse\(\)\s*\.join\(/.test(after)) {
      yield { text: [...val].reverse().join(''), offset: lit.start, how: 'reversed string' };
    }

    // 4. Percent-encoded
    if (/%[0-9A-Fa-f]{2}/.test(val)) {
      try {
        const d = decodeURIComponent(val);
        if (d !== val) yield { text: d, offset: lit.start, how: 'url-encoded' };
      } catch {
        /* ignore */
      }
    }

    // 5. Concatenation: "sk-pr" + "oj-..." + "..."  (also inside arrays joined with "")
    let j = i;
    let joined = val;
    let parts = 1;
    while (j + 1 < literals.length && joined.length <= MAX_DECODED) {
      const gap = text.slice(literals[j].end, literals[j + 1].start);
      if (!/^\s*\+\s*$/.test(gap) && !/^\s*,\s*$/.test(gap)) break;
      if (/^\s*,\s*$/.test(gap)) {
        // only treat comma lists as joinable when the array is .join("")-ed
        const tail = text.slice(literals[j + 1].end, literals[j + 1].end + 400);
        if (!/^[\s\S]{0,400}?\]\s*\.join\(\s*(["'`])\1\s*\)/.test(tail)) break;
      }
      j++;
      joined += unescapeJs(literals[j].body);
      parts++;
    }
    if (parts > 1) {
      yield { text: joined, offset: lit.start, how: 'split string' };
      i = j; // the joined run already covered these literals
    }
  }

  // 6. String.fromCharCode(115,107,45,...) and plain char-code arrays
  let m;
  const CC = /(?:fromCharCode\(|\[)\s*((?:\d{2,3}\s*,\s*){15,600}\d{2,3})\s*[)\]]/g;
  while ((m = CC.exec(text))) {
    const nums = m[1].split(',').map((x) => Number(x.trim()));
    if (nums.every((n) => n >= 32 && n < 127)) {
      yield { text: String.fromCharCode(...nums), offset: m.index, how: 'char codes' };
    }
  }
}
