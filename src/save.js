// --save-sources: write the original source files peekleak recovered (from
// source maps and an exposed .git) into a folder, so the owner can read
// exactly what the public can. Paths come from the site, so they are
// sanitised: no absolute paths, no "..", no drive letters, no control
// characters, and nothing is ever written outside the chosen folder.

import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve, sep } from 'node:path';

export function safeRelative(p) {
  let s = String(p).replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*\/?/i, ''); // webpack://app/, file:///
  s = s.replace(/^[a-z]:(?=[\\/])/i, '');
  s = s.replace(/\\/g, '/').replace(/[\u0000-\u001f\u007f<>:"|?*]/g, '_');
  const parts = s.split('/').filter((x) => x && x !== '.' && x !== '..' && !/^[a-z]:$/i.test(x));
  const out = parts.map((x) => (/^(con|prn|aux|nul|com\d|lpt\d)(\..*)?$/i.test(x) ? `_${x}` : x.slice(0, 120))).join('/');
  return out || 'unnamed';
}

/** files: [{ path, text }]. Returns the number written. */
export function saveSources(files, dir) {
  const root = resolve(dir);
  mkdirSync(root, { recursive: true });
  let n = 0;
  const used = new Set();
  for (const f of files) {
    let rel = safeRelative(f.path);
    while (used.has(rel)) rel = rel.replace(/(\.[^./]+)?$/, (ext) => `~${n}${ext || ''}`);
    used.add(rel);
    const target = resolve(root, rel);
    if (!target.startsWith(root + sep)) continue; // belt and braces
    mkdirSync(join(target, '..'), { recursive: true });
    writeFileSync(target, f.text);
    n++;
  }
  return n;
}
