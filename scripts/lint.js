// Two cheap checks that run in CI:
//  1. every .js file parses (node --check);
//  2. the repo itself contains no secret-shaped strings. Test keys are generated
//     at run time, so a hit here means a real or literal key slipped in.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { spawnSync } from 'node:child_process';
import { scanText } from '../src/detect.js';

const root = new URL('..', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
const skip = new Set(['node_modules', '.git', '.cache']);
const files = [];
(function walk(dir) {
  for (const name of readdirSync(dir)) {
    if (skip.has(name)) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p);
    else if (/\.(js|json|md|html|yml|py|sh)$/.test(name) || name.startsWith('.')) files.push(p);
  }
})(root);

let bad = 0;
for (const f of files.filter((p) => p.endsWith('.js'))) {
  const r = spawnSync(process.execPath, ['--check', f], { encoding: 'utf8' });
  if (r.status !== 0) {
    bad++;
    console.error(`syntax error: ${relative(root, f)}\n${r.stderr}`);
  }
}
for (const f of files) {
  for (const hit of scanText(readFileSync(f, 'utf8'))) {
    if (hit.severity === 'info') continue;
    bad++;
    console.error(`secret-shaped string in ${relative(root, f)}: ${hit.id} ${hit.masked}`);
  }
}
console.log(`${files.length} files checked, ${bad} problem${bad === 1 ? '' : 's'}`);
process.exit(bad ? 1 : 0);
