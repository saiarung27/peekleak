// Checks what `npm publish` would upload, without publishing anything:
//  - exactly the runtime files (no tests, benchmark, demo, CI or scripts),
//  - no secret-shaped strings in any packed file,
//  - the bin has a shebang, the version has a CHANGELOG entry, size stays small.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { scanText } from '../src/detect.js';

const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const r = spawnSync(npm, ['pack', '--dry-run', '--json', '--ignore-scripts'], { encoding: 'utf8', shell: process.platform === 'win32' });
if (r.status !== 0) {
  console.error(r.stderr);
  process.exit(1);
}
const [info] = JSON.parse(r.stdout.slice(r.stdout.indexOf('[')));
const files = info.files.map((f) => f.path).sort();
const problems = [];

const allowed = (p) => p === 'package.json' || p === 'README.md' || p === 'LICENSE' || p === 'CHANGELOG.md' || p === 'bin/peekleak.js' || /^src\/[\w-]+\.(js|html)$/.test(p);
for (const p of files) if (!allowed(p)) problems.push(`unexpected file in package: ${p}`);
for (const must of ['package.json', 'README.md', 'LICENSE', 'CHANGELOG.md', 'bin/peekleak.js', 'src/index.js', 'src/cli.js', 'src/ui.html']) {
  if (!files.includes(must)) problems.push(`missing from package: ${must}`);
}
for (const p of files) {
  for (const hit of scanText(readFileSync(p, 'utf8'))) {
    if (hit.severity !== 'info') problems.push(`secret-shaped string in ${p}: ${hit.id}`);
  }
}
if (!readFileSync('bin/peekleak.js', 'utf8').startsWith('#!/usr/bin/env node\n')) problems.push('bin/peekleak.js must start with "#!/usr/bin/env node"');
const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
if (!new RegExp(`^## \\[?${pkg.version.replace(/\./g, '\\.')}\\]?`, 'm').test(readFileSync('CHANGELOG.md', 'utf8'))) problems.push(`CHANGELOG.md has no entry for ${pkg.version}`);
if (Object.keys(pkg.dependencies || {}).length) problems.push('runtime dependencies are not allowed');
if (info.unpackedSize > 400 * 1024) problems.push(`package is ${info.unpackedSize} bytes unpacked; expected under 400 KB`);

console.log(`${info.filename}: ${files.length} files, ${info.size} bytes packed, ${info.unpackedSize} unpacked`);
for (const p of files) console.log(`  ${p}`);
if (problems.length) {
  for (const p of problems) console.error(`problem: ${p}`);
  process.exit(1);
}
console.log('package contents OK');
