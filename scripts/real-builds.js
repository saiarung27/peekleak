// Build real apps with the real toolchains, with FAKE keys planted the way
// AI-built apps leak them, so the pre-deploy check is tested on genuine build
// output instead of hand-written fixtures:
//   - Vite + React (npm create vite): a VITE_ key used in the browser, source maps on;
//   - Next.js (app router): a NEXT_PUBLIC_ key in a client component, and a
//     server-only secret that must NOT be reported.
// Usage: node scripts/real-builds.js <out-dir>   (needs network access to npm)
import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { makeFakes } from '../test/helpers/fakes.js';

const out = resolve(process.argv[2] || 'real-apps');
mkdirSync(out, { recursive: true });
const win = process.platform === 'win32';
const sh = (cmd, args, cwd) => {
  const r = spawnSync(cmd, args, { cwd, stdio: 'inherit', shell: win, env: { ...process.env, NEXT_TELEMETRY_DISABLED: '1', CI: '1' } });
  if (r.status !== 0) throw new Error(`${cmd} ${args.join(' ')} failed in ${cwd}`);
};
const f = makeFakes(2026);

// Vite + React
const vite = join(out, 'vite-app');
if (!existsSync(vite)) sh('npm', ['create', 'vite@latest', 'vite-app', '--', '--template', 'react-ts', '--no-interactive'], out);
sh('npm', ['install', '--no-audit', '--no-fund'], vite);
writeFileSync(join(vite, '.env'), `VITE_SUPABASE_URL=https://${f.supabaseRef}.supabase.co\nVITE_SUPABASE_ANON_KEY=${f.supabaseAnon}\nVITE_OPENAI_API_KEY=${f.openai}\nSTRIPE_SECRET_KEY=${f.stripeLive}\n`);
writeFileSync(
  join(vite, 'src', 'ai.ts'),
  `export async function ask(q: string) {
  const r = await fetch("https://api.openai.com/v1/responses", { method: "POST", headers: { Authorization: \`Bearer \${import.meta.env.VITE_OPENAI_API_KEY}\` }, body: JSON.stringify({ model: "gpt-5", input: q }) });
  return r.json();
}
export const supa = { url: import.meta.env.VITE_SUPABASE_URL, key: import.meta.env.VITE_SUPABASE_ANON_KEY };
`,
);
const main = join(vite, 'src', 'main.tsx');
if (!readFileSync(main, 'utf8').includes('./ai')) writeFileSync(main, `import { ask, supa } from "./ai";\n(window as unknown as Record<string, unknown>).__app = { ask, supa };\n` + readFileSync(main, 'utf8'));
const vc = join(vite, 'vite.config.ts');
if (!readFileSync(vc, 'utf8').includes('sourcemap')) writeFileSync(vc, readFileSync(vc, 'utf8').replace('plugins: [react()],', 'plugins: [react()],\n  build: { sourcemap: true },'));
sh('npx', ['vite', 'build'], vite);

// Next.js
const next = join(out, 'next-app');
mkdirSync(join(next, 'app'), { recursive: true });
writeFileSync(join(next, 'package.json'), JSON.stringify({ name: 'next-app', private: true, scripts: { build: 'next build' } }, null, 2));
sh('npm', ['install', '--no-audit', '--no-fund', 'next@latest', 'react@latest', 'react-dom@latest'], next);
writeFileSync(join(next, '.env.local'), `NEXT_PUBLIC_GROQ_KEY=${f.groq}\nSTRIPE_SECRET_KEY=${f.stripeLive}\nSUPABASE_SERVICE_ROLE_KEY=${f.supabaseServiceRole}\n`);
writeFileSync(join(next, 'app', 'layout.js'), 'export default function L({ children }) { return <html><body>{children}</body></html>; }\n');
writeFileSync(join(next, 'app', 'server-only.js'), 'export default async function n() { return (process.env.STRIPE_SECRET_KEY + process.env.SUPABASE_SERVICE_ROLE_KEY).length; }\n');
writeFileSync(join(next, 'app', 'client.js'), "'use client';\nexport default function C() { return <button onClick={() => fetch('https://api.groq.com/openai/v1/chat/completions', { method: 'POST', headers: { Authorization: 'Bearer ' + process.env.NEXT_PUBLIC_GROQ_KEY } })}>Ask</button>; }\n");
writeFileSync(join(next, 'app', 'page.js'), "import C from './client';\nimport n from './server-only';\nexport const dynamic = 'force-dynamic';\nexport default async function P() { return <main><p>{await n()}</p><C /></main>; }\n");
sh('npx', ['next', 'build'], next);

console.log(JSON.stringify({ vite: join(vite, 'dist'), next }));
