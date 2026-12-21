// Local sample apps that look like what Lovable/Bolt/v0 ship: a Vite build
// with hashed chunks, an SPA fallback that answers every path with
// index.html, optional source maps and optional leaked files. Plus a mock
// backend (Supabase/PostgREST, Firebase, Gemini, OpenAI) that records every
// request so tests can prove the scanner stayed read-only.
import { createServer } from 'node:http';
import { makeFakes } from './fakes.js';

function listen(handler, port = 0) {
  return new Promise((resolve) => {
    const s = createServer(handler);
    s.listen(port, '127.0.0.1', () => resolve(s));
  });
}

const VENDOR = (() => {
  // ~200 KB of realistic-looking library noise: hashes, uuids, base64 blobs, long identifiers.
  let s = '/*! vendor */var R=Object.defineProperty;';
  for (let i = 0; i < 1500; i++) {
    s += `function c${i}(e,t){return e["k${i}"]=t,"${(i * 2654435761 >>> 0).toString(16).padStart(8, '0')}${(i * 40503 >>> 0).toString(16)}"}`;
    if (i % 50 === 0) s += `const u${i}="${'0123456789abcdef'.repeat(2)}-${i}";var d${i}="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";`;
  }
  return s + 'export{R as a};';
})();

export async function startBackend({ fakes, siteOrigin = () => '', port = 0 }) {
  const log = [];
  const srv = await listen((req, res) => {
    const u = new URL(req.url, 'http://x');
    log.push({ method: req.method, path: u.pathname, search: u.search, headers: req.headers });
    const J = (code, obj, headers = {}) => res.writeHead(code, { 'content-type': 'application/json', ...headers }).end(JSON.stringify(obj));
    const anonOk = req.headers.apikey === fakes.supabaseAnon;
    if (u.pathname === '/rest/v1/' ) {
      if (!anonOk) return J(401, { message: 'no key' });
      return J(200, { swagger: '2.0', paths: { '/': {}, '/profiles': {}, '/orders': {}, '/admin_notes': {}, '/rpc/get_stats': {} }, definitions: { profiles: { properties: { id: {}, email: {}, full_name: {}, avatar_url: {} } } } });
    }
    const t = /^\/rest\/v1\/(\w+)$/.exec(u.pathname);
    if (t) {
      if (!anonOk) return J(401, {});
      if (t[1] === 'profiles' || t[1] === 'leads') return res.writeHead(200, { 'content-range': `0-0/${t[1] === 'leads' ? 37 : 1234}` }).end();
      if (t[1] === 'orders') return res.writeHead(200, { 'content-range': '*/0' }).end();
      return J(401, { message: 'permission denied' });
    }
    if (u.pathname === '/storage/v1/bucket') return anonOk ? J(200, [{ name: 'avatars', public: true }, { name: 'invoices', public: false }]) : J(401, {});
    if (u.pathname === '/auth/v1/settings') return J(200, { disable_signup: false, mailer_autoconfirm: true, external: { email: true } });
    if (u.pathname === '/rtdb/.json') return J(200, { users: true, chats: true });
    if (u.pathname.startsWith('/fs/v1/projects/')) {
      if (u.pathname.endsWith('/messages')) return J(200, { documents: [{ name: 'projects/p/databases/(default)/documents/messages/a' }] });
      return J(403, { error: { status: 'PERMISSION_DENIED' } });
    }
    if (u.pathname.startsWith('/fbs/v0/b/')) return J(200, { items: [{ name: 'uploads/1.jpg' }], prefixes: [] });
    if (u.pathname === '/gemini/v1beta/models') {
      if (req.headers.referer === `${siteOrigin()}/`) return J(200, { models: [{ name: 'models/gemini' }] });
      return J(403, { error: { status: 'PERMISSION_DENIED', details: [{ reason: 'API_KEY_HTTP_REFERRER_BLOCKED' }] } });
    }
    if (u.pathname === '/openai/v1/models') return req.headers.authorization === `Bearer ${fakes.openai}` ? J(200, { data: [] }) : J(401, {});
    if (u.pathname === '/anthropic/v1/models') return J(401, {});
    J(404, {});
  }, port);
  const base = `http://127.0.0.1:${srv.address().port}`;
  return {
    base,
    log,
    endpoints: { firestore: `${base}/fs`, firebaseStorage: `${base}/fbs`, gemini: `${base}/gemini`, openai: `${base}/openai`, anthropic: `${base}/anthropic` },
    close: () => new Promise((r) => srv.close(r)),
  };
}

/**
 * kind: 'leaky' (many problems) or 'clean' (public-by-design keys only, locked-down backend).
 */
export async function startSampleApp({ kind = 'leaky', seed = 7, exposeEnv = kind === 'leaky', exposeGit = kind === 'leaky', sourceMaps = kind === 'leaky', verifyLine = null, backend = null, port = 0 } = {}) {
  const fakes = makeFakes(seed);
  const sb = backend?.base || 'https://' + fakes.supabaseRef + '.supabase.co';
  const files = {};
  const leaky = kind === 'leaky';
  files['/index.html'] = `<!doctype html><html lang="en"><head><meta charset="UTF-8"><title>My App</title>
<script type="module" crossorigin src="/assets/index-B7xQ2kLm.js"></script>
<link rel="modulepreload" crossorigin href="/assets/vendor-Cx81kq9a.js">
<link rel="stylesheet" href="/assets/index-Dq1.css"></head><body><div id="root"></div></body></html>`;
  files['/assets/vendor-Cx81kq9a.js'] = VENDOR;
  const env = leaky
    ? `{BASE_URL:"/",MODE:"production",DEV:!1,PROD:!0,SSR:!1,VITE_SUPABASE_URL:"${sb}",VITE_SUPABASE_ANON_KEY:"${fakes.supabaseAnon}",VITE_OPENAI_API_KEY:"${fakes.openai}",VITE_ADMIN_TOKEN:"${fakes.envSecret}"}`
    : `{BASE_URL:"/",MODE:"production",DEV:!1,PROD:!0,SSR:!1,VITE_SUPABASE_URL:"${sb}",VITE_SUPABASE_ANON_KEY:"${fakes.supabaseAnon}",VITE_STRIPE_PUBLISHABLE_KEY:"${fakes.stripePublishable}"}`;
  files['/assets/index-B7xQ2kLm.js'] = `import{a as R}from"./vendor-Cx81kq9a.js";const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/Dashboard-D9fk2aQe.js","assets/Settings-Kq0z81Lm.js"])))=>i.map(i=>d[i]);
const e=${env};const s=Ke(e.VITE_SUPABASE_URL,e.VITE_SUPABASE_ANON_KEY);
async function L(){const{data:t}=await s.from("profiles").select("*");const o=await s.from("orders").select("id");const n=await s.storage.from("avatars").list();return[t,o,n]}
const D=()=>R(()=>import("./Dashboard-D9fk2aQe.js"),__vite__mapDeps([0]));
${leaky ? `async function ai(p){return fetch("https://api.openai.com/v1/chat/completions",{headers:{Authorization:"Bearer "+e.VITE_OPENAI_API_KEY},body:JSON.stringify({model:"gpt-5",messages:[{role:"user",content:p}]})})}` : ''}
export{L,D};
${sourceMaps ? '//# sourceMappingURL=index-B7xQ2kLm.js.map' : ''}`;
  files['/assets/Dashboard-D9fk2aQe.js'] = `import{x as Z}from"./index-B7xQ2kLm.js";
const fb={apiKey:"${fakes.firebaseApiKey}",authDomain:"demo-app.firebaseapp.com",databaseURL:"${backend ? backend.base + '/rtdb' : 'https://demo-app-default-rtdb.firebaseio.com'}",projectId:"demo-app",storageBucket:"demo-app.appspot.com",messagingSenderId:"1234567890",appId:"1:1234567890:web:abc123"};
const db=Ge(fb);function msgs(){return Fe(collection(db,"messages"))}function me(u){return He(doc(db,"users",u))}
${leaky ? `const g="${fakes.google.slice(0, 10)}"+"${fakes.google.slice(10)}";function gem(q){return fetch("https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key="+g,{method:"POST",body:q})}` : ''}
export{msgs,me};`;
  files['/assets/Settings-Kq0z81Lm.js'] = leaky
    ? `const k=atob("${Buffer.from(fakes.stripeLive).toString('base64')}");export const pay=()=>fetch("/api/pay",{headers:{a:k}});`
    : `export const pay=()=>fetch("/api/pay");`;
  if (sourceMaps) {
    files['/assets/index-B7xQ2kLm.js.map'] = JSON.stringify({
      version: 3,
      file: 'index-B7xQ2kLm.js',
      sources: ['../../src/main.tsx', '../../src/lib/supabase.ts', '../../src/lib/payments.ts', '../../node_modules/react/index.js'],
      sourcesContent: [
        'import App from "./App";\nrender(<App/>);',
        `import { createClient } from "@supabase/supabase-js";\nexport const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY);`,
        `// TODO move to server\n// const ADMIN = createClient(URL, "${fakes.supabaseServiceRole}");\nexport const pay = () => fetch("/api/pay");\n`,
        `/* react ${fakes.stripeTest.slice(0, 5)} not a key */`,
      ],
      mappings: 'AAAA',
    });
  }
  if (exposeEnv) files['/.env'] = `# prod\nVITE_SUPABASE_URL=${sb}\nSUPABASE_SERVICE_ROLE_KEY=${fakes.supabaseServiceRole}\nDATABASE_URL=${fakes.dbUrl}\nRESEND_API_KEY=${fakes.resend}\n`;
  if (exposeGit) {
    files['/.git/HEAD'] = 'ref: refs/heads/main\n';
    files['/.git/config'] = '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://github.com/someone/my-app.git\n';
  }
  if (verifyLine) files['/.well-known/peekleak-verify.txt'] = verifyLine + '\n';

  const log = [];
  const srv = await listen((req, res) => {
    const u = new URL(req.url, 'http://x');
    log.push({ method: req.method, path: u.pathname });
    const body = files[u.pathname];
    if (body !== undefined) {
      const ct = u.pathname.endsWith('.js') ? 'text/javascript' : u.pathname.endsWith('.map') ? 'application/json' : u.pathname.endsWith('.html') ? 'text/html' : 'text/plain';
      return res.writeHead(200, { 'content-type': ct }).end(body);
    }
    if (u.pathname.startsWith('/assets/')) return res.writeHead(404).end('not found');
    // SPA fallback: every other path returns index.html with 200, like Netlify/Vercel rewrites.
    res.writeHead(200, { 'content-type': 'text/html' }).end(files['/index.html']);
  }, port);
  const url = `http://127.0.0.1:${srv.address().port}`;
  return { url, fakes, log, files, setFile: (p, b) => (files[p] = b), close: () => new Promise((r) => srv.close(r)) };
}
