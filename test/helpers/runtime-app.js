// A sample app that only reveals its problems when its JavaScript runs, the
// way many AI-built apps behave: config is fetched at run time, a feature
// chunk is imported by a computed path (invisible to a static crawl), rows are
// fetched from a Supabase-like backend on load, and the app fires a POST on
// load. Both servers log every request so tests can prove the browser stayed
// read-only and never followed risky links.
import { createServer } from 'node:http';
import { makeFakes } from './fakes.js';

function listen(handler) {
  return new Promise((resolve) => {
    const s = createServer(handler);
    s.listen(0, '127.0.0.1', () => resolve(s));
  });
}

export const ROW_EMAILS = ['ada@example.com', 'grace@example.com', 'linus@example.com'];

export async function startRuntimeApp({ seed = 11, verifyLine = null } = {}) {
  const fakes = makeFakes(seed);
  const backendLog = [];
  const backend = await listen((req, res) => {
    const u = new URL(req.url, 'http://x');
    backendLog.push({ method: req.method, path: u.pathname });
    const cors = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'apikey, authorization, content-type, prefer, range', 'access-control-allow-methods': 'GET, HEAD, POST, OPTIONS', 'access-control-expose-headers': 'content-range' };
    if (req.method === 'OPTIONS') return res.writeHead(204, cors).end();
    if (u.pathname === '/rest/v1/profiles' && req.headers.apikey === fakes.supabaseAnon) {
      const rows = ROW_EMAILS.map((email, i) => ({ id: i + 1, email, full_name: `Person ${i + 1}`, plan: 'pro' }));
      return res.writeHead(200, { ...cors, 'content-type': 'application/json', 'content-range': `0-2/3` }).end(JSON.stringify(rows));
    }
    if (u.pathname === '/rest/v1/products' && req.headers.apikey === fakes.supabaseAnon) {
      return res.writeHead(200, { ...cors, 'content-type': 'application/json' }).end(JSON.stringify([{ id: 1, title: 'Mug', price: 12 }]));
    }
    res.writeHead(404, cors).end('{}');
  });
  const sb = `http://127.0.0.1:${backend.address().port}`;

  const files = {
    '/index.html': `<!doctype html><html><head><meta charset="utf-8"><title>Runtime app</title>
<script type="module" src="/assets/boot-Q1w2E3r4.js"></script></head>
<body><div id="root"></div><img src="/logo.png"><a href="/about">About</a> <a href="/logout">Log out</a> <a href="/account/delete">Delete account</a> <a href="https://elsewhere.example/">Partner</a></body></html>`,
    '/about': `<!doctype html><html><head><meta charset="utf-8"><title>About</title><script type="module" src="/assets/about-Z9x8C7v6.js"></script></head><body><a href="/">Home</a></body></html>`,
    // The feature chunk name is assembled at run time, so no static crawler can see it.
    '/assets/boot-Q1w2E3r4.js': `const c=await (await fetch("/api/config")).json();
const sb=c.url,k=c.anon;
await fetch(sb+"/rest/v1/profiles?select=*",{headers:{apikey:k,Authorization:"Bearer "+k}});
await fetch(sb+"/rest/v1/products?select=id,title,price",{headers:{apikey:k,Authorization:"Bearer "+k}});
await fetch("/api/team");
await fetch("/api/settings");
fetch("/api/track",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({event:"view",user_email:"x"})}).catch(()=>{});
fetch("/api/cart",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({item:1,qty:1})}).catch(()=>{});
const name=["feature","Ab12Cd34"].join("-")+".j"+"s";
await import("/assets/"+name);
document.getElementById("root").textContent="ready";`,
    '/assets/feature-Ab12Cd34.js': `export const gql=()=>fetch("/graphql",{method:"POST",body:JSON.stringify({query:"{me{id}}"})});export const remind=()=>fetch("/api/send-reminders");export const ai=(p)=>fetch("https://api.openai.com/v1/responses",{headers:{Authorization:"Bearer ${fakes.openai}"},body:p});`,
    '/assets/about-Z9x8C7v6.js': `const n=["late","Kk99Jj88"].join("-")+".j"+"s";await import("/assets/"+n);`,
    '/assets/late-Kk99Jj88.js': `export const s="${fakes.stripeLive}";`,
  };
  const log = [];
  const app = await listen((req, res) => {
    const u = new URL(req.url, 'http://x');
    log.push({ method: req.method, path: u.pathname });
    if (u.pathname === '/api/config') return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ url: sb, anon: fakes.supabaseAnon }));
    if (u.pathname === '/api/track' || u.pathname === '/api/cart') return res.writeHead(200).end('ok');
    if (u.pathname === '/api/team') return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ team: ROW_EMAILS.map((email, i) => ({ id: i, email, phone: '555-010' + i, role: 'member' })) }));
    if (u.pathname === '/api/settings') {
      // The classic mistake: echo whatever Origin asks, with credentials.
      const h = { 'content-type': 'application/json' };
      if (req.headers.origin) Object.assign(h, { 'access-control-allow-origin': req.headers.origin, 'access-control-allow-credentials': 'true' });
      return res.writeHead(200, h).end('{"theme":"dark"}');
    }
    if (u.pathname === '/graphql') {
      if (req.method === 'GET' && /__schema/.test(u.searchParams.get('query') || '')) return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ data: { __schema: { queryType: { name: 'Query' }, mutationType: { name: 'Mutation' }, types: [{ name: 'Query', kind: 'OBJECT' }, { name: 'User', kind: 'OBJECT' }, { name: 'Invoice', kind: 'OBJECT' }, { name: '__Type', kind: 'OBJECT' }] } } }));
      return res.writeHead(400).end('{}');
    }
    if (u.pathname === '/api/send-reminders') return res.writeHead(200, { 'content-type': 'application/json' }).end('{"sent":12}');
    if (u.pathname === '/.well-known/peekleak-verify.txt' && verifyLine) return res.writeHead(200, { 'content-type': 'text/plain' }).end(verifyLine + '\n');
    const body = files[u.pathname];
    if (body !== undefined) return res.writeHead(200, { 'content-type': u.pathname.endsWith('.js') ? 'text/javascript' : 'text/html' }).end(body);
    if (u.pathname.startsWith('/assets/') || u.pathname === '/logo.png') return res.writeHead(404).end('nope');
    res.writeHead(200, { 'content-type': 'text/html' }).end(files['/index.html']);
  });
  const url = `http://127.0.0.1:${app.address().port}`;
  return {
    url,
    setVerify: (line) => (verifyLine = line),
    backend: sb,
    fakes,
    log,
    backendLog,
    close: () => Promise.all([new Promise((r) => app.close(r)), new Promise((r) => backend.close(r))]),
  };
}
