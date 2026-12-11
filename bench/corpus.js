// Labelled positive corpus: every supported key type, planted in every
// hiding style we have seen in real bundles. All keys are fake and generated
// at run time.
import { makeFakes } from '../test/helpers/fakes.js';

export const TYPES = {
  openai: 'openai-key',
  openaiLegacy: 'openai-key',
  anthropic: 'anthropic-key',
  google: 'google-api-key',
  stripeLive: 'stripe-secret-key',
  supabaseSecret: 'supabase-secret-key',
  supabaseServiceRole: 'supabase-service-role',
  aws: 'aws-access-key',
  github: 'github-token',
  githubPat: 'github-fine-grained-token',
  groq: 'groq-key',
  xai: 'xai-key',
  openrouter: 'openrouter-key',
  replicate: 'replicate-token',
  huggingface: 'huggingface-token',
  perplexity: 'perplexity-key',
  pinecone: 'pinecone-key',
  slackBot: 'slack-token',
  slackWebhook: 'slack-webhook',
  discordWebhook: 'discord-webhook',
  telegram: 'telegram-bot-token',
  sendgrid: 'sendgrid-key',
  resend: 'resend-key',
  shopify: 'shopify-token',
  npm: 'npm-token',
  dbUrl: 'database-url',
};

const hex = (s) => [...s].map((c) => '\\x' + c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
const uni = (s) => [...s].map((c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')).join('');
const filler = (i) => `var a${i}=function(e,t){return e&&t?e.map(function(n){return n+${i}}):[]};`.repeat(3);

// form -> (value, i) => file text. `expectMiss` marks forms static scanning can't undo.
export const FORMS = {
  'minified var': (v, i) => `${filler(i)}const c${i}=${JSON.stringify(v)};${filler(i + 1)}`,
  'vite env object': (v, i) => `const e={BASE_URL:"/",MODE:"production",DEV:!1,VITE_KEY_${i}:${JSON.stringify(v)}};`,
  'json config': (v) => JSON.stringify({ name: 'app', config: { apiKey: v, retries: 3 } }, null, 2),
  'template literal': (v) => 'fetch(url,{headers:{Authorization:`Bearer ' + v + '`}})',
  'html inline script': (v) => `<!doctype html><html><head><script>window.__CFG__={token:${JSON.stringify(v)}}</script></head><body></body></html>`,
  'source map content': (v) => JSON.stringify({ version: 3, sources: ['src/api.ts'], sourcesContent: [`// TODO remove\nexport const KEY = "${v}";\n`], mappings: 'AAAA' }),
  'split concat': (v) => `const k="${v.slice(0, 7)}"+"${v.slice(7, 20)}"+"${v.slice(20)}";`,
  'array join': (v) => `const k=["${v.slice(0, 10)}","${v.slice(10, 25)}","${v.slice(25)}"].join("");`,
  'hex escaped': (v) => `const k="${hex(v)}";`,
  'unicode escaped': (v) => `const k="${uni(v)}";`,
  base64: (v) => `const k=atob("${Buffer.from(v).toString('base64')}");`,
  reversed: (v) => `const k="${[...v].reverse().join('')}".split("").reverse().join("");`,
  'char codes': (v) => `const k=String.fromCharCode(${[...v].map((c) => c.charCodeAt(0)).join(',')});`,
  'xor cipher': (v) => ({ text: `const k=[${[...v].map((c) => c.charCodeAt(0) ^ 13).join(',')}].map(c=>String.fromCharCode(c^13)).join("");`, expectMiss: true }),
};

export function* positives(perType = 6) {
  let n = 0;
  for (let seed = 100; seed < 100 + perType; seed++) {
    const f = makeFakes(seed);
    for (const [type, rule] of Object.entries(TYPES)) {
      for (const [form, make] of Object.entries(FORMS)) {
        const out = make(f[type], n++);
        const text = typeof out === 'string' ? out : out.text;
        yield { type, rule, form, value: f[type], text, expectMiss: typeof out === 'object' && out.expectMiss };
      }
    }
  }
}

// Synthetic hard negatives: things that look like keys but are not secrets.
export function* hardNegatives() {
  const f = makeFakes(777);
  const samples = {
    'docs placeholders': `// Set OPENAI_API_KEY=sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n// export ANTHROPIC_API_KEY="sk-ant-api03-..."\n// AWS example: AKIAIOSFODNN7EXAMPLE / wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nconst stripe = Stripe("sk_test_your_key_here_replace_me");`,
    'redacted keys in UI copy': `const msg="Your key sk-proj-…a1B2 was revoked";const hint="ghp_****************************abcd";`,
    'publishable keys': `Stripe("${f.stripePublishable}");const sb=createClient("https://${f.supabaseRef}.supabase.co","${f.supabaseAnon}");mapboxgl.accessToken="pk.eyJ1Ijoic29tZW9uZSIsImEiOiJjbG8xMjM0NTY3ODkwIn0.AbCdEfGhIjKlMnOpQrStUv";`,
    'non-supabase JWT': `const demo="${f.otherJwt}";`,
    'hashes and ids': Array.from({ length: 300 }, (_, i) => `"${(BigInt(i + 1) * 0x9e3779b97f4a7c15n).toString(16).padStart(16, '0').repeat(4)}"`).join(',') + `;const uuid="3f2b8c1e-9a4d-4e7f-8b6a-2c1d0e9f8a7b";const sri="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC";`,
    'webpack hashes': `n.u=e=>"static/chunks/"+e+"."+{${Array.from({ length: 200 }, (_, i) => `${i}:"${((i + 7) * 2654435761 >>> 0).toString(16)}"`).join(',')}}[e]+".js"`,
    'base64 assets': `const icon="data:image/png;base64,${Buffer.from(Array.from({ length: 3000 }, (_, i) => (i * 31) % 256)).toString('base64')}";`,
    'random ids in public env vars': `{VITE_APP_BUILD_ID:"${f.envSecret}",VITE_SENTRY_DSN:"https://${f.envSecret}@o1.ingest.sentry.io/1",NEXT_PUBLIC_GA_MEASUREMENT_ID:"G-${f.envSecret.slice(0, 10)}",VITE_FIREBASE_APP_ID:"1:123:web:${f.envSecret}"}`,
    'database URLs without real passwords': `const a="postgres://postgres:postgres@localhost:5432/app";const b="mongodb+srv://<user>:<password>@cluster0.example.mongodb.net";const c="redis://:\${REDIS_PASSWORD}@cache:6379";const d="mysql://root:root@127.0.0.1/test";`,
    'private key header only': `// Paste your key below, it starts with -----BEGIN PRIVATE KEY-----\nconst re=/-----BEGIN (RSA )?PRIVATE KEY-----/;`,
    'hex blobs that start like keys': `const a="sk-${'0123456789abcdef'.repeat(2)}";const b="key-${'f0e1d2c3b4a59687'.repeat(2)}";const c="SK${'89abcdef01234567'.repeat(2)}";`,
    'telegram-like and slack-like text': `const t="Order 12345678:AAA ok";const s="xoxb-not-a-token";const h="https://hooks.slack.com/services/YOUR/WEBHOOK/URL";`,
  };
  for (const [name, text] of Object.entries(samples)) yield { name, text };
}
