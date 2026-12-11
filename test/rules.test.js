import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../src/detect.js';
import { makeFakes } from './helpers/fakes.js';
import { crc32, base62, mask } from '../src/util.js';

const f = makeFakes(11);
const ids = (t) => scanText(t, 't.js').map((x) => x.id);
const one = (t) => scanText(t, 't.js')[0];

const EXPECT = {
  openai: ['openai-key', 'critical'],
  openaiLegacy: ['openai-key', 'critical'],
  anthropic: ['anthropic-key', 'critical'],
  google: ['google-api-key', 'medium'],
  stripeLive: ['stripe-secret-key', 'critical'],
  stripeTest: ['stripe-test-key', 'low'],
  supabaseSecret: ['supabase-secret-key', 'critical'],
  supabaseServiceRole: ['supabase-service-role', 'critical'],
  supabaseAnon: ['supabase-anon-key', 'info'],
  aws: ['aws-access-key', 'high'],
  github: ['github-token', 'critical'],
  githubPat: ['github-fine-grained-token', 'critical'],
  groq: ['groq-key', 'critical'],
  xai: ['xai-key', 'critical'],
  openrouter: ['openrouter-key', 'critical'],
  replicate: ['replicate-token', 'critical'],
  huggingface: ['huggingface-token', 'high'],
  perplexity: ['perplexity-key', 'critical'],
  pinecone: ['pinecone-key', 'critical'],
  slackBot: ['slack-token', 'critical'],
  slackWebhook: ['slack-webhook', 'medium'],
  discordWebhook: ['discord-webhook', 'medium'],
  telegram: ['telegram-bot-token', 'high'],
  sendgrid: ['sendgrid-key', 'critical'],
  resend: ['resend-key', 'critical'],
  shopify: ['shopify-token', 'critical'],
  npm: ['npm-token', 'critical'],
  dbUrl: ['database-url', 'critical'],
  privateKey: ['private-key', 'critical'],
};

for (const [k, [id, sev]] of Object.entries(EXPECT)) {
  test(`detects ${k} as ${id}`, () => {
    for (const seed of [1, 2, 3]) {
      const v = makeFakes(seed)[k];
      const hits = scanText(`var x=${JSON.stringify(v)};`, 't.js');
      assert.equal(hits.length, 1, `${k} seed ${seed}: ${JSON.stringify(hits.map((h) => h.id))}`);
      assert.equal(hits[0].id, id);
      assert.equal(hits[0].severity, sev);
      assert.ok(!hits[0].masked.includes(v), 'masked value must not contain the secret');
    }
  });
}

test('publishable / public values are not reported as secrets', () => {
  assert.deepEqual(ids(`a=${JSON.stringify(f.stripePublishable)}`), []);
  assert.deepEqual(ids(`a=${JSON.stringify(f.otherJwt)}`), []);
  assert.deepEqual(ids(`a="sb_publishable_${'Ab9'.repeat(10)}"`), []);
  assert.deepEqual(ids(`{VITE_STRIPE_PUBLISHABLE_KEY:"${f.envSecret}",VITE_SUPABASE_ANON_KEY:"${f.envSecret}"}`), []);
});

test('docs placeholders are ignored', () => {
  for (const s of [
    'sk-proj-your-api-key-here',
    'AKIAIOSFODNN7EXAMPLE',
    'sk_live_xxxxxxxxxxxxxxxxxxxxxxxxxxxx',
    'postgres://user:password@localhost:5432/db',
    'postgresql://postgres:postgres@db:5432/app',
    'mongodb+srv://<username>:<password>@cluster0.mongodb.net',
    '-----BEGIN RSA PRIVATE KEY-----',
    'ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
    'AIzaSyXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX',
    'sk-ant-api03-...',
    `{VITE_API_KEY:"your_api_key_here_123"}`,
  ]) {
    assert.deepEqual(ids(JSON.stringify(s)), [], s);
  }
});

test('GitHub checksum raises confidence; random tail lowers it', () => {
  assert.equal(one(`"${f.github}"`).confidence, 'high');
  assert.equal(one(`"${f.githubBadSum}"`).confidence, 'medium');
  const body = 'a'.repeat(0) + 'Zq81Lk02Mn93Op74Qr65St56Uv47Wx';
  assert.equal(base62(crc32(body), 6).length, 6);
});

test('AWS access key escalates to critical when a secret key sits next to it', () => {
  const near = one(`aws={accessKeyId:"${f.aws}",secretAccessKey:"${f.awsSecret}"}`);
  assert.equal(near.severity, 'critical');
  assert.equal(one(`aws={accessKeyId:"${f.aws}"}`).severity, 'high');
});

test('context-gated rules need their keyword', () => {
  // built at run time so the repo itself holds no key-shaped literal (scripts/lint.js checks)
  const hex32 = (k) => Array.from({ length: 32 }, (_, i) => ((i * k + 3) % 16).toString(16)).join('');
  const hex = 'sk-' + hex32(7);
  assert.deepEqual(ids(`k="${hex}"`), []);
  assert.deepEqual(ids(`const deepseek="${hex}"`), ['deepseek-key']);
  const mg = 'key-' + hex32(5);
  assert.deepEqual(ids(`k="${mg}"`), []);
  assert.deepEqual(ids(`mailgun("${mg}")`), ['mailgun-key']);
});

test('secret-named env vars are caught, public ones are not', () => {
  const hits = scanText(`{BASE_URL:"/",VITE_ADMIN_TOKEN:"${f.envSecret}",VITE_APP_NAME:"${f.envSecret}",NEXT_PUBLIC_SECRET_KEY:"${f.envSecret}x"}`, 't.js');
  assert.deepEqual(hits.map((h) => h.meta.variable).sort(), ['NEXT_PUBLIC_SECRET_KEY', 'VITE_ADMIN_TOKEN']);
  // low-entropy values are skipped
  assert.deepEqual(ids(`{VITE_API_KEY:"aaaaabbbbbcccccdddd"}`), []);
});

test('provider rule wins over the generic env-var rule for the same value', () => {
  assert.deepEqual(ids(`{VITE_OPENAI_API_KEY:"${f.openai}"}`), ['openai-key']);
});

test('one finding per secret even when repeated', () => {
  const hits = scanText(`a="${f.anthropic}";b="${f.anthropic}";c="${f.anthropic}"`, 't.js');
  assert.equal(hits.length, 1);
});

test('locations point at the right line and column', () => {
  const h = one(`line1\nline2\n  x="${f.stripeLive}"`);
  assert.deepEqual([h.location.line, h.location.col], [3, 6]);
});

test('mask never reveals more than a short prefix and 4 chars', () => {
  for (const v of Object.values(f)) {
    const m = mask(v, 12);
    const visible = m.replace(/ \(\d+ chars\)$/, '').replace('…', '');
    assert.ok(visible.length <= 16, m);
    if (v.length > 20) assert.ok(!m.includes(v.slice(0, 20)), m);
  }
});
