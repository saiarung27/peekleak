// Format-valid FAKE credentials, generated at run time from a seeded PRNG.
// Nothing here is a real key. Building them at run time (instead of storing
// literals) keeps this repo from tripping other secret scanners.
import { crc32, base62 } from '../../src/util.js';

export function rng(seed = 42) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const UPPER_NUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const HEXL = '0123456789abcdef';
const URLSAFE = ALNUM + '-_';

export function makeFakes(seed = 1) {
  const r = rng(seed);
  const pick = (set, n) => {
    let s = '';
    for (let i = 0; i < n; i++) s += set[Math.floor(r() * set.length)];
    // avoid tripping the placeholder filter by accident (runs of 6)
    return s.replace(/(.)\1{4,}/g, (m) => m[0] + 'Q7' + m.slice(3));
  };
  const b64url = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const jwt = (payload) => `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url(payload)}.${pick(URLSAFE, 43)}`;
  const ghBody = pick(ALNUM, 30);
  const ref = pick('abcdefghijklmnopqrstuvwxyz', 20);
  const mark = ['T3Bl', 'bkFJ'].join('');
  return {
    openai: ['sk', 'proj', pick(URLSAFE, 74)].join('-') + mark + pick(URLSAFE, 74),
    openaiLegacy: 'sk-' + pick(ALNUM, 20) + mark + pick(ALNUM, 20),
    anthropic: ['sk', 'ant', 'api03', pick(URLSAFE, 93)].join('-') + 'AA',
    google: 'AI' + 'za' + pick(URLSAFE, 35),
    stripeLive: ['sk', 'live', pick(ALNUM, 99)].join('_'),
    stripeTest: ['sk', 'test', pick(ALNUM, 99)].join('_'),
    stripePublishable: ['pk', 'live', pick(ALNUM, 99)].join('_'),
    supabaseSecret: ['sb', 'secret', pick(URLSAFE, 32)].join('_'),
    supabaseRef: ref,
    supabaseAnon: jwt({ iss: 'supabase', ref, role: 'anon', iat: 1700000000, exp: 2000000000 }),
    supabaseServiceRole: jwt({ iss: 'supabase', ref, role: 'service_role', iat: 1700000000, exp: 2000000000 }),
    otherJwt: jwt({ sub: '123', name: 'someone', iat: 1700000000 }),
    aws: 'AK' + 'IA' + pick(UPPER_NUM, 16),
    awsSecret: pick(ALNUM + '+/', 40),
    github: 'gh' + 'p_' + ghBody + base62(crc32(ghBody), 6),
    githubBadSum: 'gh' + 'p_' + pick(ALNUM, 36),
    githubPat: 'github' + '_pat_' + pick(ALNUM, 22) + '_' + pick(ALNUM, 59),
    groq: 'gs' + 'k_' + pick(ALNUM, 52),
    xai: 'xa' + 'i-' + pick(ALNUM, 80),
    openrouter: 'sk-or-' + 'v1-' + pick(HEXL, 64),
    replicate: 'r8' + '_' + pick(ALNUM, 37),
    huggingface: 'hf' + '_' + pick('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz', 34),
    perplexity: 'pp' + 'lx-' + pick(ALNUM, 48),
    pinecone: 'pc' + 'sk_' + pick(ALNUM + '_', 70),
    slackBot: 'xo' + 'xb-' + pick('0123456789', 12) + '-' + pick('0123456789', 13) + '-' + pick(ALNUM, 24),
    slackWebhook: 'https://hooks.slack.com/services/T' + pick(UPPER_NUM, 8) + '/B' + pick(UPPER_NUM, 10) + '/' + pick(ALNUM, 24),
    discordWebhook: 'https://discord.com/api/webhooks/' + pick('0123456789', 18) + '/' + pick(URLSAFE, 68),
    telegram: pick('123456789', 1) + pick('0123456789', 9) + ':AA' + pick(URLSAFE, 33),
    sendgrid: 'S' + 'G.' + pick(URLSAFE, 22) + '.' + pick(URLSAFE, 43),
    resend: 're' + '_' + pick(ALNUM, 8) + '_' + pick(ALNUM, 24),
    shopify: 'shp' + 'at_' + pick(HEXL, 32),
    npm: 'np' + 'm_' + pick(ALNUM, 36),
    dbUrl: 'postgres' + 'ql://app_user:' + pick(ALNUM, 24) + '@db.' + ref + '.supabase.co:5432/postgres',
    privateKey: '-----BEGIN ' + 'RSA PRIVATE KEY-----\n' + pick(ALNUM + '+/', 64) + '\n' + pick(ALNUM + '+/', 64) + '\n-----END RSA PRIVATE KEY-----',
    envSecret: pick(ALNUM, 32),
    firebaseApiKey: 'AI' + 'za' + pick(URLSAFE, 35),
  };
}
