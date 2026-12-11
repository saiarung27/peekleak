// Secret detection rules.
//
// Each rule is anchored on a provider-specific format (a fixed prefix, a
// checksum or a structural marker) rather than on entropy alone. That is what
// keeps false positives low on real minified bundles. Rules that cannot be
// anchored are context-gated (they need a nearby keyword).
//
// severity:  critical | high | medium | low | info
//   critical  usable by anyone to spend money, read private data or take over an account
//   high      serious but narrower, or needs one more step
//   medium    risky depending on settings you can't see from outside
//   low/info  public by design, shown so you know what's exposed
//
// confidence: high = checksum/marker verified, medium = prefix + shape only

import { crc32, base62, decodeJwtPayload, b64urlDecode } from './util.js';

const HEX = '[0-9a-fA-F]';

export const RULES = [
  {
    id: 'openai-key',
    title: 'OpenAI API key',
    severity: 'critical',
    re: /\bsk-(?:proj-|svcacct-|admin-|None-)?[A-Za-z0-9_-]{16,200}T3BlbkFJ[A-Za-z0-9_-]{16,200}/g,
    why: 'Anyone can call OpenAI on your account and run up your bill.',
    fix: 'Revoke it at platform.openai.com/api-keys and call OpenAI from a server function instead of the browser.',
  },
  {
    id: 'openai-project-key-unmarked',
    title: 'OpenAI project API key (format match)',
    severity: 'critical',
    confidence: 'medium',
    re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{80,250}(?![A-Za-z0-9_-])/g,
    why: 'Looks like an OpenAI key. Anyone could call OpenAI on your account.',
    fix: 'Revoke it at platform.openai.com/api-keys and move the call to a server function.',
  },
  {
    id: 'anthropic-key',
    title: 'Anthropic API key',
    severity: 'critical',
    re: /\bsk-ant-(?:api\d\d|admin\d\d|oat\d\d)-[A-Za-z0-9_-]{80,120}(?![A-Za-z0-9_-])/g,
    why: 'Anyone can call Claude on your account and run up your bill.',
    fix: 'Revoke it at console.anthropic.com and call the API from a server function.',
  },
  {
    id: 'google-api-key',
    title: 'Google API key',
    severity: 'medium',
    re: /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g,
    validate(m, text, index, _g, { ctxText = text, ctxIndex = index } = {}) {
      const ctx = ctxText.slice(Math.max(0, ctxIndex - 700), ctxIndex + m.length + 700);
      if (/generativelanguage\.googleapis|gemini|generateContent|GoogleGenerativeAI|GoogleGenAI/i.test(ctx)) {
        return {
          severity: 'high',
          title: 'Google API key used to call Gemini from the browser',
          why: 'This key is in the page and the code next to it calls Gemini. Anyone can copy it and run Gemini on your bill. Leaked Gemini keys have run up five-figure bills in days.',
          fix: 'Move Gemini calls to a server function with its own key, and remove the Generative Language API from this key in Google Cloud Console > Credentials.',
        };
      }
      if (/maps\.googleapis|GOOGLE_MAPS|google\.maps|places|MapsApiKey|@vis\.gl\/react-google-maps/i.test(ctx)) {
        return {
          severity: 'low',
          title: 'Google Maps API key (public by design)',
          why: 'Maps keys are meant to be in the page. The risk is the same key also allowing paid APIs like Gemini, or having no website restriction.',
          fix: 'In Google Cloud Console > Credentials, restrict this key to your website and to the Maps APIs only.',
        };
      }
      if (/\bprojectId\b|authDomain|firebaseapp\.com|messagingSenderId/.test(ctx)) {
        return {
          severity: 'low',
          title: 'Firebase API key (public by design)',
          why: 'Firebase keys identify your project and are meant to be public. The risk is other Google APIs (like Gemini) being enabled on the same key.',
          fix: 'In Google Cloud Console > Credentials, restrict this key to the Firebase APIs it needs. A deep check tests whether Gemini answers it.',
        };
      }
      return {};
    },
    why: 'Public by design for Firebase and Maps, but if the Gemini API (or another paid Google API) is enabled on this key, anyone can bill you. Leaked Gemini keys have run up five-figure bills in days.',
    fix: 'In Google Cloud Console > Credentials, restrict this key to only the APIs it needs. Never enable Gemini on a key that ships to browsers.',
  },
  {
    id: 'stripe-secret-key',
    title: 'Stripe (or Clerk) live secret key',
    severity: 'critical',
    re: /\b(?:sk|rk)_live_[0-9a-zA-Z]{20,247}(?![0-9a-zA-Z])/g,
    why: 'Full or restricted access to your live payments account: charges, refunds, customer data.',
    fix: 'Roll the key in the Stripe (or Clerk) dashboard right away. Secret keys belong only on a server.',
  },
  {
    id: 'stripe-test-key',
    title: 'Stripe test secret key',
    severity: 'low',
    re: /\b(?:sk|rk)_test_[0-9a-zA-Z]{20,247}(?![0-9a-zA-Z])/g,
    why: 'Test mode only, so no real money, but it shows secret keys are reaching the browser.',
    fix: 'Move secret keys to the server before you switch to live keys.',
  },
  {
    id: 'supabase-secret-key',
    title: 'Supabase secret key',
    severity: 'critical',
    re: /\bsb_secret_[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
    why: 'Bypasses Row Level Security: anyone can read, change or delete every row in your database.',
    fix: 'Rotate it in Supabase > Project Settings > API Keys. Only the publishable key belongs in the browser.',
  },
  {
    id: 'supabase-jwt',
    title: 'Supabase key',
    // severity decided by validate(): service_role = critical, anon = info
    severity: 'info',
    re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}/g,
    validate(m) {
      const p = decodeJwtPayload(m);
      if (!p) return null;
      const iss = String(p.iss || '');
      if (!/supabase/i.test(iss) && !p.ref) return null;
      if (p.role === 'service_role') {
        return {
          id: 'supabase-service-role',
          title: 'Supabase service_role key',
          severity: 'critical',
          confidence: 'high',
          why: 'This key bypasses Row Level Security: anyone can read, change or delete every row in your database.',
          fix: 'Rotate the JWT secret in Supabase > Project Settings > API right away, and only ever use the anon key in browser code.',
          meta: { ref: p.ref, role: p.role },
        };
      }
      if (p.role === 'anon') {
        return {
          id: 'supabase-anon-key',
          title: 'Supabase anon key (public by design)',
          severity: 'info',
          confidence: 'high',
          why: 'Meant to be public. Your data is only as safe as your Row Level Security policies.',
          fix: 'Make sure every table has RLS on. Run a deep check to test which tables answer this key.',
          meta: { ref: p.ref, role: p.role },
        };
      }
      return null;
    },
  },
  {
    id: 'aws-access-key',
    title: 'AWS access key ID',
    severity: 'high',
    re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?![0-9A-Z])/g,
    why: 'Half of an AWS credential. If the secret key is anywhere in your code too, anyone can use your AWS account.',
    fix: 'Deactivate it in AWS IAM and use a server or a scoped, temporary credential instead.',
    escalateIfNear: { re: /(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])/, within: 400, minEntropy: 4.3, severity: 'critical', note: 'An AWS secret key appears next to it.' },
  },
  {
    id: 'github-token',
    title: 'GitHub token',
    severity: 'critical',
    re: /\bgh[pousr]_[A-Za-z0-9]{36}(?![A-Za-z0-9])/g,
    validate(m) {
      // GitHub tokens end with a 6-char base62 CRC32 of the random part.
      const body = m.slice(4, 34);
      const sum = m.slice(34);
      return { confidence: base62(crc32(body), 6) === sum ? 'high' : 'medium' };
    },
    why: 'Access to GitHub as you: private code, and possibly pushing changes.',
    fix: 'Revoke it at github.com/settings/tokens.',
  },
  {
    id: 'github-fine-grained-token',
    title: 'GitHub fine-grained token',
    severity: 'critical',
    re: /\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}(?![A-Za-z0-9])/g,
    why: 'Access to GitHub as you, within the token\'s scopes.',
    fix: 'Revoke it at github.com/settings/tokens.',
  },
  {
    id: 'groq-key',
    title: 'Groq API key',
    severity: 'critical',
    re: /\bgsk_[A-Za-z0-9]{48,56}(?![A-Za-z0-9])/g,
    why: 'Anyone can use your Groq account.',
    fix: 'Revoke it in the Groq console and call it from a server.',
  },
  {
    id: 'xai-key',
    title: 'xAI (Grok) API key',
    severity: 'critical',
    re: /\bxai-[A-Za-z0-9]{70,90}(?![A-Za-z0-9])/g,
    why: 'Anyone can call Grok on your account.',
    fix: 'Revoke it in the xAI console and call it from a server.',
  },
  {
    id: 'openrouter-key',
    title: 'OpenRouter API key',
    severity: 'critical',
    re: /\bsk-or-v1-[0-9a-f]{64}(?![0-9a-f])/g,
    why: 'Anyone can spend your OpenRouter credits on any model.',
    fix: 'Revoke it at openrouter.ai/keys.',
  },
  {
    id: 'replicate-token',
    title: 'Replicate API token',
    severity: 'critical',
    re: /\br8_[A-Za-z0-9]{37}(?![A-Za-z0-9])/g,
    why: 'Anyone can run models on your Replicate account.',
    fix: 'Revoke it at replicate.com/account/api-tokens.',
  },
  {
    id: 'huggingface-token',
    title: 'Hugging Face token',
    severity: 'high',
    re: /\bhf_[A-Za-z]{34}(?![A-Za-z0-9])/g,
    why: 'Access to your Hugging Face account, private models and paid inference.',
    fix: 'Revoke it at huggingface.co/settings/tokens.',
  },
  {
    id: 'perplexity-key',
    title: 'Perplexity API key',
    severity: 'critical',
    re: /\bpplx-[A-Za-z0-9]{48}(?![A-Za-z0-9])/g,
    why: 'Anyone can spend your Perplexity API credits.',
    fix: 'Revoke it in Perplexity settings.',
  },
  {
    id: 'elevenlabs-key',
    title: 'ElevenLabs API key',
    severity: 'high',
    confidence: 'medium',
    re: /\bsk_[0-9a-f]{48}(?![0-9a-f])/g,
    why: 'Anyone can generate audio on your ElevenLabs account.',
    fix: 'Revoke it in ElevenLabs and call it from a server.',
  },
  {
    id: 'deepseek-key',
    title: 'DeepSeek API key',
    severity: 'critical',
    confidence: 'medium',
    re: /\bsk-[0-9a-f]{32}(?![0-9a-f])/g,
    context: /deepseek/i,
    why: 'Anyone can spend your DeepSeek credits.',
    fix: 'Revoke it in the DeepSeek platform and call it from a server.',
  },
  {
    id: 'pinecone-key',
    title: 'Pinecone API key',
    severity: 'critical',
    re: /\bpcsk_[A-Za-z0-9_]{50,90}(?![A-Za-z0-9_])/g,
    why: 'Read and delete access to your vector database.',
    fix: 'Revoke it in the Pinecone console.',
  },
  {
    id: 'slack-token',
    title: 'Slack token',
    severity: 'critical',
    re: /\bxox[abposr]-[0-9]{6,}-[0-9A-Za-z-]{10,}(?![0-9A-Za-z-])/g,
    why: 'Access to your Slack workspace as the bot or user.',
    fix: 'Revoke it at api.slack.com/apps.',
  },
  {
    id: 'slack-webhook',
    title: 'Slack incoming webhook',
    severity: 'medium',
    re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{20,}/g,
    why: 'Anyone can post messages into your Slack channel (phishing, spam).',
    fix: 'Regenerate the webhook URL and send messages from a server.',
  },
  {
    id: 'discord-webhook',
    title: 'Discord webhook',
    severity: 'medium',
    re: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{15,22}\/[A-Za-z0-9_-]{60,70}/g,
    why: 'Anyone can post into your Discord channel.',
    fix: 'Delete and recreate the webhook in Discord channel settings.',
  },
  {
    id: 'telegram-bot-token',
    title: 'Telegram bot token',
    severity: 'high',
    re: /\b\d{8,10}:AA[0-9A-Za-z_-]{33}(?![0-9A-Za-z_-])/g,
    why: 'Full control of your Telegram bot and its messages.',
    fix: 'Revoke it with @BotFather (/revoke).',
  },
  {
    id: 'sendgrid-key',
    title: 'SendGrid API key',
    severity: 'critical',
    re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/g,
    why: 'Anyone can send email as your domain (phishing that passes SPF/DKIM).',
    fix: 'Delete the key in SendGrid and send email from a server.',
  },
  {
    id: 'resend-key',
    title: 'Resend API key',
    severity: 'critical',
    re: /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}(?![A-Za-z0-9])/g,
    why: 'Anyone can send email as your domain.',
    fix: 'Delete the key in Resend and send email from a server.',
  },
  {
    id: 'mailgun-key',
    title: 'Mailgun API key',
    severity: 'critical',
    re: /\bkey-[0-9a-f]{32}(?![0-9a-f])/g,
    context: /mailgun/i,
    why: 'Anyone can send email as your domain.',
    fix: 'Rotate it in Mailgun.',
  },
  {
    id: 'twilio-api-key',
    title: 'Twilio API key SID',
    severity: 'high',
    confidence: 'medium',
    re: /\bSK[0-9a-f]{32}(?![0-9a-f])/g,
    context: /twilio/i,
    why: 'Part of a Twilio credential; with its secret, anyone can send texts and calls on your bill.',
    fix: 'Delete the key in the Twilio console.',
  },
  {
    id: 'shopify-token',
    title: 'Shopify access token',
    severity: 'critical',
    re: /\bshp(?:at|ss|ca|pa)_[0-9a-fA-F]{32}(?![0-9a-fA-F])/g,
    why: 'Admin access to your Shopify store.',
    fix: 'Uninstall/rotate the app credentials in Shopify admin.',
  },
  {
    id: 'npm-token',
    title: 'npm access token',
    severity: 'critical',
    re: /\bnpm_[A-Za-z0-9]{36}(?![A-Za-z0-9])/g,
    why: 'Anyone can publish packages as you (a supply-chain attack).',
    fix: 'Revoke it at npmjs.com > Access Tokens.',
  },
  {
    id: 'mapbox-secret',
    title: 'Mapbox secret token',
    severity: 'high',
    re: /\bsk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/g,
    why: 'Secret Mapbox tokens can change your account and run up usage.',
    fix: 'Use a public pk. token in the browser and rotate this one.',
  },
  {
    id: 'private-key',
    title: 'Private key',
    severity: 'critical',
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
    validate(m, text, index) {
      // Require a body after the header so docs that just mention the header don't fire.
      const body = text.slice(index + m.length, index + m.length + 200).replace(/\\n|\s/g, '');
      if (!/^[A-Za-z0-9+/=:-]{60,}/.test(body) && !/^Proc-Type/.test(body)) return null;
      if (/ENCRYPTED/.test(m)) return { severity: 'high' };
      return {};
    },
    maskValue: (m, text, index) => text.slice(index, index + m.length + 40),
    why: 'Whoever has this key can impersonate your server or sign as you.',
    fix: 'Generate a new key pair, revoke this one, and keep keys off the web server.',
  },
  {
    id: 'database-url',
    title: 'Database connection string with password',
    severity: 'critical',
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s:"'`/@]{1,64}:[^\s"'`@]{3,128}@[A-Za-z0-9.-]{3,253}(?::\d{2,5})?/g,
    validate(m) {
      const pw = m.replace(/^[^:]+:\/\/[^:]+:/, '').replace(/@.*$/, '');
      const host = m.replace(/^.*@/, '').replace(/:\d+$/, '');
      if (/^(localhost|127\.0\.0\.1|0\.0\.0\.0|host|hostname|db|database|example\.com|postgres|mysql|mongo|redis)$/i.test(host)) return null;
      if (/^(password|pass|passwd|secret|pwd|root|admin|postgres|mysql|test|\$\{?\w+\}?|<.*>|\[.*\]|\*+)$/i.test(pw)) return null;
      return {};
    },
    maskValue: (m) => m.replace(/^([^:]+:\/\/[^:]+:)[^@]+@/, (_a, pre) => `${pre}****@`),
    why: 'Direct access to your database from anywhere, bypassing your app entirely.',
    fix: 'Change the database password now, and only connect to the database from a server.',
  },
  {
    id: 'env-secret-var',
    title: 'Secret-named environment variable shipped to the browser',
    severity: 'medium',
    confidence: 'medium',
    // Vite / Next / CRA / Expo / Astro inline public env vars into the bundle.
    re: /["']?\b((?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|PUBLIC|NUXT_PUBLIC|GATSBY)_[A-Z0-9_]{2,80})["']?\s*:\s*["'`]([^"'`\s]{12,300})["'`]/g,
    group: 2,
    validate(m, text, index, groups) {
      const name = groups[1];
      if (!/(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|PASSWD|TOKEN|API_?KEY|ACCESS_KEY|AUTH_KEY|WEBHOOK)/.test(name)) return null;
      if (/(PUBLISHABLE|PUBLIC_KEY|_PK\b|ANON|SITE_KEY|CLIENT_ID|MEASUREMENT|DSN|_URL$|PROJECT_ID|APP_ID|SENDER_ID)/.test(name)) return null;
      return { meta: { variable: name }, titleSuffix: ` (${name})` };
    },
    minEntropy: 3.2,
    why: 'Anything in a VITE_, NEXT_PUBLIC_ or REACT_APP_ variable is copied into the JavaScript every visitor downloads. The name says this one is meant to be secret.',
    fix: 'Rotate it, drop the public prefix, and use it from a server function instead.',
  },
];

export function ruleById(id) {
  return RULES.find((r) => r.id === id);
}

// Publishable values we recognise only to avoid reporting them as secrets.
export const PUBLIC_KEY_PATTERNS = [
  /\bpk_(?:live|test)_[0-9a-zA-Z]{20,}/, // Stripe / Clerk publishable
  /\bsb_publishable_[A-Za-z0-9_-]{20,}/,
  /\bpk\.eyJ/, // Mapbox public
];

export function isClerkPublishable(s) {
  const m = /^pk_(?:live|test)_([A-Za-z0-9+/=_-]+)$/.exec(s);
  if (!m) return false;
  const d = b64urlDecode(m[1]);
  return !!d && d.endsWith('$');
}

export { HEX };
