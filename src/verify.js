// Ownership proof. Deep checks query your backend with the keys your site
// ships, so they only run once you show you control the site: put a token in
// a file on the site, or in a DNS TXT record.

import { randomBytes } from 'node:crypto';
import { promises as dns } from 'node:dns';
import { mkdirSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { NAME, VERIFY_FILE, VERIFY_DNS_PREFIX } from './name.js';
import { get } from './http.js';

export function configDir() {
  if (process.env.PEEKLEAK_HOME) return process.env.PEEKLEAK_HOME;
  if (process.platform === 'win32' && process.env.APPDATA) return join(process.env.APPDATA, NAME);
  return join(process.env.XDG_CONFIG_HOME || join(homedir(), '.config'), NAME);
}

function tokensPath() {
  return join(configDir(), 'owner-tokens.json');
}

function load() {
  try {
    return JSON.parse(readFileSync(tokensPath(), 'utf8'));
  } catch {
    return {};
  }
}

/** The token is per site (origin) and kept on this machine. */
export function tokenFor(siteUrl, { create = true } = {}) {
  const origin = new URL(siteUrl).origin;
  const all = load();
  if (!all[origin] && create) {
    all[origin] = randomBytes(18).toString('base64url');
    mkdirSync(configDir(), { recursive: true });
    writeFileSync(tokensPath(), JSON.stringify(all, null, 2));
    try {
      chmodSync(tokensPath(), 0o600);
    } catch {
      /* windows */
    }
  }
  return all[origin] || null;
}

function isIpOrLocal(host) {
  return /^(localhost|.*\.localhost|\d+\.\d+\.\d+\.\d+|\[.*\])$/i.test(host);
}

export function expectedValue(token) {
  return `${NAME}-verify=${token}`;
}

export function instructions(siteUrl) {
  const u = new URL(siteUrl);
  const value = expectedValue(tokenFor(siteUrl));
  return {
    value,
    file: { url: `${u.origin}${VERIFY_FILE}`, content: value },
    // DNS proof can't exist for an IP address or localhost.
    dns: isIpOrLocal(u.hostname) ? null : { name: `${VERIFY_DNS_PREFIX}.${u.hostname}`, type: 'TXT', content: value },
  };
}

/** Check both methods. Fresh every time: a deep scan never trusts a cached result. */
export async function checkOwnership(siteUrl, { budget, resolveTxt = dns.resolveTxt } = {}) {
  const token = tokenFor(siteUrl, { create: false });
  if (!token) return { verified: false, reason: 'no token yet' };
  const want = expectedValue(token);
  const u = new URL(siteUrl);
  // File method: exact origin, no redirects followed.
  const res = await get(`${u.origin}${VERIFY_FILE}`, { budget, maxBytes: 4096 });
  if (res.ok && res.text.split(/\r?\n/).map((l) => l.trim()).includes(want)) {
    return { verified: true, method: 'file', where: `${u.origin}${VERIFY_FILE}` };
  }
  // DNS method
  if (!isIpOrLocal(u.hostname)) {
    try {
      const recs = await resolveTxt(`${VERIFY_DNS_PREFIX}.${u.hostname}`);
      if (recs.some((r) => r.join('').trim() === want)) return { verified: true, method: 'dns', where: `${VERIFY_DNS_PREFIX}.${u.hostname}` };
    } catch {
      /* not found */
    }
  }
  return { verified: false, reason: 'token not found in the file or DNS record' };
}
