// Well-known files that should never be public. Every probe is a single GET
// (capped at 64 KB) and every hit must pass a content check, because most
// modern hosts answer *any* path with the app's index.html ("soft 404").

import { createHash, randomBytes } from 'node:crypto';
import { get } from './http.js';
import { scanText } from './detect.js';

const isHtml = (t) => /^\s*(<!doctype|<html|<head|<body|<\?xml|<script|<div|<!--)/i.test(t);

function envVars(text) {
  if (isHtml(text)) return null;
  const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
  if (!lines.length) return null;
  const vars = [];
  let good = 0;
  for (const l of lines) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=/.exec(l);
    if (m) {
      good++;
      vars.push(m[1]);
    }
  }
  return good / lines.length >= 0.6 ? vars : null;
}

export const PROBES = [
  ...['/.env', '/.env.local', '/.env.production', '/.env.production.local', '/.env.development', '/.env.prod', '/.env.backup', '/.env.bak', '/.env.old', '/.env.save'].map((path) => ({
    path,
    id: 'exposed-env',
    check(res) {
      const vars = envVars(res.text);
      if (!vars) return null;
      return {
        title: `Environment file is public (${path})`,
        severity: 'high',
        detail: `${vars.length} variable${vars.length === 1 ? '' : 's'}: ${vars.slice(0, 12).join(', ')}${vars.length > 12 ? ', …' : ''}`,
        why: 'Env files hold the secrets your server uses. Anyone can download this one.',
        fix: 'Delete it from your public/static folder or deploy output, then rotate every secret it contains.',
        scanBody: true,
      };
    },
  })),
  {
    path: '/.git/HEAD',
    id: 'exposed-git',
    check(res) {
      if (!/^(ref: refs\/[\w./-]+|[0-9a-f]{40})\s*$/.test(res.text.trim())) return null;
      return {
        title: 'Git repository is public (/.git)',
        severity: 'high',
        detail: 'Tools like git-dumper can rebuild your full source code and commit history from this.',
        why: 'Old commits often still contain secrets you thought you deleted.',
        fix: 'Block /.git on your host (or stop deploying the repo folder itself), then review history for secrets.',
      };
    },
  },
  {
    path: '/.git/config',
    id: 'exposed-git-config',
    check(res) {
      if (isHtml(res.text) || !/^\s*\[core\]/m.test(res.text)) return null;
      const cred = /url\s*=\s*https?:\/\/[^\s/@:]+:[^\s/@]+@/i.test(res.text) || /url\s*=\s*https?:\/\/[^\s/@:]{20,}@/i.test(res.text);
      return {
        title: 'Git config is public (/.git/config)',
        severity: cred ? 'critical' : 'high',
        detail: cred ? 'The remote URL contains a username and token.' : 'Confirms the .git folder is downloadable.',
        why: cred ? 'The token in the remote URL gives access to your code host.' : 'Your full source and history can be rebuilt from /.git.',
        fix: 'Block /.git on your host. Revoke any token in the remote URL.',
        scanBody: true,
      };
    },
  },
  {
    path: '/.DS_Store',
    id: 'exposed-ds-store',
    check(res) {
      if (res.body.length < 8 || res.body.readUInt32BE(0) !== 1 || res.body.toString('latin1', 4, 8) !== 'Bud1') return null;
      return {
        title: 'macOS folder index is public (/.DS_Store)',
        severity: 'low',
        detail: 'Lists file names in your deployed folder, which can point attackers to hidden files.',
        why: 'Reveals file and folder names you may not have linked anywhere.',
        fix: 'Delete .DS_Store files before deploying and add them to .gitignore.',
      };
    },
  },
  ...['/backup.zip', '/site.zip', '/www.zip', '/dist.zip', '/build.zip', '/source.zip', '/backup.tar.gz', '/site.tar.gz'].map((path) => ({
    path,
    id: 'exposed-archive',
    check(res) {
      const b = res.body;
      const zip = b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04;
      const gz = b.length >= 3 && b[0] === 0x1f && b[1] === 0x8b && b[2] === 0x08;
      if (!zip && !gz) return null;
      return {
        title: `Backup archive is public (${path})`,
        severity: 'high',
        detail: 'A downloadable archive, likely of your site or source code.',
        why: 'Archives usually contain config files and secrets.',
        fix: 'Remove it from the web root.',
      };
    },
  })),
  ...['/backup.sql', '/dump.sql', '/db.sql', '/database.sql', '/data.sql'].map((path) => ({
    path,
    id: 'exposed-sql-dump',
    check(res) {
      if (isHtml(res.text)) return null;
      if (!/(CREATE TABLE|INSERT INTO|PostgreSQL database dump|MySQL dump|MariaDB dump)/i.test(res.text.slice(0, 65536))) return null;
      return {
        title: `Database dump is public (${path})`,
        severity: 'critical',
        detail: 'A SQL dump anyone can download.',
        why: 'This is your users\' data, in full.',
        fix: 'Delete it from the web root now and treat the data as leaked.',
      };
    },
  })),
  {
    path: '/.npmrc',
    id: 'exposed-npmrc',
    check(res) {
      if (isHtml(res.text) || !/(_authToken|registry\s*=|_auth\s*=)/.test(res.text)) return null;
      const token = /_auth(Token)?\s*=\s*\S{8,}/.test(res.text);
      return {
        title: 'npm config is public (/.npmrc)',
        severity: token ? 'critical' : 'low',
        detail: token ? 'Contains an npm auth token.' : 'Registry settings only.',
        why: token ? 'An npm token lets anyone publish packages as you.' : 'Shows your build setup.',
        fix: 'Remove it from the deploy output and revoke the token.',
        scanBody: true,
      };
    },
  },
  {
    path: '/.aws/credentials',
    id: 'exposed-aws-credentials',
    check(res) {
      if (isHtml(res.text) || !/aws_secret_access_key/i.test(res.text)) return null;
      return {
        title: 'AWS credentials file is public',
        severity: 'critical',
        detail: 'Contains an AWS secret access key.',
        why: 'Full use of your AWS account.',
        fix: 'Deactivate the keys in IAM now and remove the file.',
      };
    },
  },
  {
    path: '/.docker/config.json',
    id: 'exposed-docker-config',
    check(res) {
      try {
        const j = JSON.parse(res.text);
        if (!j || typeof j.auths !== 'object') return null;
        return { title: 'Docker credentials file is public', severity: 'critical', detail: `Registries: ${Object.keys(j.auths).slice(0, 5).join(', ')}`, why: 'Lets anyone push or pull your private images.', fix: 'Remove it and rotate the registry passwords.' };
      } catch {
        return null;
      }
    },
  },
  ...['/.vscode/sftp.json', '/sftp-config.json'].map((path) => ({
    path,
    id: 'exposed-sftp-config',
    check(res) {
      if (isHtml(res.text) || !/"(password|host)"\s*:/.test(res.text) || !/"host"/.test(res.text)) return null;
      return { title: `SFTP deploy config is public (${path})`, severity: /"password"\s*:\s*"[^"]+"/.test(res.text) ? 'critical' : 'high', detail: 'Server address and possibly a password.', why: 'Gives direct access to your server.', fix: 'Remove it and change the server password.' };
    },
  })),
  ...['/wp-config.php.bak', '/wp-config.php~', '/wp-config.old', '/config.php.bak'].map((path) => ({
    path,
    id: 'exposed-php-config-backup',
    check(res) {
      if (!/(DB_PASSWORD|define\s*\(\s*['"]DB_|\$db_?pass)/i.test(res.text) || !/<\?php/.test(res.text)) return null;
      return { title: `Config backup is public (${path})`, severity: 'critical', detail: 'PHP config with database credentials, served as plain text.', why: 'Database credentials in the clear.', fix: 'Delete the backup and change the database password.', scanBody: true };
    },
  })),
  ...['/openapi.json', '/swagger.json', '/api-docs', '/v3/api-docs', '/api/openapi.json'].map((path) => ({
    path,
    id: 'public-api-spec',
    check(res) {
      try {
        const j = JSON.parse(res.text);
        if (!j || !(j.openapi || j.swagger) || !j.paths) return null;
        return { title: `API description is public (${path})`, severity: 'info', detail: `${Object.keys(j.paths).length} API routes listed.`, why: 'Fine if intended; it gives attackers a map of every endpoint to try.', fix: 'Hide it in production if it is not meant to be public.' };
      } catch {
        return null;
      }
    },
  })),
];

const digest = (buf) => createHash('sha256').update(buf).digest('hex');

/** Probe well-known paths. Returns findings plus any secrets found in exposed files. */
export async function probe(siteUrl, { budget, concurrency = 4 } = {}) {
  const origin = new URL(siteUrl).origin;
  const nonce = randomBytes(6).toString('hex');
  const baselines = await Promise.all(
    [`/${nonce}-does-not-exist`, `/.${nonce}`, `/${nonce}.zip`].map((p) => get(origin + p, { budget, maxBytes: 65536, headers: { range: 'bytes=0-65535' } })),
  );
  const baseHashes = new Set(baselines.filter((b) => b.body?.length).map((b) => digest(b.body)));
  const findings = [];
  const queue = [...PROBES];
  const worker = async () => {
    while (queue.length && budget.canRequest()) {
      const p = queue.shift();
      const res = await get(origin + p.path, { budget, maxBytes: 65536, headers: { range: 'bytes=0-65535' } });
      if (!(res.status === 200 || res.status === 206) || !res.body?.length) continue;
      if (baseHashes.has(digest(res.body))) continue; // soft 404
      let hit;
      try {
        hit = p.check(res);
      } catch {
        hit = null;
      }
      if (!hit) continue;
      const url = origin + p.path;
      const f = { id: p.id, kind: 'exposed-file', confidence: 'high', location: { source: url }, ...hit };
      if (hit.scanBody) {
        const secrets = scanText(res.text, url, { kind: 'exposed-file' }).filter((s) => s.severity !== 'info');
        if (secrets.length && f.severity !== 'critical') {
          f.severity = 'critical';
          f.detail += `. Contains ${secrets.length} recognised secret${secrets.length > 1 ? 's' : ''}.`;
        }
        f.secrets = secrets;
      }
      delete f.scanBody;
      findings.push(f);
    }
  };
  await Promise.all(Array.from({ length: concurrency }, worker));
  return findings;
}
