// Local web UI. Binds to 127.0.0.1 only, requires a random per-run token,
// and rejects foreign Host/Origin headers (blocks DNS rebinding and other
// websites driving your local scanner).

import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { scan } from './scan.js';
import { NAME, VERSION } from './name.js';
import { applyTriage } from './triage.js';

const PAGE = () => readFileSync(fileURLToPath(new URL('./ui.html', import.meta.url)), 'utf8').replaceAll('{{NAME}}', NAME).replaceAll('{{VERSION}}', VERSION);

export function createApp({ token = randomBytes(16).toString('hex'), scanFn = scan } = {}) {
  let allowedHosts = new Set();
  const server = createServer(async (req, res) => {
    const host = req.headers.host || '';
    const sec = { 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY', 'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'" };
    if (!allowedHosts.has(host)) {
      res.writeHead(421, sec).end('wrong host');
      return;
    }
    const url = new URL(req.url, `http://${host}`);
    if (req.method === 'GET' && url.pathname === '/') {
      if (url.searchParams.get('t') !== token) {
        res.writeHead(403, { ...sec, 'content-type': 'text/plain' }).end(`Open the link printed in your terminal (it has a one-time token).`);
        return;
      }
      res.writeHead(200, { ...sec, 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' }).end(PAGE());
      return;
    }
    if (req.method === 'POST' && url.pathname === '/api/scan') {
      const origin = req.headers.origin;
      if (req.headers['x-token'] !== token || (origin && origin !== `http://${host}`)) {
        res.writeHead(403, sec).end('forbidden');
        return;
      }
      let body = '';
      for await (const chunk of req) {
        body += chunk;
        if (body.length > 10_000) {
          res.writeHead(413, sec).end();
          return;
        }
      }
      let input;
      try {
        input = JSON.parse(body);
      } catch {
        res.writeHead(400, sec).end('bad json');
        return;
      }
      try {
        const report = await scanFn(String(input.url || ''), { deep: !!input.deep, browser: process.env.PEEKLEAK_BROWSER === 'off' ? false : 'auto' });
        if (report?.findings) applyTriage(report);
        res.writeHead(200, { ...sec, 'content-type': 'application/json' }).end(JSON.stringify(report));
      } catch (e) {
        res.writeHead(400, { ...sec, 'content-type': 'application/json' }).end(JSON.stringify({ error: e.message }));
      }
      return;
    }
    res.writeHead(404, sec).end();
  });
  return {
    server,
    token,
    listen(port = 0) {
      return new Promise((resolve) => {
        server.listen(port, '127.0.0.1', () => {
          const p = server.address().port;
          allowedHosts = new Set([`127.0.0.1:${p}`, `localhost:${p}`]);
          resolve(p);
        });
      });
    },
  };
}

export async function serve({ port = 7878, stdout = process.stdout } = {}) {
  const app = createApp();
  const p = await app.listen(port);
  stdout.write(`${NAME} is running at http://127.0.0.1:${p}/?t=${app.token}\nOnly this computer can open it. Press Ctrl+C to stop.\n`);
  await new Promise(() => {});
}
