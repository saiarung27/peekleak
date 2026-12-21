// Find and start a local Chrome/Chromium/Edge and talk to it over the
// DevTools protocol through a pipe (--remote-debugging-pipe). A pipe opens no
// TCP port, so no other process or web page can attach to the browser, and it
// needs no WebSocket library: messages are NUL-terminated JSON.

import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, delimiter } from 'node:path';

const NAMES = ['google-chrome-stable', 'google-chrome', 'chromium', 'chromium-browser', 'chrome', 'microsoft-edge', 'microsoft-edge-stable', 'brave-browser'];

function onPath(name, env) {
  for (const dir of String(env.PATH || '').split(delimiter)) {
    if (!dir) continue;
    for (const ext of process.platform === 'win32' ? ['.exe', ''] : ['']) {
      const p = join(dir, name + ext);
      if (existsSync(p)) return p;
    }
  }
  return null;
}

/** Path to a Chromium-based browser, or null. PEEKLEAK_CHROME wins. */
export function findChrome(env = process.env) {
  if (env.PEEKLEAK_CHROME) return existsSync(env.PEEKLEAK_CHROME) ? env.PEEKLEAK_CHROME : null;
  if (process.platform === 'darwin') {
    for (const p of [
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Chromium.app/Contents/MacOS/Chromium',
      '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
      '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
    ])
      if (existsSync(p)) return p;
  }
  if (process.platform === 'win32') {
    const roots = [env.PROGRAMFILES, env['PROGRAMFILES(X86)'], env.LOCALAPPDATA].filter(Boolean);
    for (const r of roots)
      for (const rel of ['Google\\Chrome\\Application\\chrome.exe', 'Chromium\\Application\\chrome.exe', 'Microsoft\\Edge\\Application\\msedge.exe']) {
        const p = join(r, rel);
        if (existsSync(p)) return p;
      }
  }
  for (const n of NAMES) {
    const p = onPath(n, env);
    if (p) return p;
  }
  return null;
}

/** Chrome flags. Exported for tests: the network-isolation flags are a security property. */
export function chromeArgs({ userDataDir, proxyPort }) {
  const args = [
    '--headless=new',
    '--remote-debugging-pipe',
    `--user-data-dir=${userDataDir}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--disable-background-networking',
    '--disable-component-update',
    '--disable-sync',
    '--disable-default-apps',
    '--disable-domain-reliability',
    '--metrics-recording-only',
    '--mute-audio',
    '--disable-gpu',
    '--hide-scrollbars',
    '--disable-quic',
    // Network isolation: every connection goes through peekleak's egress proxy,
    // loopback included, and the browser resolves no names itself.
    `--proxy-server=http://127.0.0.1:${proxyPort}`,
    '--proxy-bypass-list=<-loopback>',
    '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--disable-features=DnsOverHttps,MediaRouter,OptimizationHints,Translate,InterestFeedContentSuggestions,AutofillServerCommunication',
    'about:blank',
  ];
  // Chrome refuses to start as root with its sandbox on (containers, some CI).
  if (typeof process.getuid === 'function' && process.getuid() === 0) args.splice(1, 0, '--no-sandbox');
  return args;
}

export class CdpError extends Error {}

/**
 * Launch Chrome and return a client:
 *   { send(method, params, sessionId), on(event, fn), close(), version, path }
 */
export async function launchChrome({ path, proxyPort, startTimeoutMs = 20000 } = {}) {
  const exe = path || findChrome();
  if (!exe) throw new CdpError('no Chrome, Chromium or Edge found (set PEEKLEAK_CHROME to its path)');
  const userDataDir = mkdtempSync(join(tmpdir(), 'peekleak-chrome-'));
  const child = spawn(exe, chromeArgs({ userDataDir, proxyPort }), { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'], windowsHide: true });
  let stderr = '';
  child.stderr.on('data', (d) => {
    if (stderr.length < 8000) stderr += d;
  });
  const toChrome = child.stdio[3];
  const fromChrome = child.stdio[4];
  toChrome.on('error', () => {});
  fromChrome.on('error', () => {});

  let nextId = 1;
  const pending = new Map();
  const listeners = new Map();
  let closed = false;
  let buf = '';
  fromChrome.setEncoding('utf8');
  fromChrome.on('data', (chunk) => {
    buf += chunk;
    let i;
    while ((i = buf.indexOf('\0')) >= 0) {
      const raw = buf.slice(0, i);
      buf = buf.slice(i + 1);
      let msg;
      try {
        msg = JSON.parse(raw);
      } catch {
        continue;
      }
      if (msg.id && pending.has(msg.id)) {
        const p = pending.get(msg.id);
        pending.delete(msg.id);
        clearTimeout(p.timer);
        if (msg.error) p.reject(new CdpError(`${p.method}: ${msg.error.message}`));
        else p.resolve(msg.result || {});
      } else if (msg.method) {
        for (const fn of listeners.get(msg.method) || []) {
          try {
            fn(msg.params || {}, msg.sessionId);
          } catch {
            /* a listener bug must not kill the pipe */
          }
        }
      }
    }
  });
  const exited = new Promise((resolve) => child.once('exit', resolve));
  child.once('error', (e) => {
    stderr += String(e);
  });
  exited.then(() => {
    closed = true;
    for (const p of pending.values()) {
      clearTimeout(p.timer);
      p.reject(new CdpError(`browser exited${stderr ? `: ${stderr.trim().split('\n').slice(-2).join(' ')}` : ''}`));
    }
    pending.clear();
  });

  const send = (method, params = {}, sessionId, timeoutMs = 30000) => {
    if (closed) return Promise.reject(new CdpError('browser is closed'));
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new CdpError(`${method}: timed out`));
      }, timeoutMs);
      pending.set(id, { resolve, reject, method, timer });
      toChrome.write(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }) + '\0');
    });
  };
  const on = (event, fn) => {
    if (!listeners.has(event)) listeners.set(event, []);
    listeners.get(event).push(fn);
  };
  const close = async () => {
    if (!closed) {
      try {
        await send('Browser.close', {}, undefined, 3000);
      } catch {
        /* fall through to kill */
      }
      const t = setTimeout(() => child.kill('SIGKILL'), 3000);
      await exited;
      clearTimeout(t);
    }
    try {
      rmSync(userDataDir, { recursive: true, force: true, maxRetries: 3 });
    } catch {
      /* temp dir cleanup is best effort (Windows may hold files briefly) */
    }
  };

  let version;
  try {
    version = await send('Browser.getVersion', {}, undefined, startTimeoutMs);
  } catch (e) {
    await close();
    throw new CdpError(`could not start ${exe}: ${e.message}`);
  }
  return { send, on, close, version: version.product, path: exe };
}
