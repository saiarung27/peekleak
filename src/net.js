// Network safety policy: which addresses the scanner may connect to, and
// which proxy (if any) to use.
//
// A scan of a public site must never reach this machine, its local network or
// a cloud metadata endpoint (169.254.169.254), even if the site's DNS points a
// name there half-way through the scan (DNS rebinding). So every connection
// goes through `guardedLookup`, which resolves the name, rejects it if *any*
// address is non-public, and hands the vetted address to the socket, so the
// address checked is the address used. Private targets are allowed only when
// the user typed one (localhost, an IP literal, *.local, *.internal, ...) or
// passed --allow-private.

import dns from 'node:dns';
import net from 'node:net';

const BLOCKED_V4 = [
  ['0.0.0.0', 8], // "this network"
  ['10.0.0.0', 8], // private
  ['100.64.0.0', 10], // carrier-grade NAT
  ['127.0.0.0', 8], // loopback
  ['169.254.0.0', 16], // link-local, cloud metadata
  ['172.16.0.0', 12], // private
  ['192.0.0.0', 24], // IETF protocol assignments
  ['192.0.2.0', 24], // documentation
  ['192.88.99.0', 24], // 6to4 relay anycast (deprecated)
  ['192.168.0.0', 16], // private
  ['198.18.0.0', 15], // benchmarking
  ['198.51.100.0', 24], // documentation
  ['203.0.113.0', 24], // documentation
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved, broadcast
];
const BLOCKED_V6 = [
  ['::', 128], // unspecified
  ['::1', 128], // loopback
  ['::', 96], // IPv4-compatible (deprecated)
  ['100::', 64], // discard
  ['2001:db8::', 32], // documentation
  ['fc00::', 7], // unique local
  ['fe80::', 10], // link-local
  ['fec0::', 10], // site-local (deprecated)
  ['ff00::', 8], // multicast
];

const blockList = new net.BlockList();
for (const [a, p] of BLOCKED_V4) blockList.addSubnet(a, p, 'ipv4');
for (const [a, p] of BLOCKED_V6) blockList.addSubnet(a, p, 'ipv6');

/** Expand an IPv6 address to eight 16-bit numbers, or null. */
function v6Groups(addr) {
  let s = addr.replace(/^\[|\]$/g, '').replace(/%.*$/, '').toLowerCase();
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (v4) {
    if (!net.isIPv4(v4[1])) return null;
    const o = v4[1].split('.').map(Number);
    s = s.slice(0, -v4[1].length) + `${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  const parts = [...head, ...Array(Math.max(fill, 0)).fill('0'), ...tail];
  if (parts.length !== 8 || parts.some((p) => !/^[0-9a-f]{1,4}$/.test(p))) return null;
  return parts.map((p) => parseInt(p, 16));
}

const v4FromGroups = (hi, lo) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;

/**
 * True if an IP address is not a public, globally routable unicast address.
 * IPv6 forms that embed an IPv4 address (mapped ::ffff:a.b.c.d, NAT64
 * 64:ff9b::/96, 6to4 2002::/16) are judged by the IPv4 address inside.
 */
export function isPrivateAddress(address) {
  const a = String(address).replace(/^\[|\]$/g, '');
  if (net.isIPv4(a)) return blockList.check(a, 'ipv4');
  if (!net.isIPv6(a.replace(/%.*$/, ''))) return true; // not an IP at all: refuse
  const g = v6Groups(a);
  if (!g) return true;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return isPrivateAddress(v4FromGroups(g[6], g[7])); // ::ffff:a.b.c.d
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return isPrivateAddress(v4FromGroups(g[6], g[7])); // NAT64
  if (g[0] === 0x2002) return isPrivateAddress(v4FromGroups(g[1], g[2])); // 6to4
  return blockList.check(g.map((x) => x.toString(16)).join(':'), 'ipv6');
}

/** Host names a user means as "a machine on my own network" when they type them. */
export function isLocalHostname(hostname) {
  const h = String(hostname).replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  if (net.isIP(h)) return isPrivateAddress(h);
  if (h === 'localhost' || h.endsWith('.localhost')) return true;
  if (!h.includes('.')) return true; // single-label intranet name
  return /\.(local|internal|lan|home\.arpa|intranet|corp)$/.test(h);
}

export class BlockedAddressError extends Error {
  constructor(host, address) {
    super(`${host} resolves to a private or reserved address (${address}); refusing to connect. If this is your own internal site, run again with --allow-private.`);
    this.code = 'EBLOCKED';
  }
}

/**
 * A dns.lookup-compatible function that refuses names resolving to any
 * non-public address unless allowPrivate is set. `resolver` is injectable for tests.
 */
export function guardedLookup({ allowPrivate = false, resolver = dns.lookup } = {}) {
  return function lookup(hostname, options, cb) {
    if (typeof options === 'function') {
      cb = options;
      options = {};
    } else if (typeof options === 'number') options = { family: options };
    options = options || {};
    resolver(hostname, { ...options, all: true }, (err, addrs) => {
      if (err) return cb(err);
      const list = (Array.isArray(addrs) ? addrs : [{ address: addrs, family: net.isIPv6(addrs) ? 6 : 4 }]).filter((a) => a && a.address);
      if (!list.length) {
        const e = new Error(`no address for ${hostname}`);
        e.code = 'ENOTFOUND';
        return cb(e);
      }
      if (!allowPrivate) {
        const bad = list.find((a) => isPrivateAddress(a.address));
        if (bad) return cb(new BlockedAddressError(hostname, bad.address));
      }
      if (options.all) cb(null, list);
      else cb(null, list[0].address, list[0].family);
    });
  };
}

/**
 * Proxy for a URL from the standard environment variables (HTTPS_PROXY,
 * HTTP_PROXY, NO_PROXY, either case), the way curl and npm read them.
 * Returns a URL object or null.
 */
export function proxyFor(targetUrl, env = process.env) {
  const u = new URL(targetUrl);
  const pick = (...names) => {
    for (const n of names) if (env[n]) return env[n];
    return '';
  };
  const raw = u.protocol === 'https:' ? pick('https_proxy', 'HTTPS_PROXY') : pick('http_proxy', 'HTTP_PROXY');
  if (!raw) return null;
  if (bypassProxy(u, pick('no_proxy', 'NO_PROXY'))) return null;
  try {
    const p = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${raw}`);
    return /^https?:$/.test(p.protocol) ? p : null;
  } catch {
    return null;
  }
}

function bypassProxy(u, noProxy) {
  if (!noProxy) return false;
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const port = u.port || (u.protocol === 'https:' ? '443' : '80');
  for (let entry of noProxy.split(/[\s,]+/)) {
    entry = entry.trim().toLowerCase();
    if (!entry) continue;
    if (entry === '*') return true;
    const cidr = /^([0-9a-f:.]+)\/(\d{1,3})$/.exec(entry);
    if (cidr) {
      const type = net.isIPv4(cidr[1]) ? 'ipv4' : net.isIPv6(cidr[1]) ? 'ipv6' : null;
      if (type && net.isIP(host)) {
        const bl = new net.BlockList();
        try {
          bl.addSubnet(cidr[1], Number(cidr[2]), type);
          if (bl.check(host, net.isIPv4(host) ? 'ipv4' : 'ipv6')) return true;
        } catch {
          /* malformed entry */
        }
      }
      continue;
    }
    let [h, p] = entry.startsWith('[') ? [entry.slice(1, entry.indexOf(']')), entry.split(']:')[1]] : entry.split(':');
    if (p && p !== port) continue;
    h = h.replace(/^\*?\./, '.');
    if (h.startsWith('.') ? host.endsWith(h) || host === h.slice(1) : host === h || host.endsWith('.' + h)) return true;
  }
  return false;
}
