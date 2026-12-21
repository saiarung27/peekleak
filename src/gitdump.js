// Rebuild an exposed .git folder in memory (owner-only deep check) and scan
// what it contains: the files of the current commit, earlier versions of them,
// and commit messages. Secrets that were "deleted" in a later commit are still
// in history, and an exposed .git hands all of it out.
//
// Read-only GET requests with the same budget as everything else. Supports
// loose objects and pack files (with offset and reference deltas). Nothing is
// written to disk unless the user asks for --save-sources.

import zlib from 'node:zlib';
import { get } from './http.js';

const sha = (b, o = 0) => b.subarray(o, o + 20).toString('hex');

/** Parse a git object body (after inflation): returns { type, data }. */
export function parseLoose(buf) {
  const nul = buf.indexOf(0);
  const [type] = buf.subarray(0, nul).toString('latin1').split(' ');
  return { type, data: buf.subarray(nul + 1) };
}

export function parseTree(data) {
  const out = [];
  let i = 0;
  while (i < data.length) {
    const sp = data.indexOf(0x20, i);
    const nul = data.indexOf(0, sp);
    if (sp < 0 || nul < 0 || nul + 21 > data.length) break;
    const mode = data.subarray(i, sp).toString('latin1');
    const name = data.subarray(sp + 1, nul).toString('utf8');
    out.push({ mode, name, id: sha(data, nul + 1), tree: mode === '40000' || mode === '040000' });
    i = nul + 21;
  }
  return out;
}

export function parseCommit(data) {
  const text = data.toString('utf8');
  const [head, ...msg] = text.split('\n\n');
  const tree = /^tree ([0-9a-f]{40})/m.exec(head)?.[1];
  const parents = [...head.matchAll(/^parent ([0-9a-f]{40})/gm)].map((m) => m[1]);
  return { tree, parents, message: msg.join('\n\n') };
}

/** Apply a git delta to a base buffer. */
export function applyDelta(base, delta) {
  let i = 0;
  const varint = () => {
    let n = 0;
    let shift = 0;
    let b;
    do {
      b = delta[i++];
      n |= (b & 0x7f) << shift;
      shift += 7;
    } while (b & 0x80 && i < delta.length);
    return n;
  };
  const srcSize = varint();
  const dstSize = varint();
  if (srcSize !== base.length) throw new Error('delta base size mismatch');
  if (dstSize > 64 * 1024 * 1024) throw new Error('delta too large');
  const out = Buffer.alloc(dstSize);
  let o = 0;
  while (i < delta.length) {
    const op = delta[i++];
    if (op & 0x80) {
      let off = 0;
      let size = 0;
      for (let k = 0; k < 4; k++) if (op & (1 << k)) off |= delta[i++] << (8 * k);
      for (let k = 0; k < 3; k++) if (op & (1 << (4 + k))) size |= delta[i++] << (8 * k);
      if (size === 0) size = 0x10000;
      off >>>= 0;
      if (off + size > base.length || o + size > dstSize) throw new Error('delta copy out of range');
      base.copy(out, o, off, off + size);
      o += size;
    } else if (op) {
      if (o + op > dstSize || i + op > delta.length) throw new Error('delta insert out of range');
      delta.copy(out, o, i, i + op);
      o += op;
      i += op;
    } else throw new Error('bad delta opcode');
  }
  if (o !== dstSize) throw new Error('delta result size mismatch');
  return out;
}

const TYPES = { 1: 'commit', 2: 'tree', 3: 'blob', 4: 'tag' };

/** Parse a pack index (v2) into Map(sha -> offset). */
export function parseIdx(buf) {
  if (buf.readUInt32BE(0) !== 0xff744f63 || buf.readUInt32BE(4) !== 2) throw new Error('unsupported pack index');
  const n = buf.readUInt32BE(8 + 255 * 4);
  const shaBase = 8 + 256 * 4;
  const offBase = shaBase + n * 20 + n * 4;
  const bigBase = offBase + n * 4;
  const map = new Map();
  for (let k = 0; k < n; k++) {
    let off = buf.readUInt32BE(offBase + k * 4);
    if (off & 0x80000000) off = Number(buf.readBigUInt64BE(bigBase + (off & 0x7fffffff) * 8));
    map.set(sha(buf, shaBase + k * 20), off);
  }
  return map;
}

/** Read one object from a pack buffer at `offset`, resolving deltas. */
export function readPackObject(pack, offset, byOffset, lookup, depth = 0) {
  if (depth > 50) throw new Error('delta chain too deep');
  let i = offset;
  let c = pack[i++];
  const type = (c >> 4) & 7;
  let size = c & 15;
  let shift = 4;
  while (c & 0x80) {
    c = pack[i++];
    size += (c & 0x7f) * 2 ** shift;
    shift += 7;
  }
  const inflate = (from) => zlib.inflateSync(pack.subarray(from), { maxOutputLength: Math.max(size, 1) + 1024 });
  if (type === 6) {
    // OFS_DELTA
    c = pack[i++];
    let rel = c & 0x7f;
    while (c & 0x80) {
      c = pack[i++];
      rel = ((rel + 1) * 128) + (c & 0x7f);
    }
    const base = readPackObject(pack, offset - rel, byOffset, lookup, depth + 1);
    return { type: base.type, data: applyDelta(base.data, inflate(i)) };
  }
  if (type === 7) {
    // REF_DELTA
    const baseId = sha(pack, i);
    const base = lookup(baseId, depth + 1);
    if (!base) throw new Error('missing delta base');
    return { type: base.type, data: applyDelta(base.data, inflate(i + 20)) };
  }
  if (!TYPES[type]) throw new Error('bad pack object type');
  return { type: TYPES[type], data: inflate(i) };
}

/**
 * Rebuild what an exposed .git at `base` (…/.git/) serves.
 * Returns { head, commits, files: [{ path, commit, text }], messages: [{ commit, text }], objects, errors }.
 */
export async function dumpGit(base, { budget, maxObjects = 3000, maxCommits = 50, maxBlobBytes = 2 * 1024 * 1024 } = {}) {
  const out = { head: null, branch: null, commits: 0, files: [], messages: [], objects: 0, errors: [], packs: 0 };
  const fetchText = async (p) => {
    const r = await get(base + p, { budget });
    return r.ok ? r.text : null;
  };
  const fetchBuf = async (p) => {
    const r = await get(base + p, { budget });
    return r.ok ? r.body : null;
  };
  const headTxt = await fetchText('HEAD');
  if (!headTxt) {
    out.errors.push('HEAD not readable');
    return out;
  }
  let head = /^[0-9a-f]{40}$/m.exec(headTxt)?.[0];
  const ref = /^ref:\s*(\S+)/m.exec(headTxt)?.[1];
  if (ref) {
    out.branch = ref.replace(/^refs\/heads\//, '');
    if (!/^refs\/[A-Za-z0-9._/-]+$/.test(ref) || ref.includes('..')) {
      out.errors.push('unusual ref in HEAD');
      return out;
    }
    head = (await fetchText(ref))?.trim();
    if (!/^[0-9a-f]{40}$/.test(head || '')) {
      const packed = await fetchText('packed-refs');
      head = packed && new RegExp(`^([0-9a-f]{40}) ${ref.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'm').exec(packed)?.[1];
    }
  }
  if (!head) {
    out.errors.push('could not resolve HEAD to a commit');
    return out;
  }
  out.head = head;

  // Pack files, fetched lazily the first time a loose object is missing.
  let packs = null;
  const loadPacks = async () => {
    packs = [];
    const list = await fetchText('objects/info/packs');
    for (const m of (list || '').matchAll(/^P (pack-[0-9a-f]{40})\.pack$/gm)) {
      if (!budget.canRequest()) break;
      const idx = await fetchBuf(`objects/pack/${m[1]}.idx`);
      const pack = await fetchBuf(`objects/pack/${m[1]}.pack`);
      if (!idx || !pack) continue;
      try {
        packs.push({ index: parseIdx(idx), pack });
        out.packs++;
      } catch (e) {
        out.errors.push(`${m[1]}: ${e.message}`);
      }
    }
  };
  const cache = new Map();
  const fromPacks = (id, depth = 0) => {
    for (const p of packs || []) {
      const off = p.index.get(id);
      if (off != null) return readPackObject(p.pack, off, null, (bid, d) => fromPacksCached(bid, d), depth);
    }
    return null;
  };
  const fromPacksCached = (id, depth) => {
    if (cache.has(id)) return cache.get(id);
    const o = fromPacks(id, depth);
    if (o) cache.set(id, o);
    return o;
  };
  const inPacks = (id) => (packs || []).some((p) => p.index.has(id));
  const object = async (id) => {
    if (cache.has(id)) return cache.get(id);
    if (out.objects >= maxObjects) return null;
    out.objects++;
    let o = null;
    if (!inPacks(id) && budget.canRequest()) {
      const loose = await fetchBuf(`objects/${id.slice(0, 2)}/${id.slice(2)}`);
      if (loose && loose.length) {
        try {
          o = parseLoose(zlib.inflateSync(loose, { maxOutputLength: 64 * 1024 * 1024 }));
        } catch {
          o = null;
        }
      }
    }
    if (!o) {
      if (!packs) await loadPacks();
      try {
        o = fromPacksCached(id, 0);
      } catch (e) {
        out.errors.push(`${id.slice(0, 7)}: ${e.message}`);
      }
    }
    if (o) cache.set(id, o);
    return o;
  };

  const seenBlobs = new Set();
  const walkTree = async (treeId, prefix, commitId) => {
    const t = await object(treeId);
    if (!t || t.type !== 'tree') return;
    for (const e of parseTree(t.data)) {
      if (e.mode === '160000') continue; // submodule
      const path = prefix ? `${prefix}/${e.name}` : e.name;
      if (e.tree) await walkTree(e.id, path, commitId);
      else if (!seenBlobs.has(e.id)) {
        seenBlobs.add(e.id);
        const b = await object(e.id);
        if (b && b.type === 'blob' && b.data.length <= maxBlobBytes && !b.data.subarray(0, 8000).includes(0)) out.files.push({ path, commit: commitId, text: b.data.toString('utf8') });
      }
    }
  };
  const queue = [head];
  const seenCommits = new Set();
  while (queue.length && out.commits < maxCommits && budget.canRequest()) {
    const id = queue.shift();
    if (seenCommits.has(id)) continue;
    seenCommits.add(id);
    const c = await object(id);
    if (!c || c.type !== 'commit') continue;
    out.commits++;
    const info = parseCommit(c.data);
    if (info.message.trim()) out.messages.push({ commit: id, text: info.message.slice(0, 4000) });
    if (info.tree) await walkTree(info.tree, '', id);
    queue.push(...info.parents);
  }
  return out;
}
