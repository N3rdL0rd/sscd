'use strict';
// Stupid Simple CIA Decryptor core. Browser + Node (for tests). No dependencies.
// Algorithms and keys follow 3DSGuy/Project_CTR (ctrtool): KeyBag.cpp, NcchProcess.cpp, CiaProcess.cpp.

const subtle = globalThis.crypto.subtle;
const hex = s => Uint8Array.from(s.match(/../g), b => parseInt(b, 16));
const toHex = u => Array.from(u, b => b.toString(16).padStart(2, '0')).join('');

const COMMON_KEYS = [
  '64c5fd55dd3ad988325baaec5243db98', '4aaa3d0e27d4d728d0b1b433f0f9cbc8',
  'fbb0ef8cdbb0d8e453cd99344371697f', '25959b7ad0409f72684198ba2ecd7dc6',
  '7ada22caffc476cc8297a0c7ceeeeebe', 'a5051ca1b37dcf3afbcf8cc1edd9ce02',
].map(hex);
// NCCH KeyX by security version flag (ncch flags[3]): slots 0x2C, 0x25, 0x18, 0x1B
const KEYX = {
  0: hex('b98e95ceca3e4d171f76a94de934c053'), 1: hex('cee7d8ab30c00dae850ef5e382ac5af3'),
  10: hex('82e9c9bebfb8bdb875ecc0a07d474374'), 11: hex('45ad04953992c7c893724a9a7bce6182'),
};
const FIXED_SYSTEM_KEY = hex('527ce630a9ca305f3696f3cde954194b');
const KEYGEN_C = 0x1FF9E9AAC5FE0408024591DC5D52768An;
const M128 = (1n << 128n) - 1n;
const CHUNK = 4 << 20; // multiple of 0x200

// ---- small helpers -------------------------------------------------------
const big = u => BigInt('0x' + toHex(u));
const unbig = v => hex(v.toString(16).padStart(32, '0'));
const rotl = (v, n) => ((v << BigInt(n)) | (v >> BigInt(128 - n))) & M128;
const keyGen = (x, y) => unbig(rotl((rotl(big(x), 2) ^ big(y)) + KEYGEN_C & M128, 87));
const align = (n, a) => Math.ceil(n / a) * a;
const bytes = async (blob, a, b) => new Uint8Array(await blob.slice(a, b).arrayBuffer());
const dv = u => new DataView(u.buffer, u.byteOffset, u.byteLength);
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };

// ---- SHA-256 (incremental; WebCrypto has no streaming digest) -------------
const SHA_K = new Uint32Array(64), SHA_H = new Uint32Array(8);
{
  const primes = []; for (let n = 2; primes.length < 64; n++) if (primes.every(p => n % p)) primes.push(n);
  const frac = x => Math.floor((x - Math.floor(x)) * 2 ** 32);
  primes.forEach((p, i) => { SHA_K[i] = frac(Math.cbrt(p)); if (i < 8) SHA_H[i] = frac(Math.sqrt(p)); });
}
class Sha256 {
  constructor() { this.h = new Uint32Array(SHA_H); this.buf = new Uint8Array(64); this.n = 0; this.len = 0; this.w = new Uint32Array(64); }
  update(d) {
    this.len += d.length; let i = 0;
    if (this.n) {
      const t = Math.min(64 - this.n, d.length); this.buf.set(d.subarray(0, t), this.n); this.n += t; i = t;
      if (this.n < 64) return;
      this.block(this.buf, 0); this.n = 0;
    }
    for (; i + 64 <= d.length; i += 64) this.block(d, i);
    if (i < d.length) { this.buf.set(d.subarray(i)); this.n = d.length - i; }
  }
  block(b, o) {
    const w = this.w, h = this.h, K = SHA_K;
    for (let j = 0; j < 16; j++, o += 4) w[j] = b[o] << 24 | b[o + 1] << 16 | b[o + 2] << 8 | b[o + 3];
    for (let j = 16; j < 64; j++) {
      const a = w[j - 15], c = w[j - 2];
      w[j] = (w[j - 16] + (((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3)) + w[j - 7] + (((c >>> 17) | (c << 15)) ^ ((c >>> 19) | (c << 13)) ^ (c >>> 10))) | 0;
    }
    let a = h[0], b2 = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (let j = 0; j < 64; j++) {
      const t1 = (hh + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + K[j] + w[j]) | 0;
      const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b2) ^ (a & c) ^ (b2 & c))) | 0;
      hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b2; b2 = a; a = (t1 + t2) | 0;
    }
    h[0] += a; h[1] += b2; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  digest() {
    const bits = this.len * 8, padLen = (this.n < 56 ? 56 : 120) - this.n;
    const tail = new Uint8Array(padLen + 8); tail[0] = 0x80;
    const t = dv(tail); t.setUint32(padLen, Math.floor(bits / 2 ** 32)); t.setUint32(padLen + 4, bits >>> 0);
    this.update(tail);
    const out = new Uint8Array(32), o = dv(out); this.h.forEach((v, i) => o.setUint32(i * 4, v));
    return out;
  }
}
const sha256 = d => { const s = new Sha256(); s.update(d); return s.digest(); };

// ---- AES via WebCrypto ----------------------------------------------------
const cbcKey = k => subtle.importKey('raw', k, 'AES-CBC', false, ['encrypt', 'decrypt']);
const ctrKey = k => subtle.importKey('raw', k, 'AES-CTR', false, ['decrypt']);
// WebCrypto CBC insists on PKCS#7: append a block that decrypts to valid padding.
async function cbcDecrypt(key, iv, c) {
  const pad = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv: c.subarray(c.length - 16) }, key, new Uint8Array(0)));
  return new Uint8Array(await subtle.decrypt({ name: 'AES-CBC', iv }, key, concat(c, pad)));
}
const ctrDecrypt = async (key, ctr, d) => new Uint8Array(await subtle.decrypt({ name: 'AES-CTR', counter: unbig(ctr & M128), length: 128 }, key, d));

// ---- random-access sources: { size, read(off, len) -> Uint8Array } --------
const fileSource = (blob, base, size) => ({ size, read: (o, l) => bytes(blob, base + o, base + o + Math.min(l, size - o)) });
const cbcSource = (src, key, iv0) => ({
  size: src.size,
  async read(o, l) {
    const prev = o === 0 ? iv0 : await src.read(o - 16, 16);
    return cbcDecrypt(key, prev, await src.read(o, l));
  },
});

// ---- NCCH -----------------------------------------------------------------
// Returns { src, changed }. src yields plaintext NCCH with crypto flags cleared.
async function openNcch(src, seedDb) {
  const h = await src.read(0, 0x200), v = dv(h);
  const flags = h.subarray(0x188, 0x190);
  if (flags[7] & 4) return { src, changed: false };
  if (v.getUint16(0x112, true) === 1) throw new Error('Prototype NCCH (version 1) not supported');
  const mu = 1 << (flags[6] + 9);
  const partId = h.subarray(0x108, 0x110); // LE in file; counter uses big-endian
  const ctrBase = type => (big(Uint8Array.from(partId).reverse()) << 64n) | (BigInt(type) << 56n);

  let k0, k1;
  if (flags[7] & 1) {
    k0 = k1 = (partId[4] & 0x10) ? FIXED_SYSTEM_KEY : new Uint8Array(16);
  } else {
    const y = h.subarray(0, 16);
    const x = KEYX[flags[3]];
    if (!x) throw new Error('Unknown NCCH security version ' + flags[3]);
    k0 = keyGen(KEYX[0], y);
    let y1 = y;
    if (flags[7] & 0x20) {
      const progId = h.subarray(0x118, 0x120);
      const seed = seedDb.get(toHex(progId));
      if (!seed) throw new Error('Seed crypto title, but no seed for ' + toHex(Uint8Array.from(progId).reverse()));
      if (toHex(sha256(concat(seed, progId)).subarray(0, 4)) !== toHex(h.subarray(0x114, 0x118))) throw new Error('Seed checksum mismatch');
      y1 = sha256(concat(y, seed)).subarray(0, 16);
    }
    k1 = keyGen(x, y1);
  }
  const keys = [await ctrKey(k0), await ctrKey(k1)];

  // segments: { s, e, key, reg (region start), ctr (region counter) }
  const segs = [];
  const exhSize = v.getUint32(0x180, true);
  if (exhSize) segs.push({ s: 0x200, e: 0x200 + 0x800, key: 0, reg: 0x200, ctr: ctrBase(1) });
  const exefsS = v.getUint32(0x1A0, true) * mu, exefsE = exefsS + v.getUint32(0x1A4, true) * mu;
  if (exefsE > exefsS) {
    const ctr = ctrBase(2);
    const eh = await ctrDecrypt(keys[0], ctr, await src.read(exefsS, 0x200));
    const files = [];
    for (let i = 0; i < 10; i++) {
      const name = String.fromCharCode(...eh.subarray(i * 16, i * 16 + 8)).replace(/\0.*/, '');
      const off = dv(eh).getUint32(i * 16 + 8, true), size = dv(eh).getUint32(i * 16 + 12, true);
      if (size) files.push({ s: exefsS + 0x200 + off, e: exefsS + 0x200 + off + align(size, 0x200), key: name === 'icon' || name === 'banner' ? 0 : 1 });
    }
    files.sort((a, b) => a.s - b.s);
    const add = (s, e, key) => { if (e > s) segs.push({ s, e, key, reg: exefsS, ctr }); };
    add(exefsS, exefsS + 0x200, 0);
    let cur = exefsS + 0x200;
    for (const f of files) { add(cur, f.s, 0); add(f.s, Math.min(f.e, exefsE), f.key); cur = f.e; }
    add(cur, exefsE, 0);
  }
  const romfsS = v.getUint32(0x1B0, true) * mu, romfsE = romfsS + v.getUint32(0x1B4, true) * mu;
  if (romfsE > romfsS) segs.push({ s: romfsS, e: romfsE, key: 1, reg: romfsS, ctr: ctrBase(3) });

  return {
    changed: true,
    src: {
      size: src.size,
      async read(o, l) {
        const raw = await src.read(o, l), end = o + raw.length;
        for (const g of segs) {
          const a = Math.max(o, g.s), b = Math.min(end, g.e);
          if (b <= a) continue;
          raw.set(await ctrDecrypt(keys[g.key], g.ctr + BigInt((a - g.reg) >> 4), raw.subarray(a - o, b - o)), a - o);
        }
        if (o <= 0x188 && end > 0x18F) { raw[0x18B - o] = 0; raw[0x18F - o] = (raw[0x18F - o] & ~0x21) | 4; }
        return raw;
      },
    },
  };
}

// ---- output ---------------------------------------------------------------
class Sink { // keeps memory bounded: batches chunks into Blobs the browser may spill to disk
  constructor() { this.parts = []; this.pending = []; this.n = 0; }
  flush() { if (this.pending.length) { this.parts.push(new Blob(this.pending)); this.pending = []; this.n = 0; } }
  push(u) { this.pending.push(u); this.n += u.length; if (this.n >= 64 << 20) this.flush(); }
  blob(b) { this.flush(); this.parts.push(b); }
  slot() { this.flush(); return this.parts.push(null) - 1; }
  done() { this.flush(); return new Blob(this.parts); }
}

async function pump(src, size, sink, onBytes, sha) {
  for (let o = 0; o < size; o += CHUNK) {
    const want = Math.min(CHUNK, align(size, 16) - o);
    let c = await src.read(o, want);
    if (o + c.length > size) c = c.subarray(0, size - o);
    if (sha) sha.update(c);
    sink.push(c); onBytes(c.length);
  }
}

// ---- CIA ------------------------------------------------------------------
const SIG_BLOCK = { 0x10000: 0x240, 0x10001: 0x140, 0x10002: 0x80, 0x10003: 0x240, 0x10004: 0x140, 0x10005: 0x80 };
const sigBlock = u => { const n = SIG_BLOCK[dv(u).getUint32(0)]; if (!n) throw new Error('Unknown signature type'); return n; };

async function decryptCia(file, seedDb, progress) {
  const H = await bytes(file, 0, 0x2020), hv = dv(H);
  const sizes = { cert: hv.getUint32(8, true), tik: hv.getUint32(0xC, true), tmd: hv.getUint32(0x10, true), meta: hv.getUint32(0x14, true), content: Number(hv.getBigUint64(0x18, true)) };
  const certOff = align(hv.getUint32(0, true), 64), tikOff = align(certOff + sizes.cert, 64), tmdOff = align(tikOff + sizes.tik, 64), contentOff = align(tmdOff + sizes.tmd, 64);

  const tik = await bytes(file, tikOff, tikOff + sizes.tik), tb = sigBlock(tik);
  const keyIdx = tik[tb + 0xB1];
  if (!COMMON_KEYS[keyIdx]) throw new Error('Unknown common key index ' + keyIdx);
  const titleKey = await cbcDecrypt(await cbcKey(COMMON_KEYS[keyIdx]), concat(tik.subarray(tb + 0x9C, tb + 0xA4), new Uint8Array(8)), tik.subarray(tb + 0x7F, tb + 0x8F));
  const key = await cbcKey(titleKey);

  const tmd = await bytes(file, tmdOff, tmdOff + sizes.tmd), mb = sigBlock(tmd), tv = dv(tmd);
  const count = tv.getUint16(mb + 0x9E), infoOff = mb + 0xC4, chunkOff = infoOff + 0x900;
  const titleId = toHex(tmd.subarray(mb + 0x4C, mb + 0x54)), version = tv.getUint16(mb + 0x9C);

  let pos = 0; const items = [];
  for (let i = 0; i < count; i++) {
    const r = chunkOff + i * 0x30, index = tv.getUint16(r + 4);
    if (!(H[0x20 + (index >> 3)] & (0x80 >> (index & 7)))) continue;
    const size = Number(tv.getBigUint64(r + 8));
    items.push({ r, index, type: tv.getUint16(r + 6), size, off: contentOff + align(pos, 16) });
    pos += size;
  }
  const total = items.reduce((n, c) => n + c.size, 0);
  const info = `${titleId} v${version}`;

  if (!items.some(c => c.type & 1)) {
    // nothing is CIA-encrypted; maybe NCCH layer still is
    const probe = await Promise.all(items.map(async c => c.size >= 0x200 && (await bytes(file, c.off + 0x100, c.off + 0x104)).every((b, i) => b === 'NCCH'.charCodeAt(i)) ? (await bytes(file, c.off + 0x188, c.off + 0x190))[7] & 4 : 4));
    if (probe.every(f => f & 4)) return { info, already: true };
  }

  const sink = new Sink(); let done = 0, cursor = 0;
  sink.blob(file.slice(0, tmdOff));
  const tmdSlot = sink.slot();
  cursor = tmdOff + sizes.tmd;
  for (const c of items) {
    sink.blob(file.slice(cursor, c.off));
    const enc = c.type & 1, padded = align(c.size, 16);
    const iv = new Uint8Array(16); dv(iv).setUint16(0, c.index);
    const raw = fileSource(file, c.off, Math.min(padded, file.size - c.off));
    let plain = enc ? cbcSource(raw, key, iv) : raw;
    const sha = new Sha256();
    const head = c.size >= 0x200 ? await plain.read(0, 0x200) : new Uint8Array(0);
    const isNcch = head.length && String.fromCharCode(...head.subarray(0x100, 0x104)) === 'NCCH';
    if (isNcch) plain = (await openNcch(plain, seedDb)).src;
    await pump(plain, c.size, sink, n => progress((done += n) / total), sha);
    const hash = sha.digest();
    if (!isNcch && toHex(hash) !== toHex(tmd.subarray(c.r + 16, c.r + 48))) throw new Error(`Content ${c.index} hash mismatch (corrupt file or wrong key)`);
    tmd.set(hash, c.r + 16);
    tv.setUint16(c.r + 6, c.type & ~1);
    cursor = c.off + c.size;
  }
  sink.blob(file.slice(cursor));

  // rebuild TMD hash chain: chunk records -> info records -> header
  for (let i = 0; i < 64; i++) {
    const r = infoOff + i * 0x24, n = tv.getUint16(r + 2), first = tv.getUint16(r);
    if (n) tmd.set(sha256(tmd.subarray(chunkOff + first * 0x30, chunkOff + (first + n) * 0x30)), r + 4);
  }
  tmd.set(sha256(tmd.subarray(infoOff, infoOff + 0x900)), mb + 0xA4);
  sink.parts[tmdSlot] = new Blob([tmd]);
  return { info, blob: sink.done(), ext: 'cia' };
}

// ---- CCI / 3DS ------------------------------------------------------------
async function decryptCci(file, seedDb, progress) {
  const H = await bytes(file, 0, 0x200), v = dv(H), mu = 0x200 << H[0x18E];
  const parts = [];
  for (let i = 0; i < 8; i++) { const len = v.getUint32(0x124 + i * 8, true) * mu; if (len) parts.push({ off: v.getUint32(0x120 + i * 8, true) * mu, len }); }
  parts.sort((a, b) => a.off - b.off);
  const info = toHex(Uint8Array.from(H.subarray(0x108, 0x110)).reverse());
  const total = parts.reduce((n, p) => n + p.len, 0);
  const sink = new Sink(); let done = 0, cursor = 0, changed = false;
  for (const p of parts) {
    sink.blob(file.slice(cursor, p.off));
    const src = fileSource(file, p.off, Math.min(p.len, file.size - p.off));
    const head = await src.read(0, 0x200);
    const ok = String.fromCharCode(...head.subarray(0x100, 0x104)) === 'NCCH';
    const n = ok ? await openNcch(src, seedDb) : { src, changed: false };
    changed ||= n.changed;
    await pump(n.src, src.size, sink, k => progress((done += k) / total));
    cursor = p.off + p.len;
  }
  if (!changed) return { info, already: true };
  return { info, blob: sink.done(), ext: 'cci' }; // trimmed: nothing after the last partition
}

// ---- public ---------------------------------------------------------------
function parseSeedDb(u) { // 16-byte header, then 32-byte entries: titleId(8 LE) seed(16) pad(8)
  const m = new Map(), n = dv(u).getUint32(0, true);
  for (let i = 0; i < n; i++) { const o = 16 + i * 32; m.set(toHex(u.subarray(o, o + 8)), u.slice(o + 8, o + 24)); }
  return m;
}

async function decryptFile(file, seedDb, progress = () => {}) {
  const head = await bytes(file, 0, 0x2020);
  let r;
  if (String.fromCharCode(...head.subarray(0x100, 0x104)) === 'NCSD') r = await decryptCci(file, seedDb, progress);
  else if (dv(head).getUint32(0, true) === 0x2020) r = await decryptCia(file, seedDb, progress);
  else throw new Error('Not a CIA or 3DS/CCI file');
  if (r.blob) r.name = file.name.replace(/\.[^.]*$/, '') + '-decrypted.' + r.ext;
  return r;
}

if (typeof module !== 'undefined') module.exports = { decryptFile, parseSeedDb, keyGen, Sha256, cbcDecrypt, cbcKey, hex, toHex, KEYX, COMMON_KEYS };
