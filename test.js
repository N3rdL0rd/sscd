// Synthetic round-trip: build an encrypted NCCH/CCI/CIA with node:crypto, decrypt with sscd.js, compare.
// Optional independent check: node test.js /path/to/ctrtool writes fixtures and runs ctrtool on them.
const c = require('crypto'), fs = require('fs'), assert = require('assert');
const S = require('./sscd.js');
const rnd = n => c.randomBytes(n);
const ctr = (key, iv, d) => c.createCipheriv('aes-128-ctr', key, iv).update(d);
const MU = 0x200;

function makeNcch({ secVer, seed }) {
  const exh = rnd(0x800), logo = Buffer.alloc(0);
  const files = [['.code', rnd(0x1234)], ['icon', rnd(0x200)], ['banner', rnd(0x300)]];
  const exefs = Buffer.alloc(0x200); let off = 0; const bodies = [];
  files.forEach(([n, d], i) => { exefs.write(n, i * 16); exefs.writeUInt32LE(off, i * 16 + 8); exefs.writeUInt32LE(d.length, i * 16 + 12); const p = Buffer.concat([d, Buffer.alloc(Math.ceil(d.length / 0x200) * 0x200 - d.length)]); bodies.push(p); off += p.length; });
  const exefsAll = Buffer.concat([exefs, ...bodies]), romfs = rnd(0x3000);
  const h = Buffer.alloc(0x200); rnd(0x100).copy(h, 0);
  h.write('NCCH', 0x100); h.writeUInt16LE(2, 0x112); h.set(rnd(8), 0x108);
  const prog = rnd(8); prog.copy(h, 0x118);
  h.writeUInt32LE(0x400, 0x180); h[0x18B] = secVer; h[0x18F] = seed ? 0x20 : 0;
  const exefsOff = 0x1000 / MU; h.writeUInt32LE(exefsOff, 0x1A0); h.writeUInt32LE(exefsAll.length / MU, 0x1A4);
  const romfsOff = (0x1000 + exefsAll.length) / MU; h.writeUInt32LE(romfsOff, 0x1B0); h.writeUInt32LE(romfs.length / MU, 0x1B4);
  const plain = Buffer.concat([h, exh, Buffer.alloc(0x1000 - 0x200 - 0x800), exefsAll, romfs]);
  // encrypt
  const y = h.subarray(0, 16), pid = Buffer.from(h.subarray(0x108, 0x110)).reverse();
  const k0 = Buffer.from(S.keyGen(S.KEYX[0], y));
  let y1 = y;
  if (seed) { y1 = c.createHash('sha256').update(Buffer.concat([y, seed])).digest().subarray(0, 16);
    h.set(c.createHash('sha256').update(Buffer.concat([seed, prog])).digest().subarray(0, 4), 0x114); plain.set(h.subarray(0x114, 0x118), 0x114); }
  const k1 = Buffer.from(S.keyGen(S.KEYX[secVer], y1));
  const iv = (t, o = 0) => { const b = Buffer.alloc(16); pid.copy(b); b[8] = t; b.writeUInt32BE(o >> 4, 12); return b; };
  const enc = Buffer.from(plain);
  ctr(k0, iv(1), plain.subarray(0x200, 0xA00)).copy(enc, 0x200);
  ctr(k0, iv(2), exefs).copy(enc, 0x1000);
  let o = 0x200; files.forEach(([n], i) => { const b = bodies[i]; ctr(n === 'icon' || n === 'banner' ? k0 : k1, iv(2, o), b).copy(enc, 0x1000 + o); o += b.length; });
  ctr(k1, iv(3), romfs).copy(enc, 0x1000 + exefsAll.length);
  const flags = Buffer.from(plain); flags[0x18B] = 0; flags[0x18F] = 4; // expected decrypted header
  flags.copy(plain, 0, 0, 0x200);
  return { enc, plain, h };
}

const file = (buf, name) => Object.assign(new Blob([buf]), { name });
const db = new Map();
(async () => {
  assert.deepStrictEqual(Buffer.from(new S.Sha256().digest()), c.createHash('sha256').update('').digest());
  const big = rnd(100003); const sh = new S.Sha256(); sh.update(big.subarray(0, 77)); sh.update(big.subarray(77));
  assert.deepStrictEqual(Buffer.from(sh.digest()), c.createHash('sha256').update(big).digest());

  const seed = rnd(16);
  const out = process.argv[2] ? fs.mkdirSync('/tmp/sscd-fx', { recursive: true }) : null;
  for (const [label, opt] of [['v0', { secVer: 0 }], ['v1', { secVer: 1 }], ['v11', { secVer: 11 }], ['seed', { secVer: 1, seed }]]) {
    const n = makeNcch(opt);
    const prog = toHex(n.h.subarray(0x118, 0x120)); function toHex(u) { return Buffer.from(u).toString('hex'); }
    if (opt.seed) db.set(prog, new Uint8Array(seed));
    // CCI
    const cci = Buffer.alloc(0x4000 + n.enc.length + 0x5000, 0xff); cci.fill(0, 0, 0x200);
    cci.write('NCSD', 0x100); cci.writeUInt32LE(0x4000 / MU, 0x120); cci.writeUInt32LE(n.enc.length / MU, 0x124);
    n.enc.copy(cci, 0x4000);
    const r = await S.decryptFile(file(cci, 'g.3ds'), db);
    const got = Buffer.from(await r.blob.arrayBuffer());
    assert.strictEqual(r.name, 'g-decrypted.cci'); assert.strictEqual(got.length, 0x4000 + n.enc.length);
    assert(got.subarray(0x4000).equals(n.plain), label + ' cci mismatch');
    assert((await S.decryptFile(file(got, 'x.cci'), db)).already);
    // CIA: header, tik, tmd, content
    const tk = rnd(16), ck = S.COMMON_KEYS[0], tid = rnd(8);
    const encTk = c.createCipheriv('aes-128-cbc', ck, Buffer.concat([tid, Buffer.alloc(8)])).setAutoPadding(false).update(tk);
    const tik = Buffer.alloc(0x2C4); tik.writeUInt32BE(0x10004, 0); encTk.copy(tik, 0x140 + 0x7F); tid.copy(tik, 0x140 + 0x9C);
    const tmdLen = 0x140 + 0xC4 + 0x900 + 0x30, T = Buffer.alloc(tmdLen);
    T.writeUInt32BE(0x10004, 0); T.writeUInt16BE(1, 0x140 + 0x9E);
    T.writeUInt16BE(1, 0x140 + 0xC4 + 2); // info rec: 1 chunk
    const r0 = 0x140 + 0xC4 + 0x900; T.writeUInt16BE(0, r0 + 4); T.writeUInt16BE(1, r0 + 6); T.writeBigUInt64BE(BigInt(n.enc.length), r0 + 8);
    c.createHash('sha256').update(n.enc).digest().copy(T, r0 + 16);
    const cenc = c.createCipheriv('aes-128-cbc', tk, Buffer.alloc(16)).setAutoPadding(false).update(n.enc);
    T.writeUInt16BE(1, r0 + 6); // encrypted
    const al = x => Math.ceil(x / 64) * 64, H = Buffer.alloc(0x2020); H.writeUInt32LE(0x2020, 0); H.writeUInt32LE(0, 8); H.writeUInt32LE(tik.length, 0xC); H.writeUInt32LE(tmdLen, 0x10); H.writeBigUInt64LE(BigInt(cenc.length), 0x18); H[0x20] = 0x80;
    const cia = Buffer.concat([H, Buffer.alloc(al(0x2020) - 0x2020), tik, Buffer.alloc(al(tik.length) - tik.length), T, Buffer.alloc(al(tmdLen) - tmdLen), cenc]);
    const rc = await S.decryptFile(file(cia, 'g.cia'), db);
    const g2 = Buffer.from(await rc.blob.arrayBuffer());
    assert.strictEqual(g2.length, cia.length);
    const co = g2.length - cenc.length;
    assert(g2.subarray(co).equals(n.plain), label + ' cia mismatch');
    assert.strictEqual(g2.readUInt16BE(al(0x2020) + al(tik.length) + r0 + 6), 0);
    assert((await S.decryptFile(file(g2, 'y.cia'), db)).already);
    if (out !== null) { fs.writeFileSync(`/tmp/sscd-fx/${label}.enc.ncch`, n.enc); fs.writeFileSync(`/tmp/sscd-fx/${label}.plain.ncch`, n.plain); }
    console.log('ok', label);
  }
})().catch(e => { console.error(e); process.exit(1); });
