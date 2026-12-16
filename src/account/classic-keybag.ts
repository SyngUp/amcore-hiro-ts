// @ts-nocheck
// Pure-TS port of Hiro@e3e24da hiro/classic_keybag.py (subKeyBag import + h3 account fields).
import { aesCbcDecrypt, aesEcbEncrypt, hmacSha1, md5 } from "../crypto/index.js";
import { concat, equal, fromHex, putU32be, putU64be, u32be, u64be, utf8 } from "../util/bytes.js";
import { deriveH3AccountFields as sidsDeriveH3AccountFields } from "./classic-sids.js";

const _U8 = (v: number): number => v & 0xff;

const _S_TAIL = fromHex(
  "615cc31cf832af9782204a861270fb4191eda0c670975ffb28227731b5e4bc1bc936973677ebd308e097c67fa5f50f568c67" +
  "0207c25857b9c12ab41840e6fb0b95d2c0507770da815eec390268d98bd9a9af22ac1bee23278ab87a407d318a65ae1eb3bc" +
  "e6299e116bb7753bd9d07d649b33a187fb51ff90fa8e26af98cf4de5b0d68e7493216b7ac7e8af521d691b580f6dec24f1ee" +
  "0e6208910772bc2a706f5e60eedafa4c1561263e5e2a981df9e0a72b7bfe6213b19a7e66ebf7393c20c434d39aa36e82074a" +
  "9cadbe0caa5cc612"
);
const _PRE_PLAIN0 = fromHex("afe76991af30cd893ce46add020ab49d");
const _CONST16 = fromHex("14f408180c0470103c14080804043030");
const _MASK32 = fromHex(
  "4ba81b2fd060b67e6bd73371c80e4184d71d0e74b13137b9c2830b83059539c0"
);
const _INR_MASK = fromHex("0ae1c833b15d1936fd275f400358b352");
const _X_IV = fromHex("d7a0ee73c681f9612df6e0bafd555f6f");
const _H2_MAC_KEY = fromHex("6e4f51c73e54d5566dc1db5dd913cd5f");


function xtime(a: number): number {
  return ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff;
}
function gmul(a: number, b: number): number {
  let p = 0;
  let aa = a & 0xff;
  let bb = b & 0xff;
  for (let i = 0; i < 8; i++) {
    if (bb & 1) p ^= aa;
    aa = xtime(aa);
    bb >>>= 1;
  }
  return p & 0xff;
}

const _SBOX = new Uint8Array(256);
const _ISBOX = new Uint8Array(256);
const _TE0 = new Uint32Array(256);
const _TE1 = new Uint32Array(256);
const _TE2 = new Uint32Array(256);
const _TE3 = new Uint32Array(256);
const _TD0 = new Uint32Array(256);
const _TD1 = new Uint32Array(256);
const _TD2 = new Uint32Array(256);
const _TD3 = new Uint32Array(256);
{
  const exp = new Uint8Array(256);
  const log = new Uint8Array(256);
  let x = 1;
  for (let i = 0; i < 255; i++) {
    exp[i] = x;
    log[x] = i;
    x ^= xtime(x);
  }
  exp[255] = 1;
  for (let i = 0; i < 256; i++) {
    const inv = i === 0 ? 0 : exp[255 - log[i]!]!;
    const s = (
      inv ^
      ((inv << 1) | (inv >>> 7)) ^
      ((inv << 2) | (inv >>> 6)) ^
      ((inv << 3) | (inv >>> 5)) ^
      ((inv << 4) | (inv >>> 4)) ^
      0x63
    ) & 0xff;
    _SBOX[i] = s;
    _ISBOX[s] = i;
  }
  for (let i = 0; i < 256; i++) {
    const s = _SBOX[i]!;
    const s2 = xtime(s);
    const s3 = s2 ^ s;
    _TE0[i] = ((s2 << 24) | (s << 16) | (s << 8) | s3) >>> 0;
    _TE1[i] = ((s3 << 24) | (s2 << 16) | (s << 8) | s) >>> 0;
    _TE2[i] = ((s << 24) | (s3 << 16) | (s2 << 8) | s) >>> 0;
    _TE3[i] = ((s << 24) | (s << 16) | (s3 << 8) | s2) >>> 0;
    const u = _ISBOX[i]!;
    const e = gmul(u, 0x0e);
    const n = gmul(u, 0x09);
    const d = gmul(u, 0x0d);
    const b = gmul(u, 0x0b);
    _TD0[i] = ((e << 24) | (n << 16) | (d << 8) | b) >>> 0;
    _TD1[i] = ((b << 24) | (e << 16) | (n << 8) | d) >>> 0;
    _TD2[i] = ((d << 24) | (b << 16) | (e << 8) | n) >>> 0;
    _TD3[i] = ((n << 24) | (d << 16) | (b << 8) | e) >>> 0;
  }
}

function invMixColumnWord(word: number): number {
  const b0 = (word >>> 24) & 0xff;
  const b1 = (word >>> 16) & 0xff;
  const b2 = (word >>> 8) & 0xff;
  const b3 = word & 0xff;
  const r0 = gmul(b0, 0x0e) ^ gmul(b1, 0x0b) ^ gmul(b2, 0x0d) ^ gmul(b3, 0x09);
  const r1 = gmul(b0, 0x09) ^ gmul(b1, 0x0e) ^ gmul(b2, 0x0b) ^ gmul(b3, 0x0d);
  const r2 = gmul(b0, 0x0d) ^ gmul(b1, 0x09) ^ gmul(b2, 0x0e) ^ gmul(b3, 0x0b);
  const r3 = gmul(b0, 0x0b) ^ gmul(b1, 0x0d) ^ gmul(b2, 0x09) ^ gmul(b3, 0x0e);
  return ((r0 << 24) | (r1 << 16) | (r2 << 8) | r3) >>> 0;
}

function unpackU32x4(buf: Uint8Array, off = 0): [number, number, number, number] {
  return [u32be(buf, off), u32be(buf, off + 4), u32be(buf, off + 8), u32be(buf, off + 12)];
}

const _X16_B_INIT = fromHex(
  "12cfd5434fac4b99a780042aa8dfbf98ac7df3c38eff9c0e662e65b206029f5bde5ea572a70e217d915e89ea188d6e3993e0" +
  "8574d71835ef5a2e553cfd25430b"
);
const _X16_C_INIT = fromHex(
  "fdb3b586200138a9015ad4a724a753acb8bb7b422ea8b0ba3f2daccd1ad9a7dbec2cb797eb4af06fe12b93ec253ab6085fbf" +
  "0ab70bd8cb161f266e1a13017a05"
);
const _X16_T_DEC = fromHex(
  "42ae34cdc3bb8af1cee48ff668ce1cbc9edc211292c12afd3f9ee0f6e028f764466b83fcaadaa1a283262fb5987d0590b1b6" +
  "af809245a9ff76c84481c063375d"
);
const _X16_DEC = new Uint8Array(256);
const _X16_ENC = new Uint8Array(256);
const _X16_ROL1 = new Uint8Array(256);
const _X16_ROL3 = new Uint8Array(256);
const _X16_ROR1 = new Uint8Array(256);
const _X16_ROR2 = new Uint8Array(256);
const _X16_ROR3 = new Uint8Array(256);
for (let i = 0; i < 256; i++) {
  _X16_DEC[i] = ((-0x59 * i) + 0x12) & 0xff;
  _X16_ENC[i] = (23 * i + 0x62) & 0xff;
  _X16_ROL1[i] = ((i << 1) | (i >>> 7)) & 0xff;
  _X16_ROL3[i] = ((i << 3) | (i >>> 5)) & 0xff;
  _X16_ROR1[i] = ((i >>> 1) | (i << 7)) & 0xff;
  _X16_ROR2[i] = ((i >>> 2) | (i << 6)) & 0xff;
  _X16_ROR3[i] = ((i >>> 3) | (i << 5)) & 0xff;
}

function _rol8(x: number, r: number): number {
  r &= 7;
  return ((x << r) | (x >>> ((8 - r) & 7))) & 0xff;
}
function _rol8z(x: number, r: number): number {
  r &= 7;
  return r === 0 ? 0 : ((x << r) | (x >>> (8 - r))) & 0xff;
}
function _ror8z(x: number, r: number): number {
  r &= 7;
  return r === 0 ? 0 : ((x >>> r) | (x << (8 - r))) & 0xff;
}
function _maj(a: number, b: number, c: number): number {
  return ((a & b) | (c & (a | b))) & 0xff;
}
function _mux(s: number, a: number, b: number): number {
  return ((s & a) | ((~s & 0xff) & b)) & 0xff;
}
function pdiv(a: number, b: number): number { return Math.floor(a / b); }
function pmod(a: number, b: number): number { return ((a % b) + b) % b; }
function pshl(a: number, b: number): number { return a * 2 ** b; }
function pshr(a: number, b: number): number { return Math.floor(a / 2 ** b); }
function pypowmod(a: number, b: number, m: number): number {
  let base = ((a % m) + m) % m;
  let e = b;
  let r = 1;
  while (e > 0) {
    if (e & 1) r = (r * base) % m;
    base = (base * base) % m;
    e = Math.floor(e / 2);
  }
  return ((r % m) + m) % m;
}

const _X439_KEY1 = fromHex("08c502e482c99bed6584c9fd522b1695");
const _X439_RKS2_BYTES = [

  fromHex("31b29b5c9d67686d41c5537617db1fdf"),

  fromHex("ca1cf89f44f8f89f003288ed7aa8810e"),

  fromHex("ce1613ab385de60c0f4aaf8e1b3b0d0c"),

  fromHex("0c0dfcc94aa9e273c59d365c6ecc8ffc"),

  fromHex("db2188d2b1eb054a9337413c42fabe1c"),

  fromHex("0390e0d1a3528ec7bdaba7508298646f"),

  fromHex("87df18bf06032cbf154109c20453b929"),

  fromHex("a2111f72075b9bb3931531d7b179fbfa"),

  fromHex("cdebf0baf5445801d08d3bebb088b78a"),

  fromHex("1f9d3492a21f58b419a516cc7597a4c1"),

  fromHex("ea71eec5f4e297b54e98d7e7e074e645"),

];
const _X439_OUT_TAB = [

  fromHex(
  "86d80311b708483eea138d5347271a7d1fac329bef4a26df0b518393664e6920fba909b5363bba4b" +
  "abfde59a77aae8ca749d735a21af3f942bbe42b2a47b751e5de3d9198a248c54419fe734db80896d" +
  "fc918bbd2d0787bba167a6458e59d7c925ccc89ed6cf92cb4c9800e98829f730c3a87e04156c55ed" +
  "f2c4432e35c52876619922cd6a392ad06f44b30c8133ff027864f957f540d29612e4725f10795bf8" +
  "8ffee10aeb2cb105da2f38c12306625cc77fb8c6a03d1682de6b17181b5885a3f3ad52493790ae14" +
  "9cb063e6c2f0dc3ab91d0e01bcb66895b47ad5d1fa4fa77cf4e00f97eed46ec03c46ec5e700d504d" +
  "e2f6ce8431561ca2bff1656071ddd3a5"
  ),

  fromHex(
  "6fb3afcb3606f2cc8081dce4ebd490c29869bf14022dc043899e8e0918d8b5247092bcc3f9e9eea0" +
  "f325a6319d1bef1a738de5bd5404aa00e07213ed6a16b762858375942b1d3f2158a1dd0f0163b288" +
  "5630e2ca50d1657dcdfcf4076c0cba2987f5b8449135fae39c4fa7399ad9527199dec5c13dd061ea" +
  "964de75e9b23683a5b3efdfe1159a917bef82ff02641b1b60b516ea5d54997e832a3acf7840a154b" +
  "a89fc40e20db5d1947791ef177b47e95cec8dfec4a3be15a05cf746b5f46b976d72a57c9fb486627" +
  "8c037b0d127c6da43745d6101c088b1f67b055422238d36034825340ab2cad335cf64c3ce6da7a28" +
  "8ac6a2bb8f4e78ae649386ff2ed27fc7"
  ),

  fromHex(
  "e80307cd65956febe952c65e249b42813c9958bd8d2ffe2e77aa167e967f4b62c0a5beb3c3bce1ed" +
  "5669056cf3f8405c4dd65433513bef83ab531c08170f9c31f2486e43b11d938476da1f5a6079ce80" +
  "d11a34b99e100a49874f00a84547e398c98b46ad1b3e2026b8d50241122dd3ecddc423a1182b39e4" +
  "6178220bf1305b669f37c1908c9a0992a4d9fa75e585afc8dff7b5b767b27450e7d2c7c58f3594a2" +
  "b44c0e68d0d8bbeef064ff2189369728f9f5a64e197b3a2aa9bfc214e206383fccf4dccb2c9d0d63" +
  "5711136dd7db7388825f6a1e707a71cf04ba3db615fd29fba0015dfcdecae07cd432278e0cac4a86" +
  "b07255446b5991aea7ea7d8aa3e625f6"
  ),

  fromHex(
  "55f4cca08e843282f235ec958322c137ace3e12dfd5860150f6faf439d698c13f76224f6d311da5f" +
  "5c94045917b451f3863fd7bd1c5a4d2ee8ae561dfce0e767c37bdb6e0ef8c24503934a7c5d682548" +
  "a62134e9e23cc43a4b8ff581aa99b679912338736d0aa9f0ffd49ebb069c7047897144dd72d12bcd" +
  "c56a540205d5eeb127887d9a6c31d90b6bfb1801c7cf418a0740332ab846ed9f2f193e5242610cd6" +
  "fe4975e6eade09a864ba36f9a3bc1650ce30b2adbf4f90b3eb63148574c0b91f986508391000c853" +
  "78c9a25bc69228faef3b877a809657df4cdca17e128da7a5b7a42c7fab268b4e1a9be4b077d829be" +
  "5e76d2e51b97cbcaf11ed03db520660d"
  ),

] as const;
const _X439_RK2: number[] = [];
for (const rk of _X439_RKS2_BYTES) {
  _X439_RK2.push(...unpackU32x4(rk));
}

function aes128EncWords(s0: number, s1: number, s2: number, s3: number, rk: number[]): [number, number, number, number] {
  const te0 = _TE0, te1 = _TE1, te2 = _TE2, te3 = _TE3, sb = _SBOX;
  s0 = (s0 ^ rk[0]!) >>> 0;
  s1 = (s1 ^ rk[1]!) >>> 0;
  s2 = (s2 ^ rk[2]!) >>> 0;
  s3 = (s3 ^ rk[3]!) >>> 0;
  for (let r = 4; r < 40; r += 4) {
    const t0 = (te0[s0 >>> 24]! ^ te1[(s1 >>> 16) & 0xff]! ^ te2[(s2 >>> 8) & 0xff]! ^ te3[s3 & 0xff]! ^ rk[r]!) >>> 0;
    const t1 = (te0[s1 >>> 24]! ^ te1[(s2 >>> 16) & 0xff]! ^ te2[(s3 >>> 8) & 0xff]! ^ te3[s0 & 0xff]! ^ rk[r + 1]!) >>> 0;
    const t2 = (te0[s2 >>> 24]! ^ te1[(s3 >>> 16) & 0xff]! ^ te2[(s0 >>> 8) & 0xff]! ^ te3[s1 & 0xff]! ^ rk[r + 2]!) >>> 0;
    const t3 = (te0[s3 >>> 24]! ^ te1[(s0 >>> 16) & 0xff]! ^ te2[(s1 >>> 8) & 0xff]! ^ te3[s2 & 0xff]! ^ rk[r + 3]!) >>> 0;
    s0 = t0; s1 = t1; s2 = t2; s3 = t3;
  }
  const t0 = (((sb[s0 >>> 24]! << 24) | (sb[(s1 >>> 16) & 0xff]! << 16) | (sb[(s2 >>> 8) & 0xff]! << 8) | sb[s3 & 0xff]!) ^ rk[40]!) >>> 0;
  const t1 = (((sb[s1 >>> 24]! << 24) | (sb[(s2 >>> 16) & 0xff]! << 16) | (sb[(s3 >>> 8) & 0xff]! << 8) | sb[s0 & 0xff]!) ^ rk[41]!) >>> 0;
  const t2 = (((sb[s2 >>> 24]! << 24) | (sb[(s3 >>> 16) & 0xff]! << 16) | (sb[(s0 >>> 8) & 0xff]! << 8) | sb[s1 & 0xff]!) ^ rk[42]!) >>> 0;
  const t3 = (((sb[s3 >>> 24]! << 24) | (sb[(s0 >>> 16) & 0xff]! << 16) | (sb[(s1 >>> 8) & 0xff]! << 8) | sb[s2 & 0xff]!) ^ rk[43]!) >>> 0;
  return [t0, t1, t2, t3];
}

function invertByteTable(table: Uint8Array): Uint8Array {
  const inv = new Uint8Array(256);
  for (let idx = 0; idx < 256; idx++) inv[table[idx]!] = idx;
  return inv;
}

const _X408_H0 = invertByteTable(_X439_OUT_TAB[3]!);
const _X408_H1 = invertByteTable(_X439_OUT_TAB[2]!);
const _X408_H2 = invertByteTable(_X439_OUT_TAB[1]!);
const _X408_H3 = invertByteTable(_X439_OUT_TAB[0]!);
const _X408_C_PRE = [_X439_RK2[40]!, _X439_RK2[41]!, _X439_RK2[42]!, _X439_RK2[43]!] as const;
const _X408_RK_B: readonly [number, number, number, number][] = [
  ...Array.from({ length: 9 }, (_, i) => {
    const r = 36 - i * 4;
    return [
      invMixColumnWord(_X439_RK2[r]!),
      invMixColumnWord(_X439_RK2[r + 1]!),
      invMixColumnWord(_X439_RK2[r + 2]!),
      invMixColumnWord(_X439_RK2[r + 3]!),
    ] as [number, number, number, number];
  }),
  [_X439_RK2[0]!, _X439_RK2[1]!, _X439_RK2[2]!, _X439_RK2[3]!],
];

function x408DeriveEffKeyWords(key: Uint8Array): [number, number, number, number] {
  const h0 = _X408_H0, h1 = _X408_H1, h2 = _X408_H2, h3 = _X408_H3;
  const wa = ((h0[key[2]!]! << 24) | (h1[key[10]!]! << 16) | (h2[key[9]!]! << 8) | h3[key[5]!]!) >>> 0;
  const wb = ((h0[key[15]!]! << 24) | (h1[key[8]!]! << 16) | (h2[key[3]!]! << 8) | h3[key[1]!]!) >>> 0;
  const wc = ((h0[key[13]!]! << 24) | (h1[key[6]!]! << 16) | (h2[key[12]!]! << 8) | h3[key[7]!]!) >>> 0;
  const wd = ((h0[key[11]!]! << 24) | (h1[key[4]!]! << 16) | (h2[key[0]!]! << 8) | h3[key[14]!]!) >>> 0;
  const [c0, c1, c2, c3] = _X408_C_PRE;
  let s0 = (wa ^ wc ^ wd ^ c0) >>> 0;
  let s1 = (wa ^ c1) >>> 0;
  let s2 = (wb ^ wc ^ wd ^ c2) >>> 0;
  let s3 = (wa ^ wb ^ wc ^ c3) >>> 0;
  const td0 = _TD0, td1 = _TD1, td2 = _TD2, td3 = _TD3;
  for (let i = 0; i < 9; i++) {
    const [rk0, rk1, rk2, rk3] = _X408_RK_B[i]!;
    const t0 = (td0[s0 >>> 24]! ^ td1[(s3 >>> 16) & 0xff]! ^ td2[(s2 >>> 8) & 0xff]! ^ td3[s1 & 0xff]! ^ rk0) >>> 0;
    const t1 = (td0[s1 >>> 24]! ^ td1[(s0 >>> 16) & 0xff]! ^ td2[(s3 >>> 8) & 0xff]! ^ td3[s2 & 0xff]! ^ rk1) >>> 0;
    const t2 = (td0[s2 >>> 24]! ^ td1[(s1 >>> 16) & 0xff]! ^ td2[(s0 >>> 8) & 0xff]! ^ td3[s3 & 0xff]! ^ rk2) >>> 0;
    const t3 = (td0[s3 >>> 24]! ^ td1[(s2 >>> 16) & 0xff]! ^ td2[(s1 >>> 8) & 0xff]! ^ td3[s0 & 0xff]! ^ rk3) >>> 0;
    s0 = t0; s1 = t1; s2 = t2; s3 = t3;
  }
  const isb = _ISBOX;
  const [rk0, rk1, rk2, rk3] = _X408_RK_B[9]!;
  const y0 = ((((isb[s0 >>> 24]! << 24) | (isb[(s3 >>> 16) & 0xff]! << 16) | (isb[(s2 >>> 8) & 0xff]! << 8) | isb[s1 & 0xff]!) ^ rk0) >>> 0);
  const y1 = ((((isb[s1 >>> 24]! << 24) | (isb[(s0 >>> 16) & 0xff]! << 16) | (isb[(s3 >>> 8) & 0xff]! << 8) | isb[s2 & 0xff]!) ^ rk1) >>> 0);
  const y2 = ((((isb[s2 >>> 24]! << 24) | (isb[(s1 >>> 16) & 0xff]! << 16) | (isb[(s0 >>> 8) & 0xff]! << 8) | isb[s3 & 0xff]!) ^ rk2) >>> 0);
  const y3 = ((((isb[s3 >>> 24]! << 24) | (isb[(s2 >>> 16) & 0xff]! << 16) | (isb[(s1 >>> 8) & 0xff]! << 8) | isb[s0 & 0xff]!) ^ rk3) >>> 0);
  return [y0, (y1 ^ y2 ^ y3) >>> 0, (y0 ^ y2 ^ y3) >>> 0, (y0 ^ y1 ^ y2) >>> 0];
}

export function parseSbsyncTlvs(sbsyncPlain: Uint8Array): Uint8Array[] {
  if (!(sbsyncPlain instanceof Uint8Array)) throw new TypeError("sbsync_plain must be bytes-like");
  const pt = sbsyncPlain;
  if (pt.length < 16 || pt.length % 16 !== 0) throw new Error("expected 16-byte-aligned sbsync plaintext");
  const out: Uint8Array[] = [];
  let off = 0;
  while (off < pt.length) {
    if (off + 16 > pt.length) throw new Error("truncated sbsync TLV");
    const plen = u32be(pt, off + 8);
    const vlen = u32be(pt, off + 12);
    if (off + 16 + plen > pt.length || vlen > plen) throw new Error("invalid sbsync TLV lengths");
    out.push(pt.slice(off + 16, off + 16 + vlen));
    off += 16 + plen;
  }
  if (off !== pt.length || out.length < 9) throw new Error("invalid sbsync TLV layout");
  return out;
}

function affineD(data: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) out[i] = (0xa7 * data[i]! + 0x12) & 0xff;
  return out;
}
function affineE(data: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) out[i] = (0x17 * data[i]! + 0x62) & 0xff;
  return out;
}

const _P0_MASK_CONST = concat(fromHex("63113818040430305c74"), new Uint8Array(22));
const _P0_RAW = affineE(concat(
  _PRE_PLAIN0,
  _MASK32.map((v, i) => v ^ _P0_MASK_CONST[i]!),
  _S_TAIL,
));
const _K26 = fromHex("ecec4848a4a49090ecec4848a4a49090ecec4848a4a45050acac");

export function trawFromSbsync(sbsyncPlain: Uint8Array, mid18: Uint8Array): Uint8Array {
  if (mid18.length !== 18) throw new Error("mid18 must be 18 bytes");
  const tlvs = parseSbsyncTlvs(sbsyncPlain);
  const tlv8 = tlvs[8]!;
  if (tlv8.length < 48) throw new Error("sbsync TLV#8 too short");
  const table = new Uint8Array(_P0_RAW);
  for (let i = 0; i < 18; i++) table[i] = (0x17 * (((0xa7 * table[i]! + 0x12) & 0xff) ^ mid18[i]!) + 0x62) & 0xff;
  for (let i = 0; i < 26; i++) table[i] = (table[i]! + _K26[i]!) & 0xff;
  for (let i = 0; i < 48; i++) table[i] = (0x17 * (((0xa7 * table[i]! + 0x12) & 0xff) ^ tlv8[i]!) + 0x62) & 0xff;
  return table;
}

export function x16FromTrawKernel(traw: Uint8Array): Uint8Array {
  let A: any;
  let B: any;
  let C: any;
  let S: any;
  let T: any;
  let data: any;
  let dec: any;
  let enc: any;
  let head26: any;
  let i: any;
  let i0: any;
  let i1: any;
  let i2: any;
  let i3: any;
  let l0: any;
  let l1: any;
  let l10: any;
  let l11: any;
  let l12: any;
  let l13: any;
  let l14: any;
  let l15: any;
  let l16: any;
  let l17: any;
  let l18: any;
  let l19: any;
  let l2: any;
  let l20: any;
  let l21: any;
  let l22: any;
  let l23: any;
  let l24: any;
  let l25: any;
  let l26: any;
  let l27: any;
  let l28: any;
  let l29: any;
  let l3: any;
  let l30: any;
  let l31: any;
  let l32: any;
  let l33: any;
  let l34: any;
  let l35: any;
  let l36: any;
  let l37: any;
  let l38: any;
  let l4: any;
  let l5: any;
  let l6: any;
  let l7: any;
  let l8: any;
  let l9: any;
  let m10: any;
  let m218: any;
  let m29: any;
  let m8: any;
  let maj: any;
  let mux: any;
  let rol1: any;
  let rol3: any;
  let rol8: any;
  let rol8z: any;
  let ror1: any;
  let ror2: any;
  let ror3: any;
  let ror8z: any;
  let t_s10: any;
  data = new Uint8Array(traw);
  if ((data.length !== 256)) {
    throw new Error('traw must be 256 bytes');
  }
  dec = _X16_DEC;
  [rol1, rol3] = [_X16_ROL1, _X16_ROL3];
  [ror1, ror2, ror3] = [_X16_ROR1, _X16_ROR2, _X16_ROR3];
  [rol8, rol8z, ror8z] = [_rol8, _rol8z, _ror8z];
  [maj, mux] = [_maj, _mux];
  head26 = Array.from(data.slice(0, 26), (b) => dec[b]);
  A = Array.from({length: Math.max(0, Math.ceil((319 - 0) / 1))}, (__i, i) => head26[pmod(i, 26)]);
  for (i = 0; i < 1276; i++) {
    i0 = pmod(i, 319);
    i1 = pmod((((i - 13) & 4294967295) >>> 0), 319);
    i2 = pmod((((i - 57) & 4294967295) >>> 0), 319);
    i3 = pmod((((i - 155) & 4294967295) >>> 0), 319);
    A[i0] = ((((((A[i0] ^ rol3[A[i1]]) >>> 0) + ror3[A[i2]]) - ror1[A[i3]]) & 255) >>> 0);
  }
  B = new Uint8Array(_X16_B_INIT);
  C = new Uint8Array(_X16_C_INIT);
  T = _X16_T_DEC;
  l0 = C[((A[102] & 63) >>> 0)];
  C[14] = ((((C[14] ^ maj(C[12], (((l0 * l0) & 255) >>> 0), (((((~C[24]) & 60) >>> 0) | ((C[24] & 107) >>> 0)) >>> 0))) >>> 0) & 255) >>> 0);
  B[59] = (((B[59] - maj(maj(C[33], B[5], 59), B[27], 17)) & 255) >>> 0);
  l1 = B[((A[152] & 63) >>> 0)];
  l2 = T[((A[38] & 63) >>> 0)];
  A[117] = ((((A[117] ^ ((((l2 * 60) + pypowmod(l1, 3, 256)) & 255) >>> 0)) >>> 0) & 255) >>> 0);
  C[20] = (((C[20] + B[15]) & 255) >>> 0);
  A[190] = ((((A[190] ^ 41) >>> 0) & 255) >>> 0);
  B[60] = (((B[60] - mux(B[14], A[108], maj(B[33], C[6], 1))) & 255) >>> 0);
  A[2] = pypowmod(C[25], 4, 256);
  C[56] = (((C[56] + 60) & 255) >>> 0);
  B[37] = 131;
  l3 = B[((A[102] & 63) >>> 0)];
  B[18] = ((((((B[18] ^ ((C[25] & 30) >>> 0)) >>> 0) ^ ((mux(C[11], l3, A[152]) & 225) >>> 0)) >>> 0) & 255) >>> 0);
  l4 = T[((A[254] & 63) >>> 0)];
  B[62] = ((((B[62] - (((l4 + 4) & 60) >>> 0)) + 192) & 255) >>> 0);
  C[15] = A[45];
  A[186] = ((mux(B[12], ((B[33] ^ 210) >>> 0), rol8z(72, A[116])) & 255) >>> 0);
  C[1] = pypowmod(ror8z(89, A[254]), 3, 256);
  l5 = B[((A[69] & 63) >>> 0)];
  C[60] = (((C[60] + ((ror8z(l5, C[60]) | 40) >>> 0)) & 255) >>> 0);
  B[30] = 6;
  l6 = T[((A[82] & 63) >>> 0)];
  B[59] = ((((B[59] ^ C[33]) >>> 0) & 255) >>> 0);
  l7 = T[((B[60] & 63) >>> 0)];
  C[59] = ((((C[59] ^ (((l7 * l7) & 255) >>> 0)) >>> 0) & 255) >>> 0);
  l8 = B[((A[236] & 63) >>> 0)];
  l9 = C[((A[117] & 63) >>> 0)];
  l10 = T[((l9 & 63) >>> 0)];
  l11 = C[((A[233] & 63) >>> 0)];
  B[55] = (((B[55] + (153 * l11)) & 255) >>> 0);
  l12 = T[((A[157] & 63) >>> 0)];
  l13 = B[((A[185] & 63) >>> 0)];
  B[2] = (((((((l13 & 55) >>> 0) | ((A[155] & 200) >>> 0)) >>> 0) * ror8z(97, l12)) & 255) >>> 0);
  l14 = T[((A[26] & 63) >>> 0)];
  C[54] = ((((C[54] ^ ((((maj(l14, B[42], 180) | ((A[199] & 246) >>> 0)) >>> 0) | 8) >>> 0)) >>> 0) & 255) >>> 0);
  l15 = B[((A[36] & 63) >>> 0)];
  C[58] = (((((((l15 ^ 6) >>> 0) & 6) >>> 0) + 98) & 255) >>> 0);
  l16 = B[((A[21] & 63) >>> 0)];
  A[115] = ((((A[115] ^ l16) >>> 0) & 255) >>> 0);
  l17 = B[((A[125] & 63) >>> 0)];
  A[57] = ((((A[57] ^ (((maj(A[32], l17, 207) + 60) & 255) >>> 0)) >>> 0) & 255) >>> 0);
  l18 = C[((A[190] & 63) >>> 0)];
  A[108] = ((((A[108] ^ rol8(l18, 4)) >>> 0) & 255) >>> 0);
  l19 = B[((A[149] & 63) >>> 0)];
  C[7] = ((((((A[141] | rol8z(207, l19)) >>> 0) | 123) >>> 0) & 255) >>> 0);
  C[20] = ((((((C[20] ^ (((A[244] + 41) & 90) >>> 0)) >>> 0) ^ 33) >>> 0) & 255) >>> 0);
  l20 = B[((A[82] & 63) >>> 0)];
  m218 = maj(A[218], B[28], 142);
  A[234] = (((A[234] - maj(((((l20 & 80) >>> 0) | ((C[15] & 175) >>> 0)) >>> 0), maj(m218, B[16], ((l6 ^ 225) >>> 0)), 220)) & 255) >>> 0);
  l21 = C[((A[215] & 63) >>> 0)];
  B[42] = ((((B[42] ^ ((((maj(((l21 | 128) >>> 0), B[15], 84) & 244) >>> 0) | 9) >>> 0)) >>> 0) & 255) >>> 0);
  l22 = C[((A[16] & 63) >>> 0)];
  C[0] = 60;
  l23 = C[((((((l6 ^ 66) >>> 0) & 63) >>> 0) ^ 35) >>> 0)];
  B[20] = ((maj(l23, ((C[15] ^ 207) >>> 0), 246) & 255) >>> 0);
  B[32] = pdiv(C[33], 5);
  l24 = B[((A[104] & 63) >>> 0)];
  B[24] = ((((B[24] ^ pshr(l24, 1)) >>> 0) & 255) >>> 0);
  l25 = C[((A[32] & 63) >>> 0)];
  l26 = C[((A[232] & 63) >>> 0)];
  B[13] = (((B[13] - ((pdiv(C[15], 3) | l26) >>> 0)) & 255) >>> 0);
  A[211] = ((((A[211] ^ A[251]) >>> 0) & 255) >>> 0);
  l27 = C[((A[158] & 63) >>> 0)];
  m10 = ((maj(l10, C[21], ((((A[100] & 204) >>> 0) ^ 17) >>> 0)) ^ 60) >>> 0);
  m29 = maj(A[29], ((pshl(A[216], 1) & 255) >>> 0), m10);
  l28 = T[(((m29 + 60) & 63) >>> 0)];
  l29 = B[((A[123] & 63) >>> 0)];
  l30 = B[((A[113] & 63) >>> 0)];
  l31 = T[((((((l8 & 246) >>> 0) ^ 25) >>> 0) & 55) >>> 0)];
  C[23] = (((C[23] - pdiv(((l31 | l30) >>> 0), 3)) & 255) >>> 0);
  l32 = B[((A[241] & 63) >>> 0)];
  l33 = T[((A[1] & 63) >>> 0)];
  l34 = B[((A[26] & 63) >>> 0)];
  C[31] = (((C[31] - mux(B[49], maj(l33, l32, 18), (((l34 * 3) & 255) >>> 0))) & 255) >>> 0);
  m8 = ((((l8 & 246) >>> 0) ^ 81) >>> 0);
  B[50] = ((((B[50] ^ pypowmod(maj(A[183], m8, 89), 2, 256)) >>> 0) & 255) >>> 0);
  l35 = B[((((C[15] ^ 15) >>> 0) & 63) >>> 0)];
  A[217] = pdiv(l35, 5);
  A[253] = (((A[253] - pdiv(A[98], 10)) & 255) >>> 0);
  A[94] = ((((A[94] ^ ((C[15] & 32) >>> 0)) >>> 0) & 255) >>> 0);
  l36 = T[((A[62] & 63) >>> 0)];
  l37 = T[((A[229] & 63) >>> 0)];
  l38 = C[((((C[15] ^ 15) >>> 0) & 15) >>> 0)];
  t_s10 = (((((l28 * 3) & 130) >>> 0) | ((rol8(l27, 5) & 125) >>> 0)) >>> 0);
  S = [(((((l6 ^ 225) >>> 0) + 151) & 255) >>> 0), (((mux(B[44], 180, l22) + 120) & 255) >>> 0), (((((A[156] + C[25]) - pypowmod(A[168], 3, 256)) + 151) & 255) >>> 0), 102, 120, ((((((-l36) + rol8z((((((A[55] + 240) & 10) >>> 0) | ((m8 & 245) >>> 0)) >>> 0), (B[33] - l29))) + 169) + ((C[15] ^ 207) >>> 0)) & 255) >>> 0), (((A[215] + 120) & 255) >>> 0), (((m218 + 205) & 255) >>> 0), (((((maj(((pshl(l38, 1) & 255) >>> 0), m8, 192) + ((pdiv(((A[229] ^ 255) >>> 0), 5) ^ 89) >>> 0)) + ((l25 & 70) >>> 0)) + 120) & 255) >>> 0), ((((m29 + 4) + m8) & 255) >>> 0), (((34 - t_s10) & 255) >>> 0), (((((((((l37 & 185) >>> 0) | ((rol8z(239, m218) & 70) >>> 0)) >>> 0) ^ 60) >>> 0) + 33) & 255) >>> 0), 93, (((4 + (((~C[15]) & 207) >>> 0)) & 255) >>> 0), 93, (((m10 + 33) & 255) >>> 0)];
  for (i = 0; i < 64; i++) {
    S[((i & 15) >>> 0)] = ((S[((i & 15) >>> 0)] ^ ((B[i] ^ C[i]) >>> 0)) >>> 0);
  }
  for (i = 0; i < 319; i++) {
    S[((i & 15) >>> 0)] = ((S[((i & 15) >>> 0)] ^ A[i]) >>> 0);
  }
  for (i = 0; i < 256; i++) {
    S[((i & 15) >>> 0)] = ((S[((i & 15) >>> 0)] ^ ((((rol1[S[(((i - 7) & 15) >>> 0)]] ^ ror2[S[(((i - 37) & 15) >>> 0)]]) >>> 0) ^ ror3[S[(((i - 177) & 15) >>> 0)]]) >>> 0)) >>> 0);
  }
  enc = _X16_ENC;
  return Uint8Array.from(S, (x) => enc[x]);
}


export function x16FromTraw(traw: Uint8Array): Uint8Array {
  if (!(traw instanceof Uint8Array)) throw new TypeError("traw must be bytes-like");
  if (traw.length !== 256) throw new Error("traw must be 256 bytes");
  return x16FromTrawKernel(traw);
}

export function run439(inr: Uint8Array): Uint8Array {
  if (!(inr instanceof Uint8Array)) throw new TypeError("inr must be bytes-like");
  if (inr.length !== 16) throw new Error("inr must be 16 bytes");
  const [w0, w1, w2, w3] = unpackU32x4(aesEcbEncrypt(_X439_KEY1, inr));
  const b0 = w0;
  const b1 = (w0 ^ w1 ^ w2) >>> 0;
  const b2 = (w1 ^ w2 ^ w3) >>> 0;
  const b3 = (w0 ^ w1 ^ w3) >>> 0;
  const [c0, c1, c2, c3] = aes128EncWords(b0, b1, b2, b3, _X439_RK2);
  const y0 = c1;
  const y1 = (c1 ^ c2 ^ c3) >>> 0;
  const y2 = (c0 ^ c2 ^ c3) >>> 0;
  const y3 = (c0 ^ c1 ^ c2) >>> 0;
  const t0 = _X439_OUT_TAB[0]!, t1 = _X439_OUT_TAB[1]!, t2 = _X439_OUT_TAB[2]!, t3 = _X439_OUT_TAB[3]!;
  return Uint8Array.from([
    t1[(y1 >>> 8) & 0xff]!,
    t0[y3 & 0xff]!,
    t3[y0 >>> 24]!,
    t1[(y3 >>> 8) & 0xff]!,
    t2[(y1 >>> 16) & 0xff]!,
    t0[y0 & 0xff]!,
    t2[(y2 >>> 16) & 0xff]!,
    t0[y2 & 0xff]!,
    t2[(y3 >>> 16) & 0xff]!,
    t1[(y0 >>> 8) & 0xff]!,
    t2[(y0 >>> 16) & 0xff]!,
    t3[y1 >>> 24]!,
    t1[(y2 >>> 8) & 0xff]!,
    t3[y2 >>> 24]!,
    t0[y1 & 0xff]!,
    t3[y3 >>> 24]!,
  ]);
}

export function decrypt408(ciphertext: Uint8Array, keyY: Uint8Array): Uint8Array {
  if (!(ciphertext instanceof Uint8Array) || !(keyY instanceof Uint8Array)) throw new TypeError("decrypt_408 args must be bytes-like");
  if (keyY.length !== 16) throw new Error("Y must be 16 bytes");
  if (ciphertext.length % 16 !== 0) throw new Error("ciphertext length must be a multiple of 16");
  if (ciphertext.length === 0) return new Uint8Array(0);
  const effWords = x408DeriveEffKeyWords(keyY);
  const effKey = new Uint8Array(16);
  for (let i = 0; i < 4; i++) putU32be(effKey, i * 4, effWords[i]!);
  return aesCbcDecrypt(effKey, _X_IV, ciphertext);
}

export interface SubKeyBagResult {
  h2: Uint8Array;
  h3: Uint8Array;
  inr: Uint8Array;
  Y: Uint8Array;
  Xraw: Uint8Array;
}

export function decryptSubkeyBag(subkeybag: Uint8Array, sbsyncPlain: Uint8Array, dsid: bigint | number, mid18: Uint8Array): SubKeyBagResult {
  const bag = subkeybag;
  if (bag.length < 8 || bag[0] !== 0 || bag[1] !== 8 || bag[2] !== 0 || bag[3] !== 9 || (bag.length - 8) % 16 !== 0) {
    throw new Error("invalid subKeyBag framing");
  }
  const traw = trawFromSbsync(sbsyncPlain, mid18);
  const xraw = x16FromTraw(traw);
  const tPlain = affineD(traw);
  const sPlain = concat(affineD(xraw), tPlain.slice(16, 255));
  const dsidPrefix = new Uint8Array(8);
  putU64be(dsidPrefix, 0, BigInt(dsid));
  const digest = md5(concat(dsidPrefix, sPlain));
  const inr = new Uint8Array(16);
  for (let i = 0; i < 16; i++) inr[i] = digest[i]! ^ _INR_MASK[i]!;
  const keyY = run439(inr);
  const plaintext = decrypt408(bag.slice(8), keyY);
  const pad = plaintext[0]!;
  if (pad < 1 || pad > plaintext.length - 1) throw new Error("invalid 408230 padding length");
  const h2Len = plaintext.length - 1 - pad;
  const h2 = plaintext.slice(1, 1 + h2Len);
  if (h2.length < 4 || h2[0] !== 0 || h2[1] !== 8 || h2[2] !== 0 || h2[3] !== 9) {
    throw new Error("decrypted h2 header mismatch");
  }
  if (h2.length < 20) throw new Error("h2 HMAC verification failed");
  const mac = hmacSha1(_H2_MAC_KEY, h2.slice(0, h2.length - 20));
  if (!equal(mac, h2.slice(h2.length - 20))) throw new Error("h2 HMAC verification failed");
  const h3 = h2.slice(4, h2.length - 20);
  return { h2, h3, inr, Y: keyY, Xraw: xraw };
}

export function deriveH3AccountFields(h3: Uint8Array, androidId: string): [Uint8Array, Uint8Array] | null {
  return sidsDeriveH3AccountFields(h3, androidId);
}

export const classicKeybag = {
  parseSbsyncTlvs,
  trawFromSbsync,
  x16FromTraw,
  run439,
  decrypt408,
  decryptSubkeyBag,
  deriveH3AccountFields,
};
