// Pure-TS port of Hiro@e3e24da hiro/classic.py:
// Classic sinf2 parsing, VM #1/#2/#3 key derivation, asset selection and chunk verification.
// No real account seed is embedded; callers supply a per-account seed / ClassicSeedProvider.

import { INV_SBOX, SBOX, md5 } from "../crypto/index.js";
import { concat, fromHex, putU32be, toHex, u32be, utf8 } from "../util/bytes.js";
import { CoreError } from "../util/errors.js";
import {
  _AUD_CA,
  _AUD_CB,
  _AUD_DRK_C0_176,
  _AUD_DRK_SPECS396,
  _AUD_GROUPS11,
  _AUD_M_INV,
  _AUD_PERM304_PACKED,
  _AUD_SEED_MASK384,
  _TEXT_CA,
  _TEXT_CB,
  _TEXT_EQ_MAP,
  _TEXT_K4,
  _TEXT_M_INV,
  _TEXT_PERM,
  _TEXT_RAW_COLS,
  _TEXT_S5_ROUNDS,
  _VID_BASE_RK,
  _VID_C1,
  _VID_G_MASK,
  _VID_K0_FLAT,
  _VID_M_COLS,
  _VID_M_INV,
  _VID_PERM_RAW,
  _VID_RK_DEPS_RAW,
  VIDEO_FLAVOR_META,
  VIDEO_FLAVOR_ORDER,
  VIDEO_QUALITIES,
  VIDEO_QUALITY_ALIASES,
} from "./classic-tables.js";

export { VIDEO_FLAVOR_META, VIDEO_FLAVOR_ORDER, VIDEO_QUALITIES, VIDEO_QUALITY_ALIASES };

export const CLASSIC_TRACK_HANDLERS: Record<string, string> = {
  audio: "soun",
  video: "vide",
  subtitle: "clcp",
};

const MASK32 = 0xffffffff;
const TT_TEXT = 0x23;
const TT_AUDIO = 0x24;
const TT_VIDEO = 0x25;
const TT_TO_TRACK: Record<number, string> = {
  [TT_VIDEO]: "video",
  [TT_AUDIO]: "audio",
  [TT_TEXT]: "subtitle",
};
const IV_TAG = Uint8Array.from([0x04, 0x10]);
const SINF_BLOCK_TAG = Uint8Array.from([0x04, 0x82, 0x01, 0x5c]);
const SINF_PREAMBLE_RESERVED = Uint8Array.from([0, 0, 0, 0]);
const PKCS7_DATA_OID = Uint8Array.from([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);
const RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

function classicError(message: string, op = "fairplay.classic"): CoreError {
  return new CoreError("crypto", op, message);
}

function xtime(a: number): number {
  return ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff;
}

function gmul(a: number, b: number): number {
  let r = 0;
  let aa = a & 0xff;
  let bb = b & 0xff;
  for (let i = 0; i < 8; i++) {
    if (bb & 1) r ^= aa;
    aa = xtime(aa);
    bb >>>= 1;
  }
  return r & 0xff;
}

function mcWord(w: number): number {
  const b0 = (w >>> 24) & 0xff;
  const b1 = (w >>> 16) & 0xff;
  const b2 = (w >>> 8) & 0xff;
  const b3 = w & 0xff;
  return (
    (((gmul(b0, 2) ^ gmul(b1, 3) ^ b2 ^ b3) << 24) |
      ((b0 ^ gmul(b1, 2) ^ gmul(b2, 3) ^ b3) << 16) |
      ((b0 ^ b1 ^ gmul(b2, 2) ^ gmul(b3, 3)) << 8) |
      (gmul(b0, 3) ^ b1 ^ b2 ^ gmul(b3, 2))) >>> 0
  );
}

function imcWord(w: number): number {
  const b0 = (w >>> 24) & 0xff;
  const b1 = (w >>> 16) & 0xff;
  const b2 = (w >>> 8) & 0xff;
  const b3 = w & 0xff;
  return (
    (((gmul(b0, 14) ^ gmul(b1, 11) ^ gmul(b2, 13) ^ gmul(b3, 9)) << 24) |
      ((gmul(b0, 9) ^ gmul(b1, 14) ^ gmul(b2, 11) ^ gmul(b3, 13)) << 16) |
      ((gmul(b0, 13) ^ gmul(b1, 9) ^ gmul(b2, 14) ^ gmul(b3, 11)) << 8) |
      (gmul(b0, 11) ^ gmul(b1, 13) ^ gmul(b2, 9) ^ gmul(b3, 14))) >>> 0
  );
}

function aes128Expand(key16: Uint8Array): number[][] {
  const w: number[] = [];
  for (let i = 0; i < 4; i++) w.push(u32be(key16, i * 4));
  for (let i = 4; i < 44; i++) {
    let t = w[i - 1]!;
    if (i % 4 === 0) {
      t = (((t << 8) & MASK32) | (t >>> 24)) >>> 0;
      t = (
        ((SBOX[(t >>> 24) & 255]! << 24) |
          (SBOX[(t >>> 16) & 255]! << 16) |
          (SBOX[(t >>> 8) & 255]! << 8) |
          SBOX[t & 255]!) >>>
        0
      );
      t = (t ^ (RCON[i / 4 - 1]! << 24)) >>> 0;
    }
    w.push((w[i - 4]! ^ t) >>> 0);
  }
  const out: number[][] = [];
  for (let r = 0; r < 11; r++) out.push(w.slice(4 * r, 4 * r + 4));
  return out;
}

function aes128EqDecSchedule(key16: Uint8Array): number[][] {
  const rk = aes128Expand(key16);
  return [rk[0]!, [imcWord(rk[1]![0]!), imcWord(rk[1]![1]!), imcWord(rk[1]![2]!), imcWord(rk[1]![3]!)], [imcWord(rk[2]![0]!), imcWord(rk[2]![1]!), imcWord(rk[2]![2]!), imcWord(rk[2]![3]!)], [imcWord(rk[3]![0]!), imcWord(rk[3]![1]!), imcWord(rk[3]![2]!), imcWord(rk[3]![3]!)], [imcWord(rk[4]![0]!), imcWord(rk[4]![1]!), imcWord(rk[4]![2]!), imcWord(rk[4]![3]!)], [imcWord(rk[5]![0]!), imcWord(rk[5]![1]!), imcWord(rk[5]![2]!), imcWord(rk[5]![3]!)], [imcWord(rk[6]![0]!), imcWord(rk[6]![1]!), imcWord(rk[6]![2]!), imcWord(rk[6]![3]!)], [imcWord(rk[7]![0]!), imcWord(rk[7]![1]!), imcWord(rk[7]![2]!), imcWord(rk[7]![3]!)], [imcWord(rk[8]![0]!), imcWord(rk[8]![1]!), imcWord(rk[8]![2]!), imcWord(rk[8]![3]!)], [imcWord(rk[9]![0]!), imcWord(rk[9]![1]!), imcWord(rk[9]![2]!), imcWord(rk[9]![3]!)], rk[10]!];
}

function bswap32(w: number): number {
  return (((w & 0xff) << 24) | ((w & 0xff00) << 8) | ((w & 0xff0000) >>> 8) | ((w >>> 24) & 0xff)) >>> 0;
}

function mat8Apply(cols: readonly number[], x: number): number {
  let out = 0;
  for (let i = 0; i < 8; i++) if (((x >>> i) & 1) !== 0) out ^= cols[i]!;
  return out & 0xff;
}

function applyUniform8(cols: readonly number[], w: number): number {
  return (
    ((mat8Apply(cols, (w >>> 24) & 255) << 24) |
      (mat8Apply(cols, (w >>> 16) & 255) << 16) |
      (mat8Apply(cols, (w >>> 8) & 255) << 8) |
      mat8Apply(cols, w & 255)) >>>
    0
  );
}

function applyDiag8(matsByShift: Record<number, readonly number[]>, w: number): number {
  return (
    ((mat8Apply(matsByShift[24]!, (w >>> 24) & 255) << 24) |
      (mat8Apply(matsByShift[16]!, (w >>> 16) & 255) << 16) |
      (mat8Apply(matsByShift[8]!, (w >>> 8) & 255) << 8) |
      mat8Apply(matsByShift[0]!, w & 255)) >>>
    0
  );
}

// ---- sinf2 parsing ----

type DerTlv = [tag: number, valStart: number, valEnd: number, nextPos: number];

function readDerTlv(data: Uint8Array, pos: number, end: number): DerTlv | null {
  if (pos + 2 > end) return null;
  const tag = data[pos]!;
  const lb = data[pos + 1]!;
  let off = pos + 2;
  let length: number;
  if (lb < 0x80) {
    length = lb;
  } else {
    const n = lb & 0x7f;
    if (n === 0 || n > 4 || off + n > end) return null;
    let len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + data[off + i]!;
    length = len;
    off += n;
  }
  const valEnd = off + length;
  if (valEnd > end) return null;
  return [tag, off, valEnd, valEnd];
}

function iterDerChildren(data: Uint8Array, start: number, end: number): Array<[number, number, number]> {
  const items: Array<[number, number, number]> = [];
  let pos = start;
  while (pos < end) {
    const tlv = readDerTlv(data, pos, end);
    if (tlv === null) return [];
    const [tag, vs, ve, next] = tlv;
    items.push([tag, vs, ve]);
    pos = next;
  }
  return items;
}

export interface Sinf2DerMetadata {
  isPkcs7: boolean;
  fourcc: Uint8Array | null;
  userId: bigint | null;
  iv16: Uint8Array | null;
}

export function parseSinf2DerMetadata(data: Uint8Array): Sinf2DerMetadata {
  let derStart = 0;
  if (data.length >= 26 && data[4] === 0x55 && data[5] === 0x55 && data[6] === 0x49 && data[7] === 0x44 && data[24] === 0x30) {
    derStart = 24;
  } else if (data.length === 0 || data[0] !== 0x30) {
    return { isPkcs7: false, fourcc: null, userId: null, iv16: null };
  }
  const outer = readDerTlv(data, derStart, data.length);
  if (outer === null || outer[0] !== 0x30) return { isPkcs7: false, fourcc: null, userId: null, iv16: null };
  const ciChildren = iterDerChildren(data, outer[1], outer[2]);
  if (ciChildren.length < 2 || ciChildren[1]![0] !== 0xa0) {
    return { isPkcs7: false, fourcc: null, userId: null, iv16: null };
  }
  const sdTlv = readDerTlv(data, ciChildren[1]![1], ciChildren[1]![2]);
  if (sdTlv === null || sdTlv[0] !== 0x30) return { isPkcs7: false, fourcc: null, userId: null, iv16: null };

  let innerSet: [number, number] | null = null;
  for (const [tag, vs, ve] of iterDerChildren(data, sdTlv[1], sdTlv[2])) {
    if (tag !== 0x30) continue;
    const ecChildren = iterDerChildren(data, vs, ve);
    if (
      ecChildren.length >= 2 &&
      ecChildren[0]![0] === 0x06 &&
      bytesEqual(data.subarray(ecChildren[0]![1], ecChildren[0]![2]), PKCS7_DATA_OID) &&
      ecChildren[1]![0] === 0xa0
    ) {
      const octTlv = readDerTlv(data, ecChildren[1]![1], ecChildren[1]![2]);
      if (octTlv === null || octTlv[0] !== 0x04) continue;
      const setTlv = readDerTlv(data, octTlv[1], octTlv[2]);
      if (setTlv !== null && setTlv[0] === 0x31) {
        innerSet = [setTlv[1], setTlv[2]];
        break;
      }
    }
  }
  if (innerSet === null) return { isPkcs7: false, fourcc: null, userId: null, iv16: null };

  for (const [tag, vs, ve] of iterDerChildren(data, innerSet[0], innerSet[1])) {
    if (tag !== 0x30) continue;
    const rec = iterDerChildren(data, vs, ve);
    if (rec.length < 3 || rec[0]![0] !== 0x02 || rec[1]![0] !== 0x02 || rec[2]![0] !== 0x04) continue;
    let recType = 0;
    for (let i = rec[0]![1]; i < rec[0]![2]; i++) recType = recType * 256 + data[i]!;
    let recVer = 0;
    for (let i = rec[1]![1]; i < rec[1]![2]; i++) recVer = recVer * 256 + data[i]!;
    if (recType !== 1 || recVer !== 1) continue;
    const metaTlv = readDerTlv(data, rec[2]![1], rec[2]![2]);
    if (metaTlv === null || metaTlv[0] !== 0x30) return { isPkcs7: true, fourcc: null, userId: null, iv16: null };
    const fields = iterDerChildren(data, metaTlv[1], metaTlv[2]);
    if (fields.length < 2 || fields[0]![0] !== 0x02 || fields[1]![0] !== 0x02) {
      return { isPkcs7: true, fourcc: null, userId: null, iv16: null };
    }
    const fourcc = data.slice(fields[0]![1], fields[0]![2]);
    let userId = 0n;
    for (let i = fields[1]![1]; i < fields[1]![2]; i++) userId = userId * 256n + BigInt(data[i]!);
    let iv16: Uint8Array | null = null;
    for (let i = fields.length - 1; i >= 0; i--) {
      const f = fields[i]!;
      if (f[0] === 0x04 && f[2] - f[1] === 16) {
        iv16 = data.slice(f[1], f[2]);
        break;
      }
    }
    return { isPkcs7: true, fourcc, userId, iv16 };
  }
  return { isPkcs7: true, fourcc: null, userId: null, iv16: null };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function findBytes(data: Uint8Array, needle: Uint8Array, start = 0): number {
  outer: for (let i = start; i + needle.length <= data.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (data[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function rfindBytes(data: Uint8Array, needle: Uint8Array, end: number): number {
  outer: for (let i = Math.min(end, data.length) - needle.length; i >= 0; i--) {
    for (let j = 0; j < needle.length; j++) {
      if (data[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

export function findSinfBlock(data: Uint8Array): { pos: number; tt: number | null } {
  let firstValid = -1;
  let start = 0;
  while (true) {
    const pos = findBytes(data, SINF_BLOCK_TAG, start);
    if (pos < 0 || pos + 352 > data.length) break;
    if (firstValid < 0) firstValid = pos;
    if (!bytesEqual(data.subarray(pos + 8, pos + 12), SINF_PREAMBLE_RESERVED)) {
      start = pos + 1;
      continue;
    }
    const tt = u32be(data, pos + 4);
    if (tt in TT_TO_TRACK) return { pos, tt };
    start = pos + 1;
  }
  return { pos: firstValid, tt: null };
}

export function ivFromSinf2(sinf2Bytes: Uint8Array): Uint8Array {
  const data = sinf2Bytes;
  const meta = parseSinf2DerMetadata(data);
  if (meta.isPkcs7) {
    if (meta.iv16 !== null) return meta.iv16;
    throw classicError("sinf2 PKCS#7 metadata does not contain a 16-byte IV");
  }
  const block = findSinfBlock(data);
  let last: number;
  if (block.pos >= 0) last = rfindBytes(data, IV_TAG, block.pos);
  else last = rfindBytes(data, IV_TAG, data.length);
  if (last < 0) throw classicError("sinf2 does not contain a 16-byte IV marker (04 10)");
  const iv = data.slice(last + 2, last + 18);
  if (iv.length !== 16) throw classicError("sinf2 IV block is shorter than 16 bytes");
  return iv;
}

export function sinf2KeyId(sinf2Bytes: Uint8Array): Uint8Array | null {
  const { pos } = findSinfBlock(sinf2Bytes);
  if (pos < 0 || pos + 352 > sinf2Bytes.length) return null;
  return sinf2Bytes.slice(pos + 12, pos + 16);
}

export function sinf2TrackType(sinf2Bytes: Uint8Array): number | null {
  return findSinfBlock(sinf2Bytes).tt;
}

export function parseVideoSinf2(sinf2Bytes: Uint8Array): [Uint8Array, Uint8Array] {
  const data = sinf2Bytes;
  const { pos } = findSinfBlock(data);
  if (pos >= 0 && pos + 352 <= data.length) {
    return [data.slice(pos + 16, pos + 32), data.slice(pos + 32, pos + 352)];
  }
  if (data.length < 0x3b9) throw classicError("video sinf2 payload is too short");
  return [data.slice(0x399, 0x3a9), data.slice(0x3a9)];
}

export function parseAudioSinf2(sinf2Bytes: Uint8Array): [Uint8Array, Uint8Array, Uint8Array] {
  const data = sinf2Bytes;
  const iv = ivFromSinf2(data);
  const { pos } = findSinfBlock(data);
  if (pos < 0 || pos + 352 > data.length) {
    throw classicError("audio sinf2 does not contain a complete 04 82 01 5c block");
  }
  return [iv, data.slice(pos + 16, pos + 32), data.slice(pos + 32, pos + 352)];
}

// ---- Video VM tables / derivation ----

function pyPowMod(a: number, b: number, m: number): number {
  let base = ((a % m) + m) % m;
  let e = b;
  let r = 1;
  while (e > 0) {
    if (e & 1) r = (r * base) % m;
    base = (base * base) % m;
    e >>= 1;
  }
  return ((r % m) + m) % m;
}

const _VID_SPN_SBOX = new Uint8Array(256);
for (let x = 0; x < 256; x++) {
  const t = (((197 - 209 * ((x + 38) & 0xff)) + 131 * ((x ^ 18) * ((x + 38) & 0xff))) & 0xff) ^ ((85 * pyPowMod(x, 6, 256)) & 0xff);
  _VID_SPN_SBOX[x] = t & 0xff;
}
const _VID_K0_BLOCKS: Uint8Array[] = [];
for (let i = 0; i < 23; i++) _VID_K0_BLOCKS.push(_VID_K0_FLAT.slice(16 * i, 16 * i + 16));
const _VID_RK_DEPS: Array<[number, number]> = [];
for (let j = 0; j < 176; j++) {
  const a = _VID_RK_DEPS_RAW[4 * j]! | (_VID_RK_DEPS_RAW[4 * j + 1]! << 8);
  const b = _VID_RK_DEPS_RAW[4 * j + 2]! | (_VID_RK_DEPS_RAW[4 * j + 3]! << 8);
  _VID_RK_DEPS.push([a, b]);
}
const _VID_PERM: number[] = [];
for (let i = 0; i < 304; i++) {
  _VID_PERM.push(_VID_PERM_RAW[2 * i]! | (_VID_PERM_RAW[2 * i + 1]! << 8));
}
const _VID_INV_M: Uint8Array[] = [];
for (const cols of _VID_M_COLS) {
  const lut = new Uint8Array(256);
  for (let x = 0; x < 256; x++) {
    let y = 0;
    for (let b = 0; b < 8; b++) if (((x >>> b) & 1) !== 0) y ^= cols[b]!;
    lut[y] = x;
  }
  _VID_INV_M.push(lut);
}
const _VID_AES_INV_SBOX = INV_SBOX;
const _VID_TD0 = new Uint32Array(256);
const _VID_TD1 = new Uint32Array(256);
const _VID_TD2 = new Uint32Array(256);
const _VID_TD3 = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  const s = _VID_AES_INV_SBOX[i]!;
  const m14 = gmul(s, 14);
  const m9 = gmul(s, 9);
  const m13 = gmul(s, 13);
  const m11 = gmul(s, 11);
  _VID_TD0[i] = ((m14 << 24) | (m9 << 16) | (m13 << 8) | m11) >>> 0;
  _VID_TD1[i] = ((m11 << 24) | (m14 << 16) | (m9 << 8) | m13) >>> 0;
  _VID_TD2[i] = ((m13 << 24) | (m11 << 16) | (m14 << 8) | m9) >>> 0;
  _VID_TD3[i] = ((m9 << 24) | (m13 << 16) | (m11 << 8) | m14) >>> 0;
}

type RkWords = [number, number, number, number];
const _VID_RK_CACHE = new Map<string, RkWords[]>();

function vidDeriveRksEqWords(seed384: Uint8Array): RkWords[] {
  const cacheKey = toHex(seed384);
  const cached = _VID_RK_CACHE.get(cacheKey);
  if (cached) return cached;
  const sbox = _VID_SPN_SBOX;
  const c1 = _VID_C1;
  const k0Blocks = _VID_K0_BLOCKS;
  const d80 = new Uint8Array(400);
  d80.set(seed384, 0);
  for (let k = 1; k < 24; k++) {
    let kCur = new Uint8Array(16);
    if (k === 1) {
      const p0 = seed384[0]!;
      for (let i = 0; i < 16; i++) kCur[i] = ((i === 0 ? p0 : p0 ^ seed384[i]!) ^ c1[i]!) & 0xff;
      d80.set(kCur, 384);
    } else {
      const off = 16 * (k - 1);
      const pk0 = k0Blocks[k - 2]!;
      for (let i = 0; i < 16; i++) kCur[i] = seed384[off + i]! ^ pk0[i]!;
    }
    const rks: Uint8Array[] = [k0Blocks[k - 1]!, kCur];
    for (let r = 0; r < 6; r++) {
      const next = new Uint8Array(16);
      for (let i = 0; i < 16; i++) {
        next[i] = ((kCur[(i + 7) & 15]! ^ kCur[(i + 10) & 15]!) + kCur[(i + 6) & 15]! - kCur[(i + 3) & 15]!) & 0xff;
      }
      kCur = next;
      rks.push(kCur);
    }
    const base = 16 * k;
    let s0 = seed384[base]!, s1 = seed384[base + 1]!, s2 = seed384[base + 2]!, s3 = seed384[base + 3]!;
    let s4 = seed384[base + 4]!, s5 = seed384[base + 5]!, s6 = seed384[base + 6]!, s7 = seed384[base + 7]!;
    let s8 = seed384[base + 8]!, s9 = seed384[base + 9]!, s10 = seed384[base + 10]!, s11 = seed384[base + 11]!;
    let s12 = seed384[base + 12]!, s13 = seed384[base + 13]!, s14 = seed384[base + 14]!, s15 = seed384[base + 15]!;
    for (let r = 0; r < 7; r++) {
      const rk = rks[r]!;
      const x0 = s0 ^ rk[0]!, x1 = s1 ^ rk[1]!, x2 = s2 ^ rk[2]!, x3 = s3 ^ rk[3]!;
      const x4 = s4 ^ rk[4]!, x5 = s5 ^ rk[5]!, x6 = s6 ^ rk[6]!, x7 = s7 ^ rk[7]!;
      const x8 = s8 ^ rk[8]!, x9 = s9 ^ rk[9]!, x10 = s10 ^ rk[10]!, x11 = s11 ^ rk[11]!;
      const x12 = s12 ^ rk[12]!, x13 = s13 ^ rk[13]!, x14 = s14 ^ rk[14]!, x15 = s15 ^ rk[15]!;
      s0 = sbox[x0 ^ x4 ^ x8]!;
      s1 = sbox[x4 ^ x12]!;
      s2 = sbox[x8 ^ x12]!;
      s3 = sbox[x12]!;
      s4 = sbox[x1 ^ x5 ^ x9]!;
      s5 = sbox[x5 ^ x13]!;
      s6 = sbox[x9 ^ x13]!;
      s7 = sbox[x13]!;
      s8 = sbox[x2 ^ x6 ^ x10]!;
      s9 = sbox[x6 ^ x14]!;
      s10 = sbox[x10 ^ x14]!;
      s11 = sbox[x14]!;
      s12 = sbox[x3 ^ x7 ^ x11]!;
      s13 = sbox[x7 ^ x15]!;
      s14 = sbox[x11 ^ x15]!;
      s15 = sbox[x15]!;
    }
    const rk7 = rks[7]!;
    d80[base] = s0 ^ rk7[0]!;
    d80[base + 1] = s1 ^ rk7[1]!;
    d80[base + 2] = s2 ^ rk7[2]!;
    d80[base + 3] = s3 ^ rk7[3]!;
    d80[base + 4] = s4 ^ rk7[4]!;
    d80[base + 5] = s5 ^ rk7[5]!;
    d80[base + 6] = s6 ^ rk7[6]!;
    d80[base + 7] = s7 ^ rk7[7]!;
    d80[base + 8] = s8 ^ rk7[8]!;
    d80[base + 9] = s9 ^ rk7[9]!;
    d80[base + 10] = s10 ^ rk7[10]!;
    d80[base + 11] = s11 ^ rk7[11]!;
    d80[base + 12] = s12 ^ rk7[12]!;
    d80[base + 13] = s13 ^ rk7[13]!;
    d80[base + 14] = s14 ^ rk7[14]!;
    d80[base + 15] = s15 ^ rk7[15]!;
  }
  const baseRk = _VID_BASE_RK;
  const rkDeps = _VID_RK_DEPS;
  const invM = _VID_INV_M;
  const rkBytes = new Uint8Array(176);
  for (let j = 0; j < 176; j++) {
    const [i1, i2] = rkDeps[j]!;
    let v = baseRk[j]! ^ d80[i1]!;
    if (i2) v ^= d80[i2]!;
    rkBytes[j] = invM[j & 7]![v]!;
  }
  const rkWords: RkWords[] = [];
  for (let r = 0; r < 11; r++) {
    rkWords.push([
      u32be(rkBytes, 16 * r),
      u32be(rkBytes, 16 * r + 4),
      u32be(rkBytes, 16 * r + 8),
      u32be(rkBytes, 16 * r + 12),
    ]);
  }
  if (_VID_RK_CACHE.size < 64) _VID_RK_CACHE.set(cacheKey, rkWords);
  return rkWords;
}

function vidAesCbcDecrypt(iv16: Uint8Array, body320: Uint8Array, rks: RkWords[]): Uint8Array {
  const td0 = _VID_TD0, td1 = _VID_TD1, td2 = _VID_TD2, td3 = _VID_TD3;
  const invS = _VID_AES_INV_SBOX;
  const [rk10_0, rk10_1, rk10_2, rk10_3] = rks[10]!;
  const [rk0_0, rk0_1, rk0_2, rk0_3] = rks[0]!;
  let p0 = u32be(iv16, 0), p1 = u32be(iv16, 4), p2 = u32be(iv16, 8), p3 = u32be(iv16, 12);
  const out = new Uint8Array(320);
  for (let off = 0; off < 320; off += 16) {
    const c0 = u32be(body320, off), c1 = u32be(body320, off + 4), c2 = u32be(body320, off + 8), c3 = u32be(body320, off + 12);
    let s0 = (c0 ^ rk10_0) >>> 0, s1 = (c1 ^ rk10_1) >>> 0, s2 = (c2 ^ rk10_2) >>> 0, s3 = (c3 ^ rk10_3) >>> 0;
    for (let r = 9; r > 0; r--) {
      const rk = rks[r]!;
      const t0 = (td0[s0 >>> 24]! ^ td1[(s3 >>> 16) & 0xff]! ^ td2[(s2 >>> 8) & 0xff]! ^ td3[s1 & 0xff]! ^ rk[0]!) >>> 0;
      const t1 = (td0[s1 >>> 24]! ^ td1[(s0 >>> 16) & 0xff]! ^ td2[(s3 >>> 8) & 0xff]! ^ td3[s2 & 0xff]! ^ rk[1]!) >>> 0;
      const t2 = (td0[s2 >>> 24]! ^ td1[(s1 >>> 16) & 0xff]! ^ td2[(s0 >>> 8) & 0xff]! ^ td3[s3 & 0xff]! ^ rk[2]!) >>> 0;
      const t3 = (td0[s3 >>> 24]! ^ td1[(s2 >>> 16) & 0xff]! ^ td2[(s1 >>> 8) & 0xff]! ^ td3[s0 & 0xff]! ^ rk[3]!) >>> 0;
      s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    const w0 = (((invS[s0 >>> 24]! << 24) | (invS[(s3 >>> 16) & 0xff]! << 16) | (invS[(s2 >>> 8) & 0xff]! << 8) | invS[s1 & 0xff]!) ^ rk0_0 ^ p0) >>> 0;
    const w1 = (((invS[s1 >>> 24]! << 24) | (invS[(s0 >>> 16) & 0xff]! << 16) | (invS[(s3 >>> 8) & 0xff]! << 8) | invS[s2 & 0xff]!) ^ rk0_1 ^ p1) >>> 0;
    const w2 = (((invS[s2 >>> 24]! << 24) | (invS[(s1 >>> 16) & 0xff]! << 16) | (invS[(s0 >>> 8) & 0xff]! << 8) | invS[s3 & 0xff]!) ^ rk0_2 ^ p2) >>> 0;
    const w3 = (((invS[s3 >>> 24]! << 24) | (invS[(s2 >>> 16) & 0xff]! << 16) | (invS[(s1 >>> 8) & 0xff]! << 8) | invS[s0 & 0xff]!) ^ rk0_3 ^ p3) >>> 0;
    putU32be(out, off, w0);
    putU32be(out, off + 4, w1);
    putU32be(out, off + 8, w2);
    putU32be(out, off + 12, w3);
    p0 = c0; p1 = c1; p2 = c2; p3 = c3;
  }
  return out;
}

function requireSlotSeed(seed: Uint8Array | null | undefined): Uint8Array {
  if (!seed) {
    throw classicError(
      "Classic media seed is not configured for this account (provide IC-Info.sids + device.json or a 384B seed)",
    );
  }
  if (seed.length !== 384 && seed.length !== 512) throw classicError("media d80 seed must be 384 bytes");
  if (seed.length === 512) return seed.slice(0, 384);
  const out = new Uint8Array(512);
  out.set(seed, 0);
  return out;
}

export function runVideoVm(
  sinfIv: Uint8Array,
  sinfBody: Uint8Array,
  seed?: Uint8Array | null,
  _d80?: Uint8Array | null,
): { data: Uint8Array; steps: number } {
  const iv = sinfIv;
  const body = sinfBody;
  const slotSeed = requireSlotSeed(seed ?? _d80);
  if (iv.length !== 16) throw new Error(`sinf_iv must be 16 bytes, got ${iv.length}`);
  if (body.length < 320) throw new Error(`sinf_body must be at least 320 bytes, got ${body.length}`);
  const rks = vidDeriveRksEqWords(slotSeed.slice(0, 384));
  const p = vidAesCbcDecrypt(iv, body.subarray(0, 320), rks);
  let a = (u32be(p, 0) ^ 0x0b92c955) >>> 0;
  let bSt = (u32be(p, 4) ^ 0x748fa032) >>> 0;
  let cSt = (u32be(p, 8) ^ 0x9e27ba6e) >>> 0;
  let dSt = (u32be(p, 12) ^ 0x9aae2b07) >>> 0;
  const stream = new Uint8Array(304);
  for (let i = 0; i < 19; i++) {
    const b = (bSt & 0xf64049fb) >>> 0;
    const c = (cSt & 0xfd89a22f) >>> 0;
    const d = (dSt | 0x3e5ab83a) >>> 0;
    const t = Math.imul(((b - c + d + 0x8482aedc) >>> 0), 0x9bae79bf) >>> 0;
    const aPlus = (a + 0x9b652ba8) >>> 0;
    const x = (aPlus ^ t ^ 0x44b77984) >>> 0;
    const a1 = (x + aPlus) >>> 0;
    const c1 = (c - x) >>> 0;
    const d1 = (d ^ x) >>> 0;
    const o = (((((x ^ c1) ^ 0x5e1abeb5) - d1 - a1) >>> 0) + 0x08a40bf3) >>> 0;
    a = o;
    bSt = (o ^ c1) >>> 0;
    cSt = (d1 - o) >>> 0;
    dSt = (a1 - o) >>> 0;
    putU32be(stream, 16 * i, a);
    putU32be(stream, 16 * i + 4, bSt);
    putU32be(stream, 16 * i + 8, cSt);
    putU32be(stream, 16 * i + 12, dSt);
  }
  const state = new Uint8Array(320);
  for (let i = 0; i < 16; i++) state[i] = p[i]! ^ 0x28;
  for (let j = 0; j < 304; j++) state[16 + j] = p[_VID_PERM[j]!]! ^ stream[j]! ^ 0x28;
  return { data: state, steps: 0 };
}

function d98PairIndices(r: number, j: number): [number, number] {
  const w0 = 4 + (10 - r) * 4 + j;
  let w1: number;
  if (r >= 7) w1 = 48 + (10 - r) * 4 + j;
  else if (r <= 1) w1 = 64 + (1 - r) * 4 + j;
  else w1 = 76 + j;
  return [w0, w1];
}

function d98ToX44(d98Bytes: Uint8Array): number[][] {
  const dw: number[] = [];
  for (let i = 0; i < 80; i++) {
    const o = 4 * i;
    dw.push((d98Bytes[o]! | (d98Bytes[o + 1]! << 8) | (d98Bytes[o + 2]! << 16) | (d98Bytes[o + 3]! << 24)) >>> 0);
  }
  const out: number[][] = [];
  for (let r = 0; r < 11; r++) {
    const row: number[] = [];
    for (let j = 0; j < 4; j++) {
      const [i0, i1] = d98PairIndices(r, j);
      row.push((bswap32((dw[i0]! ^ dw[i1]!) >>> 0) ^ _VID_G_MASK[r]![j]!) >>> 0);
    }
    out.push(row);
  }
  return out;
}

export function d98ToK0(d98Bytes: Uint8Array): Uint8Array {
  const x44 = d98ToX44(d98Bytes);
  const cols192: number[][] = [];
  for (let col = 0; col < 8; col++) {
    for (let row = 0; row < 8; row++) {
      const eBasis = new Array<number>(8).fill(0);
      eBasis[col] = 1 << row;
      const diag = (w: number) => applyDiag8(_VID_M_INV, applyUniform8(eBasis, w));
      const dk0 = [0, 1, 2, 3].map((j) => diag(x44[0]![j]!));
      const dk1 = [0, 1, 2, 3].map((j) => diag(x44[1]![j]!));
      const dk9 = [0, 1, 2, 3].map((j) => diag(x44[9]![j]!));
      const dk10 = [0, 1, 2, 3].map((j) => diag(x44[10]![j]!));
      const k1 = dk1.map(mcWord);
      const k9 = dk9.map(mcWord);
      const eqs: number[] = [];
      for (let j = 1; j < 4; j++) eqs.push((k1[j]! ^ dk0[j]! ^ k1[j - 1]!) >>> 0);
      for (let j = 1; j < 4; j++) eqs.push((dk10[j]! ^ k9[j]! ^ dk10[j - 1]!) >>> 0);
      // 6 words * 32 bits = 192 rows; store rows as bit-packed columns later.
      cols192.push(eqs);
    }
  }
  const rows: Uint8Array[] = [];
  for (let r = 0; r < 192; r++) {
    const row = new Uint8Array(64);
    for (let c = 0; c < 64; c++) {
      const world = Math.floor(r / 32);
      const bit = r % 32;
      row[c] = (cols192[c]![world]! >>> bit) & 1;
    }
    rows.push(row);
  }
  let piv = 0;
  const pivCols: number[] = [];
  for (let c = 0; c < 64; c++) {
    let found = -1;
    for (let r = piv; r < 192; r++) {
      if (rows[r]![c] === 1) { found = r; break; }
    }
    if (found < 0) continue;
    const tmp = rows[piv]!;
    rows[piv] = rows[found]!;
    rows[found] = tmp;
    for (let r = 0; r < 192; r++) {
      if (r !== piv && rows[r]![c] === 1) {
        const rr = rows[r]!;
        const pr = rows[piv]!;
        for (let k = c; k < 64; k++) rr[k] = rr[k]! ^ pr[k]!;
      }
    }
    pivCols.push(c);
    piv++;
  }
  const freeCols: number[] = [];
  for (let c = 0; c < 64; c++) if (!pivCols.includes(c)) freeCols.push(c);
  const basis: number[][] = [];
  for (const fc of freeCols) {
    const vec = new Uint8Array(64);
    vec[fc] = 1;
    for (let idx = 0; idx < pivCols.length; idx++) vec[pivCols[idx]!] = rows[idx]![fc]!;
    const bvec: number[] = [];
    for (let col = 0; col < 8; col++) {
      let v = 0;
      for (let row = 0; row < 8; row++) v |= (vec[col * 8 + row]! << row);
      bvec.push(v);
    }
    basis.push(bvec);
  }
  if (basis.length === 0) {
    throw classicError(
      "video sinf2 was not wrapped for this account's FairPlay keybag (no AES-128 key-schedule solution; seed/keybag mismatch)",
    );
  }
  if (basis.length > 12) throw classicError("unexpected GF(2) nullspace dimension for video sinf2");
  const matches: Uint8Array[] = [];
  for (let mask = 1; mask < (1 << basis.length); mask++) {
    const eCand = new Array<number>(8).fill(0);
    for (let bi = 0; bi < basis.length; bi++) {
      if (((mask >>> bi) & 1) !== 0) {
        for (let c = 0; c < 8; c++) eCand[c] = eCand[c]! ^ basis[bi]![c]!;
      }
    }
    const dk: number[][] = [];
    for (let r = 0; r < 11; r++) {
      const row: number[] = [];
      for (let j = 0; j < 4; j++) row.push(applyDiag8(_VID_M_INV, applyUniform8(eCand, x44[r]![j]!)));
      dk.push(row);
    }
    const k0 = new Uint8Array(16);
    for (let j = 0; j < 4; j++) putU32be(k0, 4 * j, dk[0]![j]!);
    const sched = aes128EqDecSchedule(k0);
    let ok = true;
    for (let r = 0; r < 11 && ok; r++) {
      for (let j = 0; j < 4; j++) if (dk[r]![j] !== sched[r]![j]) { ok = false; break; }
    }
    if (ok) matches.push(k0);
  }
  if (matches.length !== 1) throw classicError("video sinf2 failed AES-128 key-schedule verification");
  return matches[0]!;
}

export interface ClassicSeedProvider {
  resolveSeed(sinf2Bytes: Uint8Array): Uint8Array | null | undefined;
}

export interface ClassicDeriveOptions {
  seed?: Uint8Array | null;
  seedContext?: ClassicSeedProvider | null;
  maxSteps?: number;
}

export interface TrackKeyDerivation {
  key: Uint8Array;
  iv: Uint8Array;
  steps: number;
}

function resolveMediaSeed(sinf2Bytes: Uint8Array, opts?: ClassicDeriveOptions): Uint8Array {
  if (opts?.seedContext) {
    let seed: Uint8Array | null | undefined;
    try {
      seed = opts.seedContext.resolveSeed(sinf2Bytes);
    } catch (exc) {
      throw new CoreError("crypto", "fairplay.classic", `classic account seed derivation failed: ${exc instanceof Error ? exc.message : String(exc)}`, { cause: exc });
    }
    if (seed) {
      if (seed.length !== 384 && seed.length !== 512) throw classicError("media d80 seed must be 384 bytes");
      return seed.slice(0, 384);
    }
    throw classicError(
      "Classic media seed is not configured for this account (provide IC-Info.sids + device.json or a 384B seed)",
    );
  }
  if (opts?.seed) {
    if (opts.seed.length !== 384 && opts.seed.length !== 512) throw classicError("media d80 seed must be 384 bytes");
    return opts.seed.slice(0, 384);
  }
  if (mediaD80Seed) return mediaD80Seed.slice(0, 384);
  throw classicError(
    "Classic media seed is not configured for this account (provide IC-Info.sids + device.json or a 384B seed)",
  );
}

export function deriveVideoKeyIv(sinf2Bytes: Uint8Array, opts?: ClassicDeriveOptions): TrackKeyDerivation {
  const tt = sinf2TrackType(sinf2Bytes);
  if (tt !== null && tt !== TT_VIDEO) throw classicError("sinf2 track type is not video");
  const iv = ivFromSinf2(sinf2Bytes);
  const [sinfIv, sinfBody] = parseVideoSinf2(sinf2Bytes);
  const seed = resolveMediaSeed(sinf2Bytes, opts);
  const { data, steps } = runVideoVm(sinfIv, sinfBody, seed);
  return { key: d98ToK0(data), iv, steps };
}

// ---- Audio/Subtitle RK88 algebraic decoder ----

function findRk88Pairs(groups: number[][]): Array<[number, number, number]> {
  const compat: Array<Array<[number, number]>> = Array.from({ length: 22 }, () => []);
  for (let i = 0; i < 22; i++) {
    const gi = groups[i]!;
    for (let j = i + 1; j < 22; j++) {
      const gj = groups[j]!;
      const x0 = (gi[0]! ^ gj[0]!) >>> 0;
      if ((((gi[1]! ^ gj[1]!) >>> 0) === x0) && (((gi[2]! ^ gj[2]!) >>> 0) === x0) && (((gi[3]! ^ gj[3]!) >>> 0) === x0)) {
        compat[i]!.push([j, x0]);
        compat[j]!.push([i, x0]);
      }
    }
  }
  const pairs: Array<[number, number, number]> = [];
  const used = new Set<number>();
  for (let i = 0; i < 22; i++) {
    if (used.has(i)) continue;
    for (const [j, xorVal] of compat[i]!) {
      if (j > i && !used.has(j)) {
        pairs.push([i, j, xorVal]);
        used.add(i);
        used.add(j);
        break;
      }
    }
  }
  if (pairs.length === 11) return pairs;
  const matched: Array<[number, number, number]> = [];
  const taken = new Set<number>();
  const bt = (idx: number): boolean => {
    while (idx < 22 && taken.has(idx)) idx++;
    if (idx === 22) return matched.length === 11;
    taken.add(idx);
    for (const [j, xorVal] of compat[idx]!) {
      if (j > idx && !taken.has(j)) {
        taken.add(j);
        matched.push([idx, j, xorVal]);
        if (bt(idx + 1)) return true;
        matched.pop();
        taken.delete(j);
      }
    }
    taken.delete(idx);
    return false;
  };
  if (bt(0)) return matched;
  throw classicError("audio RK88 pairing failed");
}

function findRk88Chains(groups: number[][], reps: number[]): number[][] {
  const adj = new Map<number, number[]>();
  const indeg = new Map<number, number>();
  for (const r of reps) indeg.set(r, 0);
  let totalEdges = 0;
  for (const a of reps) {
    const ga = groups[a]!;
    for (const b of reps) {
      if (a === b) continue;
      const gb = groups[b]!;
      const d1 = (gb[1]! ^ gb[0]! ^ ga[1]!) >>> 0;
      if ((((gb[2]! ^ gb[1]! ^ ga[2]!) >>> 0) === d1) && (((gb[3]! ^ gb[2]! ^ ga[3]!) >>> 0) === d1)) {
        if (!adj.has(a)) adj.set(a, []);
        adj.get(a)!.push(b);
        indeg.set(b, (indeg.get(b) ?? 0) + 1);
        totalEdges++;
      }
    }
  }
  if (totalEdges === 0) {
    throw classicError(
      "audio sinf2 was not wrapped for this account's FairPlay keybag (RK88 chain has no valid edges; seed/keybag mismatch)",
    );
  }
  const starts = [...adj.keys()].filter((r) => (indeg.get(r) ?? 0) === 0);
  if (starts.length === 1 && [...adj.values()].every((vs) => vs.length === 1)) {
    const chain = [starts[0]!];
    const seen = new Set(chain);
    while (adj.has(chain[chain.length - 1]!)) {
      const nxt = adj.get(chain[chain.length - 1]!)![0]!;
      if (seen.has(nxt)) break;
      seen.add(nxt);
      chain.push(nxt);
    }
    if (chain.length === 9) return [chain];
  }
  const orderedRoots = starts.concat([...adj.keys()].filter((r) => !starts.includes(r)));
  const chains: number[][] = [];
  const dfs = (node: number, path: number[], visited: Set<number>): void => {
    if (path.length === 9) {
      chains.push(path.slice());
      return;
    }
    for (const nb of adj.get(node) ?? []) {
      if (!visited.has(nb)) {
        visited.add(nb);
        path.push(nb);
        dfs(nb, path, visited);
        path.pop();
        visited.delete(nb);
      }
    }
  };
  for (const root of orderedRoots) dfs(root, [root], new Set([root]));
  if (chains.length === 0) throw classicError("audio RK88 chain start ambiguous");
  return chains;
}

function decodeRk88(rk88: readonly number[], mInv: Record<number, readonly number[]>): Uint8Array {
  const groups: number[][] = [];
  for (let g = 0; g < 22; g++) groups.push(rk88.slice(4 * g, 4 * g + 4).map((v) => v >>> 0));
  const pairs = findRk88Pairs(groups);
  const reps = pairs.map((p) => p[0]);
  const chains = findRk88Chains(groups, reps);
  for (const chain of chains) {
    const rem = reps.filter((r) => !chain.includes(r));
    if (rem.length !== 2) continue;
    const g1 = groups[chain[0]!]!;
    const dk0_1 = mcWord(applyDiag8(mInv, (g1[1]! ^ g1[0]!) >>> 0));
    const dk0_2 = mcWord(applyDiag8(mInv, (g1[2]! ^ g1[1]!) >>> 0));
    const dk0_3 = mcWord(applyDiag8(mInv, (g1[3]! ^ g1[2]!) >>> 0));
    for (const [r0Id, r10Id] of [[rem[0]!, rem[1]!], [rem[1]!, rem[0]!]] as const) {
      const g0 = groups[r0Id]!;
      const c0_1 = (applyDiag8(mInv, g0[1]!) ^ dk0_1) >>> 0;
      const c0_2 = (applyDiag8(mInv, g0[2]!) ^ dk0_2) >>> 0;
      const c0_3 = (applyDiag8(mInv, g0[3]!) ^ dk0_3) >>> 0;
      if (!(c0_1 === c0_2 && c0_2 === c0_3)) continue;
      const dk0_0 = (applyDiag8(mInv, g0[0]!) ^ c0_1) >>> 0;
      const k0 = new Uint8Array(16);
      putU32be(k0, 0, dk0_0);
      putU32be(k0, 4, dk0_1);
      putU32be(k0, 8, dk0_2);
      putU32be(k0, 12, dk0_3);
      const sched = aes128EqDecSchedule(k0);
      const order = [r0Id, ...chain, r10Id];
      let okRounds = 0;
      for (let rIdx = 0; rIdx < order.length; rIdx++) {
        const gid = order[rIdx]!;
        const ms = [0, 1, 2, 3].map((j) => (applyDiag8(mInv, groups[gid]![j]!) ^ sched[rIdx]![j]!) >>> 0);
        if (ms[0] === ms[1] && ms[1] === ms[2] && ms[2] === ms[3]) okRounds++;
      }
      if (okRounds === 11) return k0;
    }
  }
  throw classicError("audio RK88 failed AES-128 key-schedule verification");
}

export function decodeAudioRk88(rk88: readonly number[]): Uint8Array {
  return decodeRk88(rk88, _AUD_M_INV);
}

export function decodeTextRk88(rk88: readonly number[]): Uint8Array {
  return decodeRk88(rk88, _TEXT_M_INV);
}

// ---- Subtitle/Text VM #3 ----

const _TEXT_M_INV_LUTS: Uint8Array[] = [];
for (let m = 0; m < 8; m++) {
  const cols = _TEXT_RAW_COLS.subarray(8 * m, 8 * (m + 1));
  const lut = new Uint8Array(256);
  for (let x = 0; x < 256; x++) {
    let v = 0;
    for (let b = 0; b < 8; b++) if (((x >>> b) & 1) !== 0) v ^= cols[b]!;
    lut[x] = v;
  }
  _TEXT_M_INV_LUTS.push(lut);
}

const _TEXT_RK_CACHE = new Map<string, RkWords[]>();

function textDeriveEqRks(seed384: Uint8Array): RkWords[] {
  const cacheKey = toHex(seed384);
  const cached = _TEXT_RK_CACHE.get(cacheKey);
  if (cached) return cached;
  const buf = new Uint8Array(384);
  const p0 = seed384[0]!;
  buf[0] = p0;
  const cInit = _VID_C1;
  let h: number[] = [p0 ^ cInit[0]!, ...new Array<number>(15).fill(0)];
  for (let i = 1; i < 16; i++) {
    const v = p0 ^ seed384[i]!;
    buf[i] = v;
    h[i] = v ^ cInit[i]!;
  }
  const q = _VID_SPN_SBOX;
  const k0Blocks = _VID_K0_BLOCKS;
  for (let k = 1; k < 24; k++) {
    const cur = seed384.subarray(16 * k, 16 * (k + 1));
    const rk = k0Blocks[k - 1]!;
    const x = new Array<number>(16);
    for (let i = 0; i < 16; i++) x[i] = cur[i]! ^ rk[i]!;
    const s = new Array<number>(16).fill(0);
    for (let col = 0; col < 4; col++) {
      const a = x[col]!, b = x[4 + col]!, cc = x[8 + col]!, d = x[12 + col]!;
      s[col] = q[a ^ b ^ cc]!;
      s[4 + col] = q[b ^ d]!;
      s[8 + col] = q[cc ^ d]!;
      s[12 + col] = q[d]!;
    }
    let hk = h;
    for (let round = 0; round < 6; round++) {
      const t = new Array<number>(16);
      for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) t[4 * r + c] = s[4 * c + r]! ^ hk[4 * r + c]!;
      for (let c = 0; c < 4; c++) {
        const a = t[c]!, b = t[4 + c]!, cc = t[8 + c]!, d = t[12 + c]!;
        s[c] = q[a ^ b ^ cc]!;
        s[4 + c] = q[b ^ d]!;
        s[8 + c] = q[cc ^ d]!;
        s[12 + c] = q[d]!;
      }
      const nextHk = new Array<number>(16);
      for (let i = 0; i < 16; i++) {
        nextHk[i] = (((hk[(i + 10) & 15]! ^ hk[(i + 7) & 15]!) + hk[(i + 6) & 15]! - hk[(i + 3) & 15]!) & 0xff);
      }
      hk = nextHk;
    }
    const off = 16 * k;
    for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) buf[off + 4 * r + c] = s[4 * c + r]! ^ hk[4 * r + c]!;
    h = x;
  }
  const luts = _TEXT_M_INV_LUTS;
  const eqMap = _TEXT_EQ_MAP;
  const rks: RkWords[] = [];
  let idx = 0;
  for (let rr = 0; rr < 11; rr++) {
    const words: number[] = [];
    for (let col = 0; col < 4; col++) {
      const baseLut = (col & 1) === 0 ? 0 : 4;
      let w = 0;
      for (let row = 0; row < 4; row++) {
        const [aIdx, bIdx, cIdx] = eqMap[idx++]!;
        w = ((w << 8) | luts[baseLut + row]![buf[aIdx]! ^ buf[bIdx]! ^ cIdx]!) >>> 0;
      }
      words.push(w);
    }
    rks.push([words[0]!, words[1]!, words[2]!, words[3]!]);
  }
  const rkTuple = rks.slice().reverse();
  if (_TEXT_RK_CACHE.size < 64) _TEXT_RK_CACHE.set(cacheKey, rkTuple);
  return rkTuple;
}

export function runTextVm(
  sinfIv: Uint8Array,
  sinfBody: Uint8Array,
  seed?: Uint8Array | null,
  _d80?: Uint8Array | null,
): { rk88: number[]; steps: number } {
  const iv = sinfIv;
  const body = sinfBody;
  const slotSeed = requireSlotSeed(seed ?? _d80);
  if (iv.length !== 16) throw new Error(`sinf_iv must be 16 bytes, got ${iv.length}`);
  if (body.length < 320) throw new Error(`sinf_body must be at least 320 bytes, got ${body.length}`);
  const eqRks = textDeriveEqRks(slotSeed.slice(0, 384));
  const h2Pre = vidAesCbcDecrypt(iv, body.subarray(0, 320), eqRks);
  const h2 = new Uint8Array(320);
  for (let i = 0; i < 320; i++) h2[i] = h2Pre[_TEXT_PERM[i]!]!;
  const k4 = _TEXT_K4;
  const first = new Uint8Array(16);
  for (let i = 0; i < 16; i++) first[i] = h2[i]! ^ k4[i]!;
  let w0 = u32be(first, 0), w1 = u32be(first, 4), w2 = u32be(first, 8), w3 = u32be(first, 12);
  for (let blk = 1; blk < 20; blk++) {
    const a0 = (w0 & 0x84465eff) >>> 0;
    const a1 = (w1 & 0x3f9909b2) >>> 0;
    const a2 = (w2 ^ 0x402ee900) >>> 0;
    const a3 = (w3 | 0xd0623c75) >>> 0;
    const t1 = (((((a3 + a1) >>> 0) ^ 0xb851db16) >>> 0) + 0xb0e02c5c) >>> 0;
    const t2 = (a2 + t1) >>> 0;
    const t3 = ((a0 ^ t2) + 0x33bfc7af) >>> 0;
    const d1 = (a1 - t3) >>> 0;
    const d2 = (a2 - t3) >>> 0;
    const u = (((d2 + (d1 ^ t3)) >>> 0) - 0x54b5bc05) >>> 0;
    const v = (a0 ^ t3) >>> 0;
    w0 = (v ^ u ^ 0x8eb846be) >>> 0;
    w1 = (w0 + d1) >>> 0;
    w2 = (w0 + d2) >>> 0;
    w3 = (v ^ w0) >>> 0;
    const off = 16 * blk;
    const x0 = u32be(h2, off), x1 = u32be(h2, off + 4), x2 = u32be(h2, off + 8), x3 = u32be(h2, off + 12);
    putU32be(h2, off, (x0 ^ w0) >>> 0);
    putU32be(h2, off + 4, (x1 ^ w1) >>> 0);
    putU32be(h2, off + 8, (x2 ^ w2) >>> 0);
    putU32be(h2, off + 12, (x3 ^ w3) >>> 0);
  }
  const matA = new Array<number>(8);
  const matB = new Array<number>(8);
  for (let i = 0; i < 8; i++) {
    matA[i] = h2[288 + i]! ^ h2[304 + i]! ^ _TEXT_CA[i]!;
    matB[i] = h2[296 + i]! ^ h2[312 + i]! ^ _TEXT_CB[i]!;
  }
  const matC = new Array<number>(8);
  for (let i = 0; i < 8; i++) matC[i] = mat8Apply(matA, matB[i]!);
  const h1 = new Uint8Array(256);
  for (let x = 0; x < 256; x++) h1[x] = mat8Apply(matC, x);
  const rk = new Array<number>(88).fill(0);
  for (const [base, partner, ga, gb, ca, diff, kin] of _TEXT_S5_ROUNDS) {
    const cb = ca ^ diff;
    for (let j = 0; j < 4; j++) {
      const off = 4 * j;
      const w = (
        ((h1[h2[base + off]! ^ h2[partner + off]! ^ kin[off]!]! << 24) |
          (h1[h2[base + off + 1]! ^ h2[partner + off + 1]! ^ kin[off + 1]!]! << 16) |
          (h1[h2[base + off + 2]! ^ h2[partner + off + 2]! ^ kin[off + 2]!]! << 8) |
          h1[h2[base + off + 3]! ^ h2[partner + off + 3]! ^ kin[off + 3]!]!) >>> 0
      );
      rk[ga * 4 + j] = (w ^ ca) >>> 0;
      rk[gb * 4 + j] = (w ^ cb) >>> 0;
    }
  }
  return { rk88: rk, steps: 0 };
}

export function deriveTextKeyIv(sinf2Bytes: Uint8Array, opts?: ClassicDeriveOptions): TrackKeyDerivation {
  const tt = sinf2TrackType(sinf2Bytes);
  if (tt !== null && tt !== TT_TEXT) throw classicError("sinf2 track type is not text/subtitle");
  const [iv, sinfIv, sinfBody] = parseAudioSinf2(sinf2Bytes);
  const seed = resolveMediaSeed(sinf2Bytes, opts);
  const { rk88, steps } = runTextVm(sinfIv, sinfBody, seed);
  return { key: decodeTextRk88(rk88), iv, steps };
}

// ---- Audio VM #2 ----

function audUnpack9bit(blob: Uint8Array, count: number): number[] {
  const vals: number[] = [];
  let acc = 0;
  let nbits = 0;
  let pos = 0;
  for (let i = 0; i < count; i++) {
    while (nbits < 9) {
      acc |= blob[pos++]! << nbits;
      nbits += 8;
    }
    vals.push(acc & 0x1ff);
    acc >>>= 9;
    nbits -= 9;
  }
  return vals;
}

const _AUD_DRK_IDX352 = audUnpack9bit(_AUD_DRK_SPECS396, 352);
const _AUD_PERM304 = audUnpack9bit(_AUD_PERM304_PACKED, 304);
const _AUD_DRK_UNPACKED: Array<[number, number, Uint8Array, number]> = [];
for (let i = 0; i < 176; i++) {
  _AUD_DRK_UNPACKED.push([_AUD_DRK_IDX352[2 * i]!, _AUD_DRK_IDX352[2 * i + 1]!, _TEXT_M_INV_LUTS[i & 7]!, _AUD_DRK_C0_176[i]!]);
}
const _AUD_RK_CACHE = new Map<string, RkWords[]>();

function audDecryptSeed384(seed384: Uint8Array): Uint8Array {
  const sbox = _VID_SPN_SBOX;
  const mask = _AUD_SEED_MASK384;
  const b0 = seed384[0]! ^ mask[0]!;
  let s: number[] = [b0];
  for (let j = 1; j < 16; j++) s.push(seed384[j]! ^ b0 ^ mask[j]!);
  const out = new Uint8Array(384);
  for (let j = 0; j < 16; j++) out[j] = s[j]!;
  for (let blk = 0; blk < 23; blk++) {
    const off = 16 + (blk << 4);
    const cw: number[] = [];
    for (let j = 0; j < 16; j++) cw.push(seed384[off + j]! ^ mask[off + j]!);
    let [a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15] = cw as unknown as [
      number, number, number, number, number, number, number, number,
      number, number, number, number, number, number, number, number,
    ];
    let [k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15] = s as unknown as [
      number, number, number, number, number, number, number, number,
      number, number, number, number, number, number, number, number,
    ];
    for (let round = 0; round < 7; round++) {
      const n0 = sbox[a0 ^ a4 ^ a8]! ^ k0;
      const n1 = sbox[a4 ^ a12]! ^ k1;
      const n2 = sbox[a8 ^ a12]! ^ k2;
      const n3 = sbox[a12]! ^ k3;
      const n4 = sbox[a1 ^ a5 ^ a9]! ^ k4;
      const n5 = sbox[a5 ^ a13]! ^ k5;
      const n6 = sbox[a9 ^ a13]! ^ k6;
      const n7 = sbox[a13]! ^ k7;
      const n8 = sbox[a2 ^ a6 ^ a10]! ^ k8;
      const n9 = sbox[a6 ^ a14]! ^ k9;
      const n10 = sbox[a10 ^ a14]! ^ k10;
      const n11 = sbox[a14]! ^ k11;
      const n12 = sbox[a3 ^ a7 ^ a11]! ^ k12;
      const n13 = sbox[a7 ^ a15]! ^ k13;
      const n14 = sbox[a11 ^ a15]! ^ k14;
      const n15 = sbox[a15]! ^ k15;
      a0 = n0; a1 = n1; a2 = n2; a3 = n3; a4 = n4; a5 = n5; a6 = n6; a7 = n7;
      a8 = n8; a9 = n9; a10 = n10; a11 = n11; a12 = n12; a13 = n13; a14 = n14; a15 = n15;
      const nk0 = ((k7 ^ k10) + k6 - k3) & 0xff;
      const nk1 = ((k8 ^ k11) + k7 - k4) & 0xff;
      const nk2 = ((k9 ^ k12) + k8 - k5) & 0xff;
      const nk3 = ((k10 ^ k13) + k9 - k6) & 0xff;
      const nk4 = ((k11 ^ k14) + k10 - k7) & 0xff;
      const nk5 = ((k12 ^ k15) + k11 - k8) & 0xff;
      const nk6 = ((k13 ^ k0) + k12 - k9) & 0xff;
      const nk7 = ((k14 ^ k1) + k13 - k10) & 0xff;
      const nk8 = ((k15 ^ k2) + k14 - k11) & 0xff;
      const nk9 = ((k0 ^ k3) + k15 - k12) & 0xff;
      const nk10 = ((k1 ^ k4) + k0 - k13) & 0xff;
      const nk11 = ((k2 ^ k5) + k1 - k14) & 0xff;
      const nk12 = ((k3 ^ k6) + k2 - k15) & 0xff;
      const nk13 = ((k4 ^ k7) + k3 - k0) & 0xff;
      const nk14 = ((k5 ^ k8) + k4 - k1) & 0xff;
      const nk15 = ((k6 ^ k9) + k5 - k2) & 0xff;
      k0 = nk0; k1 = nk1; k2 = nk2; k3 = nk3; k4 = nk4; k5 = nk5; k6 = nk6; k7 = nk7;
      k8 = nk8; k9 = nk9; k10 = nk10; k11 = nk11; k12 = nk12; k13 = nk13; k14 = nk14; k15 = nk15;
    }
    const arr = [a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15];
    for (let j = 0; j < 16; j++) out[off + j] = arr[j]!;
    s = cw;
  }
  return out;
}

function audDeriveEqRks(seed384: Uint8Array): RkWords[] {
  const cacheKey = toHex(seed384);
  const cached = _AUD_RK_CACHE.get(cacheKey);
  if (cached) return cached;
  const d80 = audDecryptSeed384(seed384);
  const b = _AUD_DRK_UNPACKED.map(([k0, k1, tbl, c0]) => (c0 ^ tbl[d80[k0]! ^ d80[k1]!]!) >>> 0);
  const rks: RkWords[] = [];
  for (let r = 0; r < 11; r++) {
    const base = r << 4;
    rks.push([
      ((b[base]! << 24) | (b[base + 1]! << 16) | (b[base + 2]! << 8) | b[base + 3]!) >>> 0,
      ((b[base + 4]! << 24) | (b[base + 5]! << 16) | (b[base + 6]! << 8) | b[base + 7]!) >>> 0,
      ((b[base + 8]! << 24) | (b[base + 9]! << 16) | (b[base + 10]! << 8) | b[base + 11]!) >>> 0,
      ((b[base + 12]! << 24) | (b[base + 13]! << 16) | (b[base + 14]! << 8) | b[base + 15]!) >>> 0,
    ]);
  }
  const rkTuple = rks.slice().reverse();
  if (_AUD_RK_CACHE.size < 64) _AUD_RK_CACHE.set(cacheKey, rkTuple);
  return rkTuple;
}

function audPrngStream304(hdr16: Uint8Array): Uint8Array {
  let x0 = (u32be(hdr16, 0) ^ 0xc7f83dfe) >>> 0;
  let x1 = (u32be(hdr16, 4) ^ 0x1a090dcc) >>> 0;
  let x2 = (u32be(hdr16, 8) ^ 0x6c96dfa0) >>> 0;
  let x3 = (u32be(hdr16, 12) ^ 0x5703ba80) >>> 0;
  const out = new Uint8Array(304);
  for (let i = 0; i < 19; i++) {
    const a = (x0 ^ 0x1728345f) >>> 0;
    const b = (x1 ^ 0x86692168) >>> 0;
    const c = (x2 & 0x6ed410dd) >>> 0;
    const d = (x3 - 0xa4948c46) >>> 0;
    const inner = (((((d - b) >>> 0) ^ c ^ 0x8784a958) >>> 0) - 0xf3a082cb + a) >>> 0;
    const t = Math.imul(inner, 0xd50c5a3d) >>> 0;
    const p = (b - t) >>> 0;
    const q = (c + t) >>> 0;
    const r = (b + 0x5ff19409 - q) >>> 0;
    const u = (t ^ a) >>> 0;
    x0 = Math.imul((r ^ u) >>> 0, 0x19bc0307) >>> 0;
    x1 = (p - x0) >>> 0;
    x2 = (q - x0) >>> 0;
    x3 = (u ^ x0) >>> 0;
    putU32be(out, i << 4, x0);
    putU32be(out, (i << 4) + 4, x1);
    putU32be(out, (i << 4) + 8, x2);
    putU32be(out, (i << 4) + 12, x3);
  }
  return out;
}

export function runAudioVm(
  sinfIv: Uint8Array,
  sinfBody: Uint8Array,
  seed?: Uint8Array | null,
  _d80?: Uint8Array | null,
): { rk88: number[]; steps: number } {
  const iv = sinfIv;
  const body = sinfBody;
  const slotSeed = requireSlotSeed(seed ?? _d80);
  if (iv.length !== 16) throw new Error(`sinf_iv must be 16 bytes, got ${iv.length}`);
  if (body.length < 320) throw new Error(`sinf_body must be at least 320 bytes, got ${body.length}`);
  const eqRks = audDeriveEqRks(slotSeed.slice(0, 384));
  const raw = vidAesCbcDecrypt(iv, body.subarray(0, 320), eqRks);
  const stm = audPrngStream304(raw.subarray(0, 16));
  const s = new Uint8Array(320);
  s.set(raw.subarray(0, 16), 0);
  for (let i = 0; i < 304; i++) s[16 + i] = raw[_AUD_PERM304[i]!]! ^ stm[i]!;
  const aCols = new Array<number>(8);
  const bCols = new Array<number>(8);
  for (let j = 0; j < 8; j++) {
    aCols[j] = s[288 + j]! ^ s[304 + j]! ^ _AUD_CA[j]!;
    bCols[j] = s[296 + j]! ^ s[312 + j]! ^ _AUD_CB[j]!;
  }
  const eCols = new Array<number>(8);
  for (let j = 0; j < 8; j++) eCols[j] = mat8Apply(aCols, bCols[j]!);
  const eTbl = new Uint8Array(256);
  for (let bit = 0; bit < 8; bit++) {
    const col = eCols[bit]!;
    const step = 1 << bit;
    for (let base = 0; base < 256; base += step << 1) {
      for (let k = base; k < base + step; k++) eTbl[k + step] = eTbl[k]! ^ col;
    }
  }
  const out = new Array<number>(88).fill(0);
  for (const [ga, gb, b1, b2, cs, ma, mb] of _AUD_GROUPS11) {
    const o1 = b1 << 4, o2 = b2 << 4, ga4 = ga << 2, gb4 = gb << 2;
    for (let w = 0; w < 4; w++) {
      const j = w << 2;
      const word = (
        ((eTbl[s[o1 + j]! ^ s[o2 + j]! ^ cs[j]!]! << 24) |
          (eTbl[s[o1 + j + 1]! ^ s[o2 + j + 1]! ^ cs[j + 1]!]! << 16) |
          (eTbl[s[o1 + j + 2]! ^ s[o2 + j + 2]! ^ cs[j + 2]!]! << 8) |
          eTbl[s[o1 + j + 3]! ^ s[o2 + j + 3]! ^ cs[j + 3]!]!) >>> 0
      );
      out[ga4 + w] = (word ^ ma) >>> 0;
      out[gb4 + w] = (word ^ mb) >>> 0;
    }
  }
  return { rk88: out, steps: 0 };
}

export function deriveAudioKeyIv(sinf2Bytes: Uint8Array, opts?: ClassicDeriveOptions): TrackKeyDerivation {
  const tt = sinf2TrackType(sinf2Bytes);
  if (tt === TT_TEXT) return deriveTextKeyIv(sinf2Bytes, opts);
  if (tt !== null && tt !== TT_AUDIO) throw classicError("sinf2 track type is not audio");
  const [iv, sinfIv, sinfBody] = parseAudioSinf2(sinf2Bytes);
  const seed = resolveMediaSeed(sinf2Bytes, opts);
  const { rk88, steps } = runAudioVm(sinfIv, sinfBody, seed);
  return { key: decodeAudioRk88(rk88), iv, steps };
}

// ---- Runtime seed fallback (never embeds a real account seed) ----
let mediaD80Seed: Uint8Array | null = null;

export function setMediaD80(seed: Uint8Array): void {
  if (seed.length !== 384 && seed.length !== 512) {
    throw new Error(`media d80 seed must be 384 bytes, got ${seed.length}`);
  }
  const slot = new Uint8Array(512);
  slot.set(seed.subarray(0, 384), 0);
  mediaD80Seed = slot;
}

export function mediaD80(): Uint8Array | null {
  return mediaD80Seed ? mediaD80Seed.slice(0, 384) : null;
}

export function resetMediaD80(): void {
  mediaD80Seed = null;
}

export function isClassicVmAvailable(): boolean {
  return true;
}

export interface TrackKeyMaterial extends TrackKeyDerivation {
  trackId: number;
  track: string;
}

export function deriveTrackKeyIv(
  sinf2Bytes: Uint8Array,
  track = "audio",
  opts?: ClassicDeriveOptions,
): TrackKeyDerivation {
  const normalized = track.trim().toLowerCase();
  if (!["video", "audio", "subtitle", "text", "clcp"].includes(normalized)) {
    throw new Error("track must be 'audio', 'video', or 'subtitle'");
  }
  const tt = sinf2TrackType(sinf2Bytes);
  const expected = tt !== null ? TT_TO_TRACK[tt] ?? null : null;
  const requested = normalized === "text" || normalized === "clcp" ? "subtitle" : normalized;
  if (expected !== null && requested !== expected && !(expected === "subtitle" && normalized === "audio")) {
    throw classicError("sinf2 track type does not match requested track");
  }
  if (tt === TT_TEXT) return deriveTextKeyIv(sinf2Bytes, opts);
  if (tt === TT_AUDIO) return deriveAudioKeyIv(sinf2Bytes, opts);
  if (normalized === "video") return deriveVideoKeyIv(sinf2Bytes, opts);
  if (normalized === "subtitle" || normalized === "text" || normalized === "clcp") return deriveTextKeyIv(sinf2Bytes, opts);
  return deriveAudioKeyIv(sinf2Bytes, opts);
}

type SinfEntry = [number, Uint8Array];

function resolveSinfTracks(entries: SinfEntry[], isVideo: boolean): Array<[number, string, Uint8Array]> {
  const ordered = entries.slice().sort((a, b) => a[0] - b[0]);
  if (!isVideo && ordered.length === 1) {
    const [tid, raw] = ordered[0]!;
    return [[tid, "audio", raw]];
  }
  const tts = ordered.map(([, raw]) => sinf2TrackType(raw));
  if (ordered.length > 1 && tts.every((tt) => tt !== null) && new Set(tts).size === tts.length) {
    return ordered.map(([tid, raw], i) => [tid, TT_TO_TRACK[tts[i]!]!, raw]);
  }
  const fallback: Array<[number, string, Uint8Array]> = [];
  for (const [tid, raw] of ordered) {
    let track: string;
    if (tid === 1 && isVideo) track = "video";
    else if (tid === 2 || (tid === 1 && !isVideo)) track = "audio";
    else if (tid === 3) track = "subtitle";
    else continue;
    fallback.push([tid, track, raw]);
  }
  return fallback;
}

export interface ClassicAsset {
  flavor: string;
  url: string;
  fileSize: number | null;
  fileExtension: string;
  kind: string;
  md5: string;
  sinfs: SinfEntry[];
  chunks: Record<string, unknown> | null;
  metadata: Record<string, unknown>;
  artworkUrl: string;
  isVideo: boolean;
}

export interface ClassicAssetKeyOptions {
  isVideo?: boolean;
  includeSubtitles?: boolean;
  seedContext?: ClassicSeedProvider | null;
  seed?: Uint8Array | null;
}

export function deriveAssetKeys(
  sinfs: Array<SinfEntry | { id?: number; sinf2?: Uint8Array }>,
  opts: ClassicAssetKeyOptions = {},
): Record<string, TrackKeyMaterial> {
  const isVideo = opts.isVideo ?? true;
  const includeSubtitles = opts.includeSubtitles ?? true;
  const normalizedEntries: SinfEntry[] = [];
  for (const entry of sinfs) {
    if (Array.isArray(entry)) {
      const [tid, raw] = entry;
      if (raw && raw.length > 0) normalizedEntries.push([Number(tid), raw]);
    } else if (entry && typeof entry === "object") {
      const raw = entry.sinf2;
      if (raw && raw.length > 0) normalizedEntries.push([Number(entry.id ?? 0), raw]);
    }
  }
  if (normalizedEntries.length === 0) throw classicError("Classic asset contains no sinf2 entries");
  const results: Record<string, TrackKeyMaterial> = {};
  for (const [tid, track, sinf2] of resolveSinfTracks(normalizedEntries, isVideo)) {
    if (track === "subtitle" && !includeSubtitles) continue;
    const derived = deriveTrackKeyIv(sinf2, track, {
      seedContext: opts.seedContext ?? undefined,
      seed: opts.seed ?? undefined,
    });
    results[track] = {
      trackId: tid,
      track,
      key: derived.key,
      iv: derived.iv,
      steps: derived.steps,
    };
  }
  if (Object.keys(results).length === 0) throw classicError("Classic asset had no supported track sinf2 entries");
  return results;
}

// ---- Classic dispatch asset selection & chunk verification ----

export function normalizeVideoQuality(value: string | null | undefined): string {
  if (value === null || value === undefined || !String(value).trim()) return "best";
  const key = String(value).trim().toLowerCase();
  if (!(key in VIDEO_QUALITY_ALIASES)) {
    throw new Error(`invalid video quality ${JSON.stringify(value)}; valid choices: ${VIDEO_QUALITIES.join(", ")}`);
  }
  return VIDEO_QUALITY_ALIASES[key]!;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function isVideoAsset(flavor: string, ext: string, kind: string): boolean {
  const e = ext.toLowerCase().replace(/^\./, "");
  const k = kind.toLowerCase();
  const f = flavor.toLowerCase();
  return e === "m4v" || k.includes("video") || f in VIDEO_FLAVOR_META;
}

export function extractClassicAssets(doc: Record<string, unknown> | null | undefined): ClassicAsset[] {
  if (!doc) return [];
  const items = doc.songList;
  if (!Array.isArray(items) || items.length === 0) return [];
  const first = asRecord(items[0]);
  if (!first) return [];
  const rawAssets = first.assets;
  if (!Array.isArray(rawAssets)) return [];
  const assets: ClassicAsset[] = [];
  for (const rawItem of rawAssets) {
    const item = asRecord(rawItem);
    if (!item) continue;
    const url = item.URL;
    const rawSinfs = item.sinfs;
    if (typeof url !== "string" || !url.trim()) continue;
    if (!Array.isArray(rawSinfs) || rawSinfs.length === 0) continue;
    const sinfs: SinfEntry[] = [];
    for (const s of rawSinfs) {
      const sr = asRecord(s);
      if (!sr) continue;
      const payload = sr.sinf2;
      if (payload instanceof Uint8Array && payload.length > 0) {
        sinfs.push([Number(sr.id ?? 0), payload.slice()]);
      } else if (payload instanceof ArrayBuffer) {
        const u8 = new Uint8Array(payload);
        if (u8.length > 0) sinfs.push([Number(sr.id ?? 0), u8]);
      }
    }
    if (sinfs.length === 0) continue;
    const meta = asRecord(item.metadata) ?? {};
    const fs = item["file-size"];
    let fileSize: number | null = null;
    if (typeof fs === "number" && Number.isInteger(fs) && fs > 0) fileSize = fs;
    else if (typeof fs === "bigint" && fs > 0n) fileSize = Number(fs);
    const chunksRaw = asRecord(item.chunks);
    const flavor = typeof item.flavor === "string" ? item.flavor : "";
    const fileExtension = typeof meta.fileExtension === "string" ? meta.fileExtension : "";
    const kind = typeof meta.kind === "string" ? meta.kind : "";
    assets.push({
      flavor,
      url: url.trim(),
      fileSize,
      fileExtension,
      kind,
      md5: typeof item.md5 === "string" ? item.md5.trim().toLowerCase() : "",
      sinfs,
      chunks: chunksRaw ? { ...chunksRaw } : null,
      metadata: { ...meta },
      artworkUrl: typeof item.artworkURL === "string" ? item.artworkURL : "",
      isVideo: isVideoAsset(flavor, fileExtension, kind),
    });
  }
  return assets;
}

export function selectClassicAsset(
  assets: readonly ClassicAsset[],
  opts: { videoQuality?: string; preferVideo?: boolean } = {},
): ClassicAsset {
  if (assets.length === 0) throw new CoreError("unavailable", "fairplay.classic", "dispatch response contains no Classic assets");
  const videoQuality = opts.videoQuality ?? "best";
  const preferVideo = opts.preferVideo ?? true;
  if (preferVideo) {
    const videoAssets = assets.filter((a) => a.isVideo);
    if (videoAssets.length > 0) {
      const tier = normalizeVideoQuality(videoQuality);
      const byFlavor = new Map(videoAssets.map((a) => [a.flavor.toLowerCase(), a]));
      for (const want of VIDEO_FLAVOR_ORDER[tier] ?? []) {
        const found = byFlavor.get(want);
        if (found) return found;
      }
      return videoAssets.reduce((best, a) => ((a.fileSize ?? 0) > (best.fileSize ?? 0) ? a : best), videoAssets[0]!);
    }
  }
  const byFlavor = new Map(assets.map((a) => [a.flavor.toLowerCase(), a]));
  for (const want of ["hq", "plus", "aac", "lq"]) {
    const found = byFlavor.get(want);
    if (found) return found;
  }
  return assets.reduce((best, a) => ((a.fileSize ?? 0) > (best.fileSize ?? 0) ? a : best), assets[0]!);
}

export function orderClassicAssets(
  assets: readonly ClassicAsset[],
  opts: { videoQuality?: string; preferVideo?: boolean } = {},
): ClassicAsset[] {
  const ordered = assets.slice();
  if (ordered.length === 0) return [];
  const primary = selectClassicAsset(ordered, opts);
  const rest = ordered
    .filter((a) => a !== primary)
    .sort((a, b) => (b.fileSize ?? 0) - (a.fileSize ?? 0));
  return [primary, ...rest];
}

export interface ClassicChunkVerification {
  ok: boolean;
  actualSize: number;
  expectedSize?: number | null;
  md5Checked: boolean;
  chunksChecked: number;
  warnings: string[];
  errors: string[];
}

export function verifyClassicChunks(
  data: Uint8Array | ArrayBufferView,
  chunksInfo: Record<string, unknown> | null | undefined,
  opts: { expectedMd5?: string; expectedSize?: number | null } = {},
): ClassicChunkVerification {
  if (!ArrayBuffer.isView(data)) throw new TypeError("classic chunks data must be bytes-like");
  const raw = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  const actualSize = raw.length;
  const warnings: string[] = [];
  const errors: string[] = [];
  const expectedSize = opts.expectedSize ?? null;
  if (expectedSize !== null && expectedSize !== undefined && actualSize !== Number(expectedSize)) {
    errors.push(`file size mismatch: expected ${expectedSize} bytes, got ${actualSize}`);
  }
  let md5Checked = false;
  const expectedMd5Clean = (opts.expectedMd5 ?? "").trim().toLowerCase();
  if (expectedMd5Clean) {
    const actualMd5 = toHex(md5(raw)).toLowerCase();
    md5Checked = true;
    if (actualMd5 !== expectedMd5Clean) {
      errors.push(`MD5 mismatch: expected ${expectedMd5Clean}, got ${actualMd5}`);
    }
  }
  let chunksChecked = 0;
  if (chunksInfo && typeof chunksInfo === "object" && !Array.isArray(chunksInfo)) {
    const chunkSize = chunksInfo.chunkSize;
    const hashes = chunksInfo.hashes;
    if (typeof chunkSize === "number" && chunkSize > 0 && Array.isArray(hashes) && hashes.length > 0) {
      const expectedChunks = raw.length === 0 ? 0 : Math.ceil(raw.length / chunkSize);
      if (hashes.length < expectedChunks) {
        errors.push(`incomplete chunk hash coverage: ${hashes.length} of ${expectedChunks} chunks`);
      }
      for (let idx = 0; idx < hashes.length; idx++) {
        const start = idx * chunkSize;
        const part = raw.slice(start, start + chunkSize);
        if (part.length === 0) {
          errors.push(`missing chunk ${idx} at offset ${start}`);
          break;
        }
        const actualHash = toHex(md5(part)).toLowerCase();
        if (actualHash !== String(hashes[idx]).trim().toLowerCase()) {
          errors.push(`chunk ${idx} MD5 mismatch: expected ${hashes[idx]}, got ${actualHash}`);
          break;
        }
        chunksChecked++;
      }
    } else {
      warnings.push("chunks metadata incomplete; skipped chunk hash check");
    }
  }
  return {
    ok: errors.length === 0,
    actualSize,
    expectedSize,
    md5Checked,
    chunksChecked,
    warnings,
    errors,
  };
}

export function describeClassicAsset(asset: ClassicAsset): Record<string, unknown> {
  const meta = VIDEO_FLAVOR_META[asset.flavor.toLowerCase()] ?? [asset.flavor || "classic", ""];
  const resolved = resolveSinfTracks(asset.sinfs, asset.isVideo);
  const orderRank: Record<string, number> = { video: 0, audio: 1, subtitle: 2 };
  const trackNames = resolved
    .slice()
    .sort((a, b) => (orderRank[a[1]] ?? 99) - (orderRank[b[1]] ?? 99))
    .map((x) => x[1]);
  return {
    protocol: "classic",
    flavor: asset.flavor,
    quality_tier: meta[0],
    resolution: meta[1],
    file_size: asset.fileSize,
    file_extension: asset.fileExtension || (asset.isVideo ? "m4v" : "m4a"),
    kind: asset.kind,
    tracks: trackNames,
    has_chunks: asset.chunks !== null,
  };
}
