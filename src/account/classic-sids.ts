// Pure-TS port of Hiro@e3e24da hiro/classic_sids.py (IC-Info.sids / h3 record decoder).
// Authenticates the snapshot with HMAC-SHA1, decrypts with AES-128-CBC, and parses TLV records.

import { aesCbcDecrypt, aesCbcEncrypt as aesCbcEncryptLocal, aesEcbEncrypt, hmacSha1, md5, sha256 } from "../crypto/index.js";
import { concat, equal, fromHex, toHex, u32be, u64be, utf8 } from "../util/bytes.js";
import {
  _s1_mba1,
  _s1_mba2,
  _s2_mba,
  rol8,
  ror8,
} from "./classic-sids-kernels.js";

export { rol8, ror8 };

const PREFIX = fromHex("ceb5c3ef68ba6117ddc28facbeca1469");
const SUFFIX = fromHex("48a329d5170240a2c73ba08c3f6f58ab");
const PRE_CIPHER_XOR = fromHex("38aed31e11f865ef733e4aed442dee1c");
const POST_CIPHER_XOR = fromHex("ff0a68d8764f393421f4639d71a03201");
const _PRE_POST_XOR = fromHex("c7a4bbc667b75cdb52ca2970358ddc1d");

const _M32 = 0xffffffff;
const _M64 = 0xffffffffffffffffn;
const _HDR_XOR = 0xA06D8D50D48250F2n;
const _HDR_MUL = 0xB07141D9DCE065A1n;
const _HDR_ADD = (0x1EAEDF5EEEF9BFD7n + 0x7359D66DEF3DF332n) & _M64;

const _KS_SBOX = fromHex(
  "8ea8caaa54854da39fe27c31caae34a0283e814571a98f0f0893af634c719d973f4da957ade4a1a483f96e008cf01db1c8dc" +
  "b75a0f4c4cac9f97d1ea071d8e0335932b96e653159b2e35f4c8ad3146aad78d73d8128e56e2853b843b8e9b6eb3cb146ace" +
  "5f9a8136a8dc87f1392b47c14f691aa5c728fcacdef76ef5a4010670c5c99f2a193675529cf489f6e8e4b5e34dc3a720b0ef" +
  "c4c78ecf72621b6adf3d2bd8834214b60a005ca368f8b4066242b6ff14f1929c8be67aa278821be04f5fc4b21723bd5f0fa9" +
  "183878867f94e2a5b98c5d8fa61001b3e49325f7ffc66c63081732743351fcb3c9b7a00f856d3278123de24886636a1d26a7" +
  "a6c2305ea336"
);
const _KS_KEY = fromHex("f4cf9c2bdbe3915a7162980d19664be3");
const _KS_IV = fromHex("173ee5060a017c7344b4fa8c54a41937");
const _KS_INIT_4B0 = fromHex("7545f6c94c9f487a97a82945e835b4b1");
const _KS_INIT_ED0 = fromHex("ddcf075b8f7a8a2d32dab8fd282cdcf5");
const _KS_CONST_630 = fromHex("2077e03d3729a51f850cea97f992bdd1");

const _S1_RSI1 = fromHex(
  "7e43d45852cf751b2c431a45c3cdffdf848e25d4869ba335b3f8386a38a8c2895bc200e22b3932863354794bcc8e96a934da" +
  "6ce2cc31ed86804d615c02a8db50"
);
const _S1_R9_1 = fromHex(
  "caae80e9915a7fa62759c4cd2e34fe6c29ed0ce0d425280a79fc5c292da46adbba2fa65d0280e9ec19f10c1feb6c7dfaafec" +
  "9887cf09aad3a7e204f36829810a"
);
const _S1_RSI2_DEC = fromHex(
  "54564ebb91a9291da2bf31808970f1445da2421a98e45b8be5f3495dab74912d07199278aeaf4a978a2107c9d680fd75333d" +
  "4803aee8a8bee64c18a4a3ba4a86"
);
const _S1_R9_2_DEC = fromHex(
  "f02e6561d4688c72f97390686c13604996b540a13c09e67d964e3efbb8d71f622478818666a392d9c6fca2ded114f5bed2bf" +
  "db02ea1a69dea2033297a9ddf621"
);

const _S2_M_BASE = fromHex(
  "3794003e28205ead749462c715ac5e8854d4745f692e9c185b69d4b24a0df89e7bb071d98001cdb1cd5fdd4b2b386b5cc513" +
  "0c35f82a24fa8f605b4d30cc691fbd55020c5c05b6214f444f933391b820abc65163bec08a7cf8272dd3153e2200c1890efc" +
  "5c83df319eebabf9fd01fe4d21365c21c67a3f7e3a8b3ca53d57cd8a8699300873426515c0c156b8bfa076ff6b6ceec4fc7f" +
  "4752a625ccc133994b8feebc072afa56e9968696a20e06c8af53d5a92632382fdaadae8438d4778ab433c1587f889c0b436a" +
  "7205e694beffc15b496f8c8a97631ade311540d78cf2bfe75d514f944e51856ce775c17728f1b4d58f68192a2e59235d38de" +
  "782ea95c54"
);
const _S2_RSI_INIT = fromHex(
  "af20a30384d12da7b45996ca241306c49e6ad45472aaa3d27936031f0b8742f3fe64b4e30dc765654a5ee34f0cc8fce30ebe" +
  "f29c853d29299317c3fc07cd121e"
);
const _S2_R9_INIT = fromHex(
  "b50f236275b2b816520cd522d8d94e99602ce7acc85612655e54f32e56cd5a95a135485a1c7eb88975e7da540af4e5da79c7" +
  "328105efac655674242c6fca4401"
);

const _S3_K_ENC1 = fromHex("49bcd5b03926634d6b963b0e5b61bc3c");
const _S3_CBC_IV = fromHex("0c40c79618641cbbe9142c2953448ce9");

function modInvBig(a: bigint, mod: bigint): bigint {
  let t = 0n;
  let newT = 1n;
  let r = mod;
  let newR = a % mod;
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r !== 1n) throw new Error("classic-sids: modular inverse does not exist");
  return ((t % mod) + mod) % mod;
}

function modInv32(a: number): number {
  const odd = (((a >>> 0) | 1) >>> 0);
  return Number(modInvBig(BigInt(odd), 1n << 32n));
}

function modPowBig(base: bigint, exp: bigint, mod: bigint): bigint {
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  let r = 1n;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return r;
}

function modPow32(base: number, exp: bigint): number {
  return Number(modPowBig(BigInt(base), exp, 1n << 32n));
}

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

function modIndex(i: number, n: number): number {
  return ((i % n) + n) % n;
}

export function decode(data: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) out[i] = (167 * data[i]! + 18) & 0xff;
  return out;
}

export function encode(data: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) out[i] = (23 * data[i]! + 98) & 0xff;
  return out;
}

const affineInv: number[] = [];
for (let i = 0; i < 128; i++) {
  let inv = 1;
  for (let cand = 1; cand < 256; cand += 2) {
    if (((2 * i + 1) * cand) % 256 === 1) {
      inv = cand;
      break;
    }
  }
  affineInv.push(inv);
}

function mixRing328(seed: Uint8Array): Uint8Array {
  const p = seed.length;
  const ring = new Uint8Array(328);
  for (let i = 0; i < 328; i++) ring[i] = seed[i % p]!;
  for (let i = 0; i < 1312; i++) {
    const j = i % 328;
    ring[j] =
      ((ring[j]! ^ rol8(ring[modIndex(j - 13, 328)]!, 3)) +
        ror8(ring[modIndex(j - 57, 328)]!, 3) -
        ror8(ring[modIndex(j - 155, 328)]!, 1)) & 0xff;
  }
  return ring;
}

function computeH1(salt: Uint8Array, src18: Uint8Array): Uint8Array {
  const n = salt.length + 1;
  const md5In = new Uint8Array(_S2_M_BASE);
  for (let i = 0; i < 18; i++) md5In[i] = md5In[i]! ^ src18[i]!;
  md5In[18] = md5In[18]! ^ n;
  for (let i = 0; i < salt.length; i++) md5In[19 + i] = md5In[19 + i]! ^ salt[i]!;

  const period = 27 + salt.length;
  const ring = new Uint8Array(319);
  for (let i = 0; i < 319; i++) ring[i] = md5In[i % period]!;
  for (let i = 0; i < 1276; i++) {
    const j = i % 319;
    const a = ring[j]!;
    const b = ring[((i - 13) >>> 0) % 319]!;
    const c = ring[((i - 57) >>> 0) % 319]!;
    const d = ring[((i - 155) >>> 0) % 319]!;
    ring[j] = ((a ^ rol8(b, 3)) + ror8(c, 3) - ror8(d, 1)) & 0xff;
  }

  const rsi = new Uint8Array(_S2_RSI_INIT);
  const r9 = new Uint8Array(_S2_R9_INIT);
  const dst = _s2_mba(ring, rsi, r9);

  for (let i = 0; i < 64; i++) dst[i & 15] = dst[i & 15]! ^ rsi[i]!;
  for (let i = 0; i < 64; i++) dst[i & 15] = dst[i & 15]! ^ r9[i]!;
  for (let i = 0; i < 319; i++) dst[i & 15] = dst[i & 15]! ^ ring[i]!;
  for (let i = 0; i < 256; i++) {
    const j = i & 15;
    const a = dst[j]!;
    const b = dst[((i - 7) >>> 0) & 15]!;
    const c = dst[((i - 37) >>> 0) & 15]!;
    const d = dst[((i - 177) >>> 0) & 15]!;
    dst[j] = (a ^ rol8(b, 1) ^ ror8(c, 2) ^ ror8(d, 3)) & 0xff;
  }
  md5In.set(dst, 0);
  return md5(md5In);
}

function deriveHmacKeyFromH1(h1: Uint8Array): Uint8Array {
  const mid = new Uint8Array(h1.length);
  for (let i = 0; i < h1.length; i++) mid[i] = h1[i]! ^ _PRE_POST_XOR[i]!;
  return md5(concat(PREFIX, mid, SUFFIX));
}

const deviceSourceCache = new Map<string, Uint8Array>();
function deviceSource(androidId: string): Uint8Array {
  const cached = deviceSourceCache.get(androidId);
  if (cached) return cached;
  const data = utf8(androidId);
  if ((data.length !== 16 && data.length !== 40) || !/^[0-9a-fA-F]+$/.test(androidId)) {
    throw new Error("android_id must contain 16 or 40 hexadecimal ASCII characters");
  }
  let sum = 0;
  for (let i = 0; i < 355 + data.length; i++) sum += data[i % data.length]!;
  const l1 = 80 + ((((5 - sum) % 121) + 121) % 121);

  const ring1 = mixRing328(data);
  const rsi1 = new Uint8Array(_S1_RSI1);
  const r9_1 = new Uint8Array(_S1_R9_1);
  const dst1 = new Uint8Array(l1).fill(0x35);
  _s1_mba1(ring1, rsi1, r9_1, dst1);
  for (let i = 0; i < 64; i++) dst1[i % l1] = dst1[i % l1]! ^ rsi1[i]!;
  for (let i = 0; i < 64; i++) dst1[i % l1] = dst1[i % l1]! ^ r9_1[i]!;
  for (let i = 0; i < 328; i++) dst1[i % l1] = dst1[i % l1]! ^ ring1[i]!;
  for (let i = 0; i < 256; i++) {
    const j = i % l1;
    dst1[j] =
      (dst1[j]! ^
        rol8(dst1[modIndex(j - 7, l1)]!, 1) ^
        ror8(dst1[modIndex(j - 37, l1)]!, 2) ^
        ror8(dst1[modIndex(j - 177, l1)]!, 3)) & 0xff;
  }

  const ring2 = mixRing328(dst1);
  const rsi2 = new Uint8Array(_S1_RSI2_DEC);
  const r9_2 = new Uint8Array(_S1_R9_2_DEC);
  const dst2 = new Uint8Array(20).fill(0xc5);
  _s1_mba2(ring2, rsi2, r9_2, dst2);
  for (let i = 0; i < 64; i++) dst2[i % 20] = dst2[i % 20]! ^ rsi2[i]! ^ r9_2[i]!;
  for (let i = 0; i < 328; i++) dst2[i % 20] = dst2[i % 20]! ^ ring2[i]!;
  for (let i = 0; i < 256; i++) {
    const j = i % 20;
    dst2[j] =
      (dst2[j]! ^
        rol8(dst2[((i + 20 - 7) >>> 0) % 20]!, 1) ^
        ror8(dst2[((i + 20 - 37) >>> 0) % 20]!, 2) ^
        ror8(dst2[((i + 20 - 177) >>> 0) % 20]!, 3)) & 0xff;
  }
  const out = dst2.slice(0, 18);
  if (deviceSourceCache.size >= 16) deviceSourceCache.clear();
  deviceSourceCache.set(androidId, out);
  return out;
}

function decryptSidsPlaintext(ciphertext: Uint8Array, h1: Uint8Array): Uint8Array {
  const h1Pre = new Uint8Array(h1.length);
  for (let i = 0; i < h1.length; i++) h1Pre[i] = h1[i]! ^ PRE_CIPHER_XOR[i]!;
  const kAes = aesEcbEncrypt(_S3_K_ENC1, h1Pre);
  return aesCbcDecrypt(kAes, _S3_CBC_IV, ciphertext);
}

function deriveParserKeystream(src18: Uint8Array, salt: Uint8Array, stride: number): Uint8Array {
  const hdrSalt = new Uint8Array(salt.length + 1);
  hdrSalt[0] = salt.length + 1;
  hdrSalt.set(salt, 1);
  const b4 = new Uint8Array(_KS_INIT_4B0);
  const be = new Uint8Array(_KS_INIT_ED0);
  const sbox = _KS_SBOX;
  for (let i = 0; i < 246; i++) {
    const edxLoop = (0xEBB20E39 + 0x93AB * i) & _M32;
    const choice = ((Math.imul(sbox[i]! ^ 1, edxLoop) + 0xA0295871) >>> 0) % 5;
    const j = (9 * i + 15) & 15;
    if (choice === 0) {
      const a = src18[(8 + 5 * i) % 18]!;
      const b = be[j]!;
      // Python exact int arithmetic then & 0xFFFFFFFF.
      const polyBig =
        (((11n * BigInt(a) ** 3n * BigInt(b) ** 2n + BigInt(a) ** 2n + 0x75n * BigInt(b) ** 2n) *
          BigInt(b) +
          0xE7n * BigInt(a) ** 2n) *
          BigInt(b) +
          BigInt(a % (b | 1))) &
        0xffffffffn;
      be[j] = sbox[(129 * (Number(polyBig) % 0x31d) + 0xc9) & 0xff]! ^ 1;
    } else if (choice === 1) {
      const x = ((be[j]! << 8) | be[(j + 3) & 15]!) >>> 0;
      const y = ((src18[(j + 5) % 18]! << 8) | be[(j + 9) & 15]!) >>> 0;
      const esi = Math.imul(Math.imul(0xf707, modPow32(y, 5n)), x) >>> 0;
      const edi = Math.imul(Math.imul(0xa14b, modPow32(x, 5n)), y) >>> 0;
      be[j] = (((((edi + esi + 0x7e0d) >>> 0) % 0xf6eb) & 0xff) >>> 0);
    } else {
      if (choice === 2) {
        const c = ((((-3 * (sbox[be[j]!]! ^ 1) + 0x1d) & 0xff) ^ src18[(i + j + 11) % 18]!) & 0xff);
        be[j] = c;
        b4[j] = (c + 1) & 0xff;
      }
      if (choice === 2 || choice === 3) b4[j] = (b4[j]! + 1) & 0xff;
      const u32 = ((be[j]! << 24) | (src18[(j + 17) % 18]! << 16) | (be[(2 * j) & 15]! << 8) | be[(j * j + 1) & 15]!) >>> 0;
      const base = Math.imul((u32 + 0x5b94d2dd) >>> 0, 0xed120a) >>> 0;
      const sb = hdrSalt[(((base + 0xc79c4148) >>> 0) % hdrSalt[0]!) | 0]!;
      const z = (base + sb + 0x479c4148) >>> 0;
      const u0 = z & 0xff;
      const u1 = (z >>> 8) & 0xff;
      const u2 = (z >>> 16) & 0xff;
      be[j] = (pyPowMod(u0, 3, 256) + pyPowMod(u1, 5, 256) + pyPowMod(u2, 7, 256) + u2) & 0xff;
    }
  }
  const in48 = concat(b4, be, _KS_CONST_630);
  const out48 = aesCbcEncryptLocal(_KS_KEY, _KS_IV, in48);
  const ksLen = 662 + 10 * stride * stride;
  const ks = new Uint8Array(ksLen);
  ks.set(out48, 0);
  for (let i = 48; i < ksLen; i++) {
    ks[i] = ks[i - 28]! ^ (((ks[i - 48]! + 1) * i + 1) & 0xff);
  }
  return ks;
}

function decodeAffineBytes(data: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) {
    out[i] = ((data[i]! - i) * affineInv[i & 127]!) & 0xff;
  }
  return out;
}

export type AccountField = [Uint8Array, Uint8Array];
export type AccountRecord = AccountField[];

const recordsCache = new Map<string, AccountRecord[]>();
function decodeSidsRecordsCached(sids: Uint8Array, androidId: string): AccountRecord[] {
  const key = toHex(sha256(sids)) + ":" + androidId;
  const cached = recordsCache.get(key);
  if (cached) return cached;
  const records = decodeSidsRecords(sids, androidId);
  if (recordsCache.size >= 8) recordsCache.clear();
  recordsCache.set(key, records);
  return records;
}

function decodeSidsRecords(sids: Uint8Array, androidId: string): AccountRecord[] {
  if (sids.length < 42 || sids.length > 0x100000) throw new Error("invalid sids length");
  if (sids[0] !== 0 || sids[1] !== 0x0a || sids[2] !== 0 || sids[3] !== 2) {
    throw new Error("unsupported sids format; expected 0x000a0002");
  }
  const n = sids[4]!;
  if (n < 1 || n > 16) throw new Error("sids header length must be between 1 and 16");
  const cipherLength = sids.length - 20 - (4 + n) - 1;
  const padByte = sids[sids.length - 21]!;
  if (cipherLength <= 0 || cipherLength % 16 !== 0 || padByte < 1 || padByte > 16) {
    throw new Error("invalid sids ciphertext framing");
  }

  const source = deviceSource(androidId);
  const salt = sids.slice(5, 4 + n);
  const h1 = computeH1(salt, source);
  const key = deriveHmacKeyFromH1(h1);
  const mac = hmacSha1(key, sids.slice(0, sids.length - 20));
  if (!equal(mac, sids.slice(sids.length - 20))) {
    throw new Error("sids authentication failed: wrong Android ID or modified snapshot");
  }

  const rawPt = decryptSidsPlaintext(sids.slice(4 + n, sids.length - 21), h1);
  const ptEnd = rawPt.length - padByte;
  if (ptEnd < 12) throw new Error("authenticated sids record decoding failed");

  const hdrX = u64be(rawPt, 0);
  const hdrH = ((hdrX ^ _HDR_XOR) * _HDR_MUL + _HDR_ADD) & _M64;
  const version = Number((((hdrH >> 48n) & 0xffn) << 8n) | ((hdrH >> 24n) & 0xffn));
  if (version < 0x0201 || version > 0x0206) {
    throw new Error("authenticated sids record decoding failed");
  }

  const vRaw = u32be(rawPt, 8);
  const shift = (-(vRaw >>> 27)) & 31;
  const stride = (((vRaw << shift) >>> 0) >>> shift) >>> 0;
  if (48 * (8 + 10 * stride * stride) > 0x100000) {
    throw new Error("decoded allocation exceeds the supported format bound");
  }

  const ks = deriveParserKeystream(source, salt, stride);
  const ksLen = ks.length;
  const divKs = ksLen - 5;
  const ksU32 = (offset: number): number => {
    const pos = offset % divKs;
    return u32be(ks, pos);
  };
  const invMulLen = modInv32(ksU32(0x14));
  const addLen = ksU32(0x226);
  const xorLen = ksU32(0x1bbc);
  const invMulC384 = modInv32(ksU32(0x0c));
  const addC384 = ksU32(0x14a);
  const xorC384 = ksU32(0x9fc);
  const invMulId = modInv32(ksU32(0x11e3));
  const addIdBase = ksU32(0x2746);
  const xorId = ksU32(0x193d);

  const perm = [0, 1, 2, 3, 4, 5, 6, 7];
  for (let k = 15; k >= 0; k--) {
    const a = ks[(k + 17) % ksLen]! & 7;
    const b = ks[(2 * k + 15) % ksLen]! & 7;
    if (a !== b) {
      const tmp = perm[a]!;
      perm[a] = perm[b]!;
      perm[b] = tmp;
    }
  }
  const ptBase = 4 + n;

  const readTlv = (off: number, limit: number): { tid: number | null; bodyStart: number; bodyEnd: number } => {
    const pos = ptBase + off;
    const tagLen = 4 + (ks[pos % ksLen]! % 5);
    const pad2 = ks[(0x137 * pos) % ksLen]! % 13;
    const pad3 = (ks[(0xd3 * pos) % ksLen]! ^ 0x77) % 13;
    const hdrOff = off + tagLen + pad2;
    const hdrSize = tagLen + pad2 + 8 + pad3;
    if (hdrOff + 8 > limit) throw new Error("authenticated sids record decoding failed");
    const hdrSrc = rawPt.slice(hdrOff, hdrOff + 8);
    const hdrUnshuf = new Uint8Array(8);
    for (let i = 0; i < 8; i++) hdrUnshuf[i] = hdrSrc[perm[i]!]!;
    const rawLen = u32be(hdrUnshuf, 4);
    const bodyLen = ((Math.imul((rawLen - addLen) | 0, invMulLen) >>> 0) ^ xorLen) >>> 0;
    const total = hdrSize + bodyLen;
    if (total === 0 || off + total > limit || stride === 0) {
      throw new Error("authenticated sids record decoding failed");
    }
    const tagBytes = rawPt.slice(off, off + tagLen);
    const row = stride * (pos % (10 * stride));
    let tid: number | null = null;
    for (let cand = 0; cand < 17; cand++) {
      const toff = cand + row;
      if (toff + tagLen <= ksLen && equal(ks.slice(toff, toff + tagLen), tagBytes)) {
        tid = cand;
        break;
      }
    }
    return { tid, bodyStart: off + hdrSize, bodyEnd: off + total };
  };

  const decodeRecId = (bodyOff: number): bigint => {
    const posBody = ptBase + bodyOff;
    const addId = Math.imul(addIdBase, (2 * posBody + 1) >>> 0) >>> 0;
    const hiIn = u32be(rawPt, bodyOff);
    const loIn = u32be(rawPt, bodyOff + 4);
    const lo = ((Math.imul((loIn - addId) | 0, invMulId) >>> 0) ^ xorId) >>> 0;
    const hi = ((Math.imul((hiIn - xorId) | 0, invMulId) >>> 0) ^ addId) >>> 0;
    return (BigInt(hi) << 32n) | BigInt(lo);
  };

  const defaultX16 = encode(new Uint8Array(16));
  const offStart = 12 + (ks[0]! % 35);
  const records: AccountRecord[] = [];
  const seenRecIds = new Set<bigint>();
  let off = offStart;
  while (off < ptEnd) {
    const { tid, bodyStart: bs, bodyEnd: be } = readTlv(off, ptEnd);
    if (tid === 0) {
      let recId = 0n;
      const fields: AccountField[] = [];
      let rOff = bs;
      while (rOff < be) {
        const { tid: rtid, bodyStart: rbs, bodyEnd: rbe } = readTlv(rOff, be);
        if (rtid === 1) {
          if (rbe - rbs < 8) throw new Error("authenticated sids record decoding failed");
          recId = decodeRecId(rbs);
        } else if (rtid === 2) {
          let x16 = defaultX16;
          let c384: Uint8Array | null = null;
          let dOff = rbs;
          while (dOff < rbe) {
            const { tid: dtid, bodyStart: dbs, bodyEnd: dbe } = readTlv(dOff, rbe);
            if (dtid === 12) {
              if (dbe - dbs < 4) throw new Error("authenticated sids record decoding failed");
              const rawClen = u32be(rawPt, dbs);
              const clen = ((Math.imul((rawClen - addC384) | 0, invMulC384) >>> 0) ^ xorC384) >>> 0;
              if (clen + 4 > dbe - dbs) throw new Error("authenticated sids record decoding failed");
              if (clen !== 384) throw new Error("expect 384 context bytes");
              c384 = decodeAffineBytes(rawPt.slice(dbs + 4, dbs + 4 + clen));
            } else if (dtid === 13) {
              if (dbe - dbs < 16) throw new Error("authenticated sids record decoding failed");
              x16 = encode(decodeAffineBytes(rawPt.slice(dbs, dbs + 16)));
            }
            dOff = dbe;
          }
          if (c384 === null) throw new Error("authenticated sids record decoding failed");
          fields.unshift([x16, c384]);
        }
        rOff = rbe;
      }
      if (!seenRecIds.has(recId)) {
        seenRecIds.add(recId);
        records.unshift(fields);
      }
    }
    off = be;
  }
  return records;
}

export function deriveAccountRecords(icInfoSids: Uint8Array, androidId: string): AccountRecord[] {
  return decodeSidsRecordsCached(icInfoSids, androidId).map((r) =>
    r.map((f) => [f[0].slice(), f[1].slice()] as AccountField),
  );
}

export function deriveH3AccountFields(h3: Uint8Array, androidId: string): AccountField | null {
  const records = deriveAccountRecords(h3, androidId);
  let selected: AccountField[];
  if (records.length < 2) selected = records[0] ?? [];
  else selected = records[1]!;
  if (selected.length === 0) return null;
  if (selected.length !== 1) {
    throw new Error(`expected one field set in h3 record2, found ${selected.length}`);
  }
  return selected[0]!;
}

export function deriveAccountFields(icInfoSids: Uint8Array, androidId: string): AccountField {
  const records = deriveAccountRecords(icInfoSids, androidId);
  const results = new Map<string, AccountField>();
  for (const rec of records) {
    for (const field of rec) results.set(toHex(field[0]) + toHex(field[1]), field);
  }
  if (results.size !== 1) throw new Error(`expected one account field set, found ${results.size}`);
  const field = [...results.values()][0]!;
  return [field[0].slice(), field[1].slice()];
}

export function deriveX16(icInfoSids: Uint8Array, _adiPb: Uint8Array, androidId: string): Uint8Array {
  return deriveAccountFields(icInfoSids, androidId)[0];
}

export const classicSids = {
  decode,
  encode,
  deriveAccountRecords,
  deriveAccountFields,
  deriveH3AccountFields,
  deriveX16,
};
