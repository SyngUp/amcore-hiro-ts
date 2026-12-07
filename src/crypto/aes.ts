// Strictly zero-dependency pure-TypeScript FIPS-197 AES (128/192/256-bit) ECB/CBC
// plus precomputed inverse T-table Aes128CbcDecrypter for high-throughput cbcs decryption.

export const SBOX = new Uint8Array([
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]);

export const INV_SBOX = new Uint8Array(256);
for (let i = 0; i < 256; i++) INV_SBOX[SBOX[i]!] = i;

const RCON = new Uint8Array([0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]);

function xtime(x: number): number {
  return ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 0xff;
}

function gmul(a: number, b: number): number {
  let res = 0;
  let aa = a;
  let bb = b;
  for (let i = 0; i < 8; i++) {
    if (bb & 1) res ^= aa;
    aa = xtime(aa);
    bb >>>= 1;
  }
  return res;
}

// Forward encryption T-tables and inverse decryption T-tables (big-endian word layout).
const TE0 = new Uint32Array(256);
const TE1 = new Uint32Array(256);
const TE2 = new Uint32Array(256);
const TE3 = new Uint32Array(256);
const TD0 = new Uint32Array(256);
const TD1 = new Uint32Array(256);
const TD2 = new Uint32Array(256);
const TD3 = new Uint32Array(256);

for (let i = 0; i < 256; i++) {
  const s = SBOX[i]!;
  const s2 = xtime(s);
  const s3 = s2 ^ s;
  const e0 = ((s2 << 24) | (s << 16) | (s << 8) | s3) >>> 0;
  TE0[i] = e0;
  TE1[i] = ((e0 >>> 8) | (e0 << 24)) >>> 0;
  TE2[i] = ((e0 >>> 16) | (e0 << 16)) >>> 0;
  TE3[i] = ((e0 >>> 24) | (e0 << 8)) >>> 0;

  const is = INV_SBOX[i]!;
  const m9 = gmul(is, 0x09);
  const mb = gmul(is, 0x0b);
  const md = gmul(is, 0x0d);
  const me = gmul(is, 0x0e);
  const d0 = ((me << 24) | (m9 << 16) | (md << 8) | mb) >>> 0;
  TD0[i] = d0;
  TD1[i] = ((d0 >>> 8) | (d0 << 24)) >>> 0;
  TD2[i] = ((d0 >>> 16) | (d0 << 16)) >>> 0;
  TD3[i] = ((d0 >>> 24) | (d0 << 8)) >>> 0;
}

function subWord(w: number): number {
  return (
    ((SBOX[(w >>> 24) & 0xff]! << 24) |
      (SBOX[(w >>> 16) & 0xff]! << 16) |
      (SBOX[(w >>> 8) & 0xff]! << 8) |
      SBOX[w & 0xff]!) >>>
    0
  );
}

function invMixColumn(w: number): number {
  return (
    (TD0[SBOX[(w >>> 24) & 0xff]!]! ^
      TD1[SBOX[(w >>> 16) & 0xff]!]! ^
      TD2[SBOX[(w >>> 8) & 0xff]!]! ^
      TD3[SBOX[w & 0xff]!]!) >>>
    0
  );
}

function expandEncKeys(key: Uint8Array): { ek: Uint32Array; rounds: number } {
  const len = key.byteLength;
  if (len !== 16 && len !== 24 && len !== 32) {
    throw new Error(`aes: invalid key length ${len} (expected 16, 24, or 32)`);
  }
  const nk = len >>> 2;
  const rounds = nk + 6;
  const totalWords = (rounds + 1) * 4;
  const ek = new Uint32Array(totalWords);
  for (let i = 0; i < nk; i++) {
    ek[i] =
      ((key[i * 4]! << 24) |
        (key[i * 4 + 1]! << 16) |
        (key[i * 4 + 2]! << 8) |
        key[i * 4 + 3]!) >>>
      0;
  }
  for (let i = nk; i < totalWords; i++) {
    let temp = ek[i - 1]!;
    if (i % nk === 0) {
      temp = (((temp << 8) | (temp >>> 24)) >>> 0);
      temp = (subWord(temp) ^ ((RCON[i / nk - 1]! << 24) >>> 0)) >>> 0;
    } else if (nk > 6 && i % nk === 4) {
      temp = subWord(temp);
    }
    ek[i] = (ek[i - nk]! ^ temp) >>> 0;
  }
  return { ek, rounds };
}

function expandDecKeys(ek: Uint32Array, rounds: number): Uint32Array {
  const dk = new Uint32Array((rounds + 1) * 4);
  for (let r = 0; r <= rounds; r++) {
    const src = (rounds - r) * 4;
    const dst = r * 4;
    if (r === 0 || r === rounds) {
      dk[dst] = ek[src]!;
      dk[dst + 1] = ek[src + 1]!;
      dk[dst + 2] = ek[src + 2]!;
      dk[dst + 3] = ek[src + 3]!;
    } else {
      dk[dst] = invMixColumn(ek[src]!);
      dk[dst + 1] = invMixColumn(ek[src + 1]!);
      dk[dst + 2] = invMixColumn(ek[src + 2]!);
      dk[dst + 3] = invMixColumn(ek[src + 3]!);
    }
  }
  return dk;
}

function encryptBlock(
  ek: Uint32Array,
  rounds: number,
  src: Uint8Array,
  srcOff: number,
  dst: Uint8Array,
  dstOff: number,
): void {
  let s0 =
    (((src[srcOff]! << 24) |
      (src[srcOff + 1]! << 16) |
      (src[srcOff + 2]! << 8) |
      src[srcOff + 3]!) ^
      ek[0]!) >>>
    0;
  let s1 =
    (((src[srcOff + 4]! << 24) |
      (src[srcOff + 5]! << 16) |
      (src[srcOff + 6]! << 8) |
      src[srcOff + 7]!) ^
      ek[1]!) >>>
    0;
  let s2 =
    (((src[srcOff + 8]! << 24) |
      (src[srcOff + 9]! << 16) |
      (src[srcOff + 10]! << 8) |
      src[srcOff + 11]!) ^
      ek[2]!) >>>
    0;
  let s3 =
    (((src[srcOff + 12]! << 24) |
      (src[srcOff + 13]! << 16) |
      (src[srcOff + 14]! << 8) |
      src[srcOff + 15]!) ^
      ek[3]!) >>>
    0;

  let k = 4;
  for (let r = 1; r < rounds; r++) {
    const t0 =
      (TE0[(s0 >>> 24) & 0xff]! ^
        TE1[(s1 >>> 16) & 0xff]! ^
        TE2[(s2 >>> 8) & 0xff]! ^
        TE3[s3 & 0xff]! ^
        ek[k]!) >>>
      0;
    const t1 =
      (TE0[(s1 >>> 24) & 0xff]! ^
        TE1[(s2 >>> 16) & 0xff]! ^
        TE2[(s3 >>> 8) & 0xff]! ^
        TE3[s0 & 0xff]! ^
        ek[k + 1]!) >>>
      0;
    const t2 =
      (TE0[(s2 >>> 24) & 0xff]! ^
        TE1[(s3 >>> 16) & 0xff]! ^
        TE2[(s0 >>> 8) & 0xff]! ^
        TE3[s1 & 0xff]! ^
        ek[k + 2]!) >>>
      0;
    const t3 =
      (TE0[(s3 >>> 24) & 0xff]! ^
        TE1[(s0 >>> 16) & 0xff]! ^
        TE2[(s1 >>> 8) & 0xff]! ^
        TE3[s2 & 0xff]! ^
        ek[k + 3]!) >>>
      0;
    s0 = t0;
    s1 = t1;
    s2 = t2;
    s3 = t3;
    k += 4;
  }

  const w0 =
    (((SBOX[(s0 >>> 24) & 0xff]! << 24) |
      (SBOX[(s1 >>> 16) & 0xff]! << 16) |
      (SBOX[(s2 >>> 8) & 0xff]! << 8) |
      SBOX[s3 & 0xff]!) ^
      ek[k]!) >>>
    0;
  const w1 =
    (((SBOX[(s1 >>> 24) & 0xff]! << 24) |
      (SBOX[(s2 >>> 16) & 0xff]! << 16) |
      (SBOX[(s3 >>> 8) & 0xff]! << 8) |
      SBOX[s0 & 0xff]!) ^
      ek[k + 1]!) >>>
    0;
  const w2 =
    (((SBOX[(s2 >>> 24) & 0xff]! << 24) |
      (SBOX[(s3 >>> 16) & 0xff]! << 16) |
      (SBOX[(s0 >>> 8) & 0xff]! << 8) |
      SBOX[s1 & 0xff]!) ^
      ek[k + 2]!) >>>
    0;
  const w3 =
    (((SBOX[(s3 >>> 24) & 0xff]! << 24) |
      (SBOX[(s0 >>> 16) & 0xff]! << 16) |
      (SBOX[(s1 >>> 8) & 0xff]! << 8) |
      SBOX[s2 & 0xff]!) ^
      ek[k + 3]!) >>>
    0;

  dst[dstOff] = w0 >>> 24;
  dst[dstOff + 1] = (w0 >>> 16) & 0xff;
  dst[dstOff + 2] = (w0 >>> 8) & 0xff;
  dst[dstOff + 3] = w0 & 0xff;
  dst[dstOff + 4] = w1 >>> 24;
  dst[dstOff + 5] = (w1 >>> 16) & 0xff;
  dst[dstOff + 6] = (w1 >>> 8) & 0xff;
  dst[dstOff + 7] = w1 & 0xff;
  dst[dstOff + 8] = w2 >>> 24;
  dst[dstOff + 9] = (w2 >>> 16) & 0xff;
  dst[dstOff + 10] = (w2 >>> 8) & 0xff;
  dst[dstOff + 11] = w2 & 0xff;
  dst[dstOff + 12] = w3 >>> 24;
  dst[dstOff + 13] = (w3 >>> 16) & 0xff;
  dst[dstOff + 14] = (w3 >>> 8) & 0xff;
  dst[dstOff + 15] = w3 & 0xff;
}

function decryptBlock(
  dk: Uint32Array,
  rounds: number,
  src: Uint8Array,
  srcOff: number,
  dst: Uint8Array,
  dstOff: number,
): void {
  let s0 =
    (((src[srcOff]! << 24) |
      (src[srcOff + 1]! << 16) |
      (src[srcOff + 2]! << 8) |
      src[srcOff + 3]!) ^
      dk[0]!) >>>
    0;
  let s1 =
    (((src[srcOff + 4]! << 24) |
      (src[srcOff + 5]! << 16) |
      (src[srcOff + 6]! << 8) |
      src[srcOff + 7]!) ^
      dk[1]!) >>>
    0;
  let s2 =
    (((src[srcOff + 8]! << 24) |
      (src[srcOff + 9]! << 16) |
      (src[srcOff + 10]! << 8) |
      src[srcOff + 11]!) ^
      dk[2]!) >>>
    0;
  let s3 =
    (((src[srcOff + 12]! << 24) |
      (src[srcOff + 13]! << 16) |
      (src[srcOff + 14]! << 8) |
      src[srcOff + 15]!) ^
      dk[3]!) >>>
    0;

  let k = 4;
  for (let r = 1; r < rounds; r++) {
    const t0 =
      (TD0[(s0 >>> 24) & 0xff]! ^
        TD1[(s3 >>> 16) & 0xff]! ^
        TD2[(s2 >>> 8) & 0xff]! ^
        TD3[s1 & 0xff]! ^
        dk[k]!) >>>
      0;
    const t1 =
      (TD0[(s1 >>> 24) & 0xff]! ^
        TD1[(s0 >>> 16) & 0xff]! ^
        TD2[(s3 >>> 8) & 0xff]! ^
        TD3[s2 & 0xff]! ^
        dk[k + 1]!) >>>
      0;
    const t2 =
      (TD0[(s2 >>> 24) & 0xff]! ^
        TD1[(s1 >>> 16) & 0xff]! ^
        TD2[(s0 >>> 8) & 0xff]! ^
        TD3[s3 & 0xff]! ^
        dk[k + 2]!) >>>
      0;
    const t3 =
      (TD0[(s3 >>> 24) & 0xff]! ^
        TD1[(s2 >>> 16) & 0xff]! ^
        TD2[(s1 >>> 8) & 0xff]! ^
        TD3[s0 & 0xff]! ^
        dk[k + 3]!) >>>
      0;
    s0 = t0;
    s1 = t1;
    s2 = t2;
    s3 = t3;
    k += 4;
  }

  const w0 =
    (((INV_SBOX[(s0 >>> 24) & 0xff]! << 24) |
      (INV_SBOX[(s3 >>> 16) & 0xff]! << 16) |
      (INV_SBOX[(s2 >>> 8) & 0xff]! << 8) |
      INV_SBOX[s1 & 0xff]!) ^
      dk[k]!) >>>
    0;
  const w1 =
    (((INV_SBOX[(s1 >>> 24) & 0xff]! << 24) |
      (INV_SBOX[(s0 >>> 16) & 0xff]! << 16) |
      (INV_SBOX[(s3 >>> 8) & 0xff]! << 8) |
      INV_SBOX[s2 & 0xff]!) ^
      dk[k + 1]!) >>>
    0;
  const w2 =
    (((INV_SBOX[(s2 >>> 24) & 0xff]! << 24) |
      (INV_SBOX[(s1 >>> 16) & 0xff]! << 16) |
      (INV_SBOX[(s0 >>> 8) & 0xff]! << 8) |
      INV_SBOX[s3 & 0xff]!) ^
      dk[k + 2]!) >>>
    0;
  const w3 =
    (((INV_SBOX[(s3 >>> 24) & 0xff]! << 24) |
      (INV_SBOX[(s2 >>> 16) & 0xff]! << 16) |
      (INV_SBOX[(s1 >>> 8) & 0xff]! << 8) |
      INV_SBOX[s0 & 0xff]!) ^
      dk[k + 3]!) >>>
    0;

  dst[dstOff] = w0 >>> 24;
  dst[dstOff + 1] = (w0 >>> 16) & 0xff;
  dst[dstOff + 2] = (w0 >>> 8) & 0xff;
  dst[dstOff + 3] = w0 & 0xff;
  dst[dstOff + 4] = w1 >>> 24;
  dst[dstOff + 5] = (w1 >>> 16) & 0xff;
  dst[dstOff + 6] = (w1 >>> 8) & 0xff;
  dst[dstOff + 7] = w1 & 0xff;
  dst[dstOff + 8] = w2 >>> 24;
  dst[dstOff + 9] = (w2 >>> 16) & 0xff;
  dst[dstOff + 10] = (w2 >>> 8) & 0xff;
  dst[dstOff + 11] = w2 & 0xff;
  dst[dstOff + 12] = w3 >>> 24;
  dst[dstOff + 13] = (w3 >>> 16) & 0xff;
  dst[dstOff + 14] = (w3 >>> 8) & 0xff;
  dst[dstOff + 15] = w3 & 0xff;
}

export function aesEcbEncrypt(key: Uint8Array, plain: Uint8Array): Uint8Array {
  if (plain.byteLength % 16 !== 0) {
    throw new Error(`aes-ecb: plaintext length ${plain.byteLength} not multiple of 16`);
  }
  const { ek, rounds } = expandEncKeys(key);
  const out = new Uint8Array(plain.byteLength);
  for (let off = 0; off < plain.byteLength; off += 16) {
    encryptBlock(ek, rounds, plain, off, out, off);
  }
  return out;
}

export function aesEcbDecrypt(key: Uint8Array, cipher: Uint8Array): Uint8Array {
  if (cipher.byteLength % 16 !== 0) {
    throw new Error(`aes-ecb: ciphertext length ${cipher.byteLength} not multiple of 16`);
  }
  const { ek, rounds } = expandEncKeys(key);
  const dk = expandDecKeys(ek, rounds);
  const out = new Uint8Array(cipher.byteLength);
  for (let off = 0; off < cipher.byteLength; off += 16) {
    decryptBlock(dk, rounds, cipher, off, out, off);
  }
  return out;
}

export function aesCbcEncrypt(
  key: Uint8Array,
  iv: Uint8Array,
  plain: Uint8Array,
  opts?: { padding?: "none" | "pkcs7" },
): Uint8Array {
  if (iv.byteLength !== 16) throw new Error(`aes-cbc: IV must be 16 bytes, got ${iv.byteLength}`);
  let input = plain;
  if (opts?.padding === "pkcs7") {
    const pad = 16 - (plain.byteLength % 16);
    input = new Uint8Array(plain.byteLength + pad);
    input.set(plain, 0);
    input.fill(pad, plain.byteLength);
  } else if (plain.byteLength % 16 !== 0) {
    throw new Error(`aes-cbc: plaintext length ${plain.byteLength} not multiple of 16`);
  }
  const { ek, rounds } = expandEncKeys(key);
  const out = new Uint8Array(input.byteLength);
  const block = new Uint8Array(16);
  let prev = iv;
  let prevOff = 0;
  for (let off = 0; off < input.byteLength; off += 16) {
    for (let i = 0; i < 16; i++) block[i] = input[off + i]! ^ prev[prevOff + i]!;
    encryptBlock(ek, rounds, block, 0, out, off);
    prev = out;
    prevOff = off;
  }
  return out;
}

export function aesCbcDecrypt(
  key: Uint8Array,
  iv: Uint8Array,
  cipher: Uint8Array,
  opts?: { padding?: "none" | "pkcs7" },
): Uint8Array {
  if (iv.byteLength !== 16) throw new Error(`aes-cbc: IV must be 16 bytes, got ${iv.byteLength}`);
  if (cipher.byteLength % 16 !== 0) {
    throw new Error(`aes-cbc: ciphertext length ${cipher.byteLength} not multiple of 16`);
  }
  if (cipher.byteLength === 0) {
    if (opts?.padding === "pkcs7") throw new Error("aes-cbc: empty pkcs7 ciphertext");
    return new Uint8Array(0);
  }
  const { ek, rounds } = expandEncKeys(key);
  const dk = expandDecKeys(ek, rounds);
  const out = new Uint8Array(cipher.byteLength);
  let prev = iv;
  let prevOff = 0;
  for (let off = 0; off < cipher.byteLength; off += 16) {
    decryptBlock(dk, rounds, cipher, off, out, off);
    for (let i = 0; i < 16; i++) out[off + i] = out[off + i]! ^ prev[prevOff + i]!;
    prev = cipher;
    prevOff = off;
  }
  if (opts?.padding === "pkcs7") {
    const pad = out[out.byteLength - 1]!;
    if (pad < 1 || pad > 16) throw new Error(`aes-cbc: invalid pkcs7 padding byte ${pad}`);
    for (let i = out.byteLength - pad; i < out.byteLength; i++) {
      if (out[i] !== pad) throw new Error("aes-cbc: invalid pkcs7 padding");
    }
    return out.subarray(0, out.byteLength - pad);
  }
  return out;
}

/**
 * Reusable synchronous AES-128-CBC decrypter with pre-expanded inverse T-table round keys.
 * Hot-path designed for FairPlay cbcs per-sample decryption in Web Workers (zero async Promise overhead).
 */
export class Aes128CbcDecrypter {
  private readonly dk: Uint32Array;

  constructor(key: Uint8Array) {
    if (key.byteLength !== 16) {
      throw new Error(`Aes128CbcDecrypter: key must be 16 bytes, got ${key.byteLength}`);
    }
    const { ek, rounds } = expandEncKeys(key);
    this.dk = expandDecKeys(ek, rounds);
  }

  /** Decrypts `len` bytes (truncated to 16-byte block boundary) in-place or into `dst`. */
  decryptBlocks(iv: Uint8Array, src: Uint8Array, dst: Uint8Array, len = src.byteLength): void {
    const n = len & ~15;
    if (n === 0) return;
    const dk = this.dk;

    let iv0 = ((iv[0]! << 24) | (iv[1]! << 16) | (iv[2]! << 8) | iv[3]!) >>> 0;
    let iv1 = ((iv[4]! << 24) | (iv[5]! << 16) | (iv[6]! << 8) | iv[7]!) >>> 0;
    let iv2 = ((iv[8]! << 24) | (iv[9]! << 16) | (iv[10]! << 8) | iv[11]!) >>> 0;
    let iv3 = ((iv[12]! << 24) | (iv[13]! << 16) | (iv[14]! << 8) | iv[15]!) >>> 0;

    for (let off = 0; off < n; off += 16) {
      const c0 = ((src[off]! << 24) | (src[off + 1]! << 16) | (src[off + 2]! << 8) | src[off + 3]!) >>> 0;
      const c1 = ((src[off + 4]! << 24) | (src[off + 5]! << 16) | (src[off + 6]! << 8) | src[off + 7]!) >>> 0;
      const c2 = ((src[off + 8]! << 24) | (src[off + 9]! << 16) | (src[off + 10]! << 8) | src[off + 11]!) >>> 0;
      const c3 = ((src[off + 12]! << 24) | (src[off + 13]! << 16) | (src[off + 14]! << 8) | src[off + 15]!) >>> 0;

      let s0 = (c0 ^ dk[0]!) >>> 0;
      let s1 = (c1 ^ dk[1]!) >>> 0;
      let s2 = (c2 ^ dk[2]!) >>> 0;
      let s3 = (c3 ^ dk[3]!) >>> 0;

      for (let k = 4; k < 40; k += 4) {
        const t0 =
          (TD0[(s0 >>> 24) & 0xff]! ^
            TD1[(s3 >>> 16) & 0xff]! ^
            TD2[(s2 >>> 8) & 0xff]! ^
            TD3[s1 & 0xff]! ^
            dk[k]!) >>>
          0;
        const t1 =
          (TD0[(s1 >>> 24) & 0xff]! ^
            TD1[(s0 >>> 16) & 0xff]! ^
            TD2[(s3 >>> 8) & 0xff]! ^
            TD3[s2 & 0xff]! ^
            dk[k + 1]!) >>>
          0;
        const t2 =
          (TD0[(s2 >>> 24) & 0xff]! ^
            TD1[(s1 >>> 16) & 0xff]! ^
            TD2[(s0 >>> 8) & 0xff]! ^
            TD3[s3 & 0xff]! ^
            dk[k + 2]!) >>>
          0;
        const t3 =
          (TD0[(s3 >>> 24) & 0xff]! ^
            TD1[(s2 >>> 16) & 0xff]! ^
            TD2[(s1 >>> 8) & 0xff]! ^
            TD3[s0 & 0xff]! ^
            dk[k + 3]!) >>>
          0;
        s0 = t0;
        s1 = t1;
        s2 = t2;
        s3 = t3;
      }

      const p0 =
        (((INV_SBOX[(s0 >>> 24) & 0xff]! << 24) |
          (INV_SBOX[(s3 >>> 16) & 0xff]! << 16) |
          (INV_SBOX[(s2 >>> 8) & 0xff]! << 8) |
          INV_SBOX[s1 & 0xff]!) ^
          dk[40]! ^
          iv0) >>>
        0;
      const p1 =
        (((INV_SBOX[(s1 >>> 24) & 0xff]! << 24) |
          (INV_SBOX[(s0 >>> 16) & 0xff]! << 16) |
          (INV_SBOX[(s3 >>> 8) & 0xff]! << 8) |
          INV_SBOX[s2 & 0xff]!) ^
          dk[41]! ^
          iv1) >>>
        0;
      const p2 =
        (((INV_SBOX[(s2 >>> 24) & 0xff]! << 24) |
          (INV_SBOX[(s1 >>> 16) & 0xff]! << 16) |
          (INV_SBOX[(s0 >>> 8) & 0xff]! << 8) |
          INV_SBOX[s3 & 0xff]!) ^
          dk[42]! ^
          iv2) >>>
        0;
      const p3 =
        (((INV_SBOX[(s3 >>> 24) & 0xff]! << 24) |
          (INV_SBOX[(s2 >>> 16) & 0xff]! << 16) |
          (INV_SBOX[(s1 >>> 8) & 0xff]! << 8) |
          INV_SBOX[s0 & 0xff]!) ^
          dk[43]! ^
          iv3) >>>
        0;

      dst[off] = p0 >>> 24;
      dst[off + 1] = (p0 >>> 16) & 0xff;
      dst[off + 2] = (p0 >>> 8) & 0xff;
      dst[off + 3] = p0 & 0xff;
      dst[off + 4] = p1 >>> 24;
      dst[off + 5] = (p1 >>> 16) & 0xff;
      dst[off + 6] = (p1 >>> 8) & 0xff;
      dst[off + 7] = p1 & 0xff;
      dst[off + 8] = p2 >>> 24;
      dst[off + 9] = (p2 >>> 16) & 0xff;
      dst[off + 10] = (p2 >>> 8) & 0xff;
      dst[off + 11] = p2 & 0xff;
      dst[off + 12] = p3 >>> 24;
      dst[off + 13] = (p3 >>> 16) & 0xff;
      dst[off + 14] = (p3 >>> 8) & 0xff;
      dst[off + 15] = p3 & 0xff;

      iv0 = c0;
      iv1 = c1;
      iv2 = c2;
      iv3 = c3;
    }
  }
}
