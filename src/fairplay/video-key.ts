// Pure-TS port of amcore-hiro-go/fairplay/video_key.go (Hiro/Kotone video_kd).
// Derives the 16-byte HLS video AES-128 key from a decrypted 448-byte FairPlay ExtendedCK payload.

import { fromB64 } from "../util/bytes.js";

export const EXTENDED_VIDEO_PAYLOAD_LEN = 448;
const VIDEO_KEY_SCHEDULE_MOD = 444;
const VIDEO_KEY_SCHEDULE_ITERS = 445;
const VIDEO_KEY_SCHEDULE_ROUNDS = 10;
const VIDEO_KEY_SCHEDULE_WORDS = 104;
const VIDEO_KEY_BASIS_WORDS = 8;

// 890 little-endian uint32 multipliers (445 forward + 445 backward) packed as <890I.
const VIDEO_KEY_MULTIPLIER_B64 =
  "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";

let cachedTables: { fwd: Uint32Array; rev: Uint32Array } | null = null;
let cachedAesSBox: Uint8Array | null = null;

function gfMulByte(a: number, b: number, poly: number): number {
  let result = 0;
  let aa = a & 0xff;
  let bb = b & 0xff;
  for (let i = 0; i < 8; i++) {
    if (bb & 1) result ^= aa;
    const hi = aa & 0x80;
    aa = (aa << 1) & 0xff;
    if (hi) aa ^= poly;
    bb >>>= 1;
  }
  return result;
}

function getAesSBox(): Uint8Array {
  if (cachedAesSBox) return cachedAesSBox;
  const exp = new Uint8Array(512);
  const log = new Uint8Array(256);
  let value = 1;
  for (let i = 0; i < 255; i++) {
    exp[i] = value;
    exp[i + 255] = value;
    log[value] = i;
    value = gfMulByte(value, 3, 0x1b);
  }
  const sbox = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    const inv = i === 0 ? 0 : exp[255 - log[i]!]!;
    sbox[i] =
      (inv ^
        (((inv << 1) | (inv >>> 7)) & 0xff) ^
        (((inv << 2) | (inv >>> 6)) & 0xff) ^
        (((inv << 3) | (inv >>> 5)) & 0xff) ^
        (((inv << 4) | (inv >>> 4)) & 0xff) ^
        0x63) &
      0xff;
  }
  cachedAesSBox = sbox;
  return sbox;
}

function getMultiplierTables(): { fwd: Uint32Array; rev: Uint32Array } {
  if (cachedTables) return cachedTables;
  const raw = fromB64(VIDEO_KEY_MULTIPLIER_B64);
  if (raw.length !== 890 * 4) {
    throw new Error(`fairplay: invalid video key multiplier table length ${raw.length}`);
  }
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const fwd = new Uint32Array(445);
  const rev = new Uint32Array(445);
  for (let i = 0; i < 445; i++) {
    fwd[i] = view.getUint32(i * 4, true);
    rev[i] = view.getUint32((445 + i) * 4, true);
  }
  cachedTables = { fwd, rev };
  return cachedTables;
}

function modIndex(x: number): number {
  const r = x % VIDEO_KEY_SCHEDULE_MOD;
  return r < 0 ? r + VIDEO_KEY_SCHEDULE_MOD : r;
}

function aes128LastRoundKey(key: Uint8Array): [number, number, number, number] {
  const sbox = getAesSBox();
  const rk = new Uint8Array(176);
  rk.set(key, 0);
  let len = 16;
  let rc = 1;
  for (let round = 0; round < VIDEO_KEY_SCHEDULE_ROUNDS; round++) {
    let t0 = sbox[rk[len - 3]!]! ^ rc;
    let t1 = sbox[rk[len - 2]!]!;
    let t2 = sbox[rk[len - 1]!]!;
    let t3 = sbox[rk[len - 4]!]!;
    rc = gfMulByte(rc, 2, 0x1b);
    for (let w = 0; w < 4; w++) {
      const n0 = rk[len - 16]! ^ t0;
      const n1 = rk[len - 15]! ^ t1;
      const n2 = rk[len - 14]! ^ t2;
      const n3 = rk[len - 13]! ^ t3;
      rk[len] = n0;
      rk[len + 1] = n1;
      rk[len + 2] = n2;
      rk[len + 3] = n3;
      len += 4;
      t0 = n0;
      t1 = n1;
      t2 = n2;
      t3 = n3;
    }
  }
  const v = new DataView(rk.buffer, rk.byteOffset, rk.byteLength);
  return [
    v.getUint32(160, false),
    v.getUint32(164, false),
    v.getUint32(168, false),
    v.getUint32(172, false),
  ];
}

function extractVideoKey(words: Uint32Array, basisLut: Uint8Array): Uint8Array {
  const inv = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    inv[basisLut[i]!] = i;
  }
  const decode = (word: number): number =>
    ((inv[word & 0xff]! |
      (inv[(word >>> 8) & 0xff]! << 8) |
      (inv[(word >>> 16) & 0xff]! << 16) |
      (inv[(word >>> 24) & 0xff]! << 24)) >>>
      0);

  const first: [number, number, number, number] = [0, 0, 0, 0];
  const last: [number, number, number, number] = [0, 0, 0, 0];
  for (let k = 0; k < 4; k++) {
    first[k] = decode((words[k]! ^ words[44 + k]!) >>> 0);
    last[k] = decode((words[40 + k]! ^ words[84 + k]!) >>> 0);
  }

  const key = new Uint8Array(16);
  const keyView = new DataView(key.buffer);
  for (let rot = 0; rot < 4; rot++) {
    for (let idx = 0; idx < 4; idx++) {
      keyView.setUint32(idx * 4, first[(idx - rot + 4) % 4]!, false);
    }
    const exp0 = last[(0 - rot + 4) % 4]!;
    const exp1 = last[(1 - rot + 4) % 4]!;
    const exp2 = last[(2 - rot + 4) % 4]!;
    const exp3 = last[(3 - rot + 4) % 4]!;
    const got = aes128LastRoundKey(key);
    if (got[0] === exp0 && got[1] === exp1 && got[2] === exp2 && got[3] === exp3) {
      return key.slice();
    }
  }
  throw new Error("fairplay: invalid ExtendedCK payload: extended payload does not contain a valid AES-128 key schedule");
}

/**
 * Derives the 16-byte HLS video AES-128 key from a decrypted 448-byte FairPlay ExtendedCK payload.
 */
export function deriveVideoKey(extendedPayload: Uint8Array): Uint8Array {
  if (extendedPayload.length !== EXTENDED_VIDEO_PAYLOAD_LEN) {
    throw new Error(
      `fairplay: invalid ExtendedCK payload: length must be ${EXTENDED_VIDEO_PAYLOAD_LEN} bytes, got ${extendedPayload.length}`,
    );
  }
  const { fwd, rev } = getMultiplierTables();
  const buf = extendedPayload.slice();
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);

  // Forward pass mutates overlapping little-endian uint32 words at offsets 0..444.
  for (let idx = 0; idx < VIDEO_KEY_SCHEDULE_ITERS; idx++) {
    const word = view.getUint32(idx, true);
    view.setUint32(idx, Math.imul(word, fwd[idx]!) >>> 0, true);
  }
  // Backward pass mutates overlapping big-endian uint32 words at offsets 444..0.
  for (let idx = 0; idx < VIDEO_KEY_SCHEDULE_ITERS; idx++) {
    const pos = VIDEO_KEY_SCHEDULE_ITERS - 1 - idx;
    const word = view.getUint32(pos, false);
    view.setUint32(pos, Math.imul(word, rev[idx]!) >>> 0, false);
  }

  const v1 = view.getUint16(446, true) % VIDEO_KEY_SCHEDULE_MOD;
  const v2 = view.getUint16(444, true) % VIDEO_KEY_SCHEDULE_MOD;
  const words = new Uint32Array(VIDEO_KEY_SCHEDULE_WORDS);
  for (let k = 0; k < VIDEO_KEY_SCHEDULE_WORDS; k++) {
    const w0 = buf[modIndex(v1 + (4 * k + 6) * v2)]!;
    const w1 = buf[modIndex(v1 + (4 * k + 5) * v2)]!;
    const w2 = buf[modIndex(v1 + (4 * k + 4) * v2)]!;
    const w3 = buf[modIndex(v1 + (4 * k + 3) * v2)]!;
    words[k] = (((w0 << 24) | (w1 << 16) | (w2 << 8) | w3) >>> 0);
  }

  const basis = new Uint8Array(VIDEO_KEY_BASIS_WORDS);
  for (let j = 0; j < VIDEO_KEY_BASIS_WORDS; j++) {
    basis[j] = buf[modIndex(v1 - (10 + j) * v2)]! ^ buf[modIndex(v1 - (18 + j) * v2)]!;
  }

  const basisLut = new Uint8Array(256);
  const seen = new Uint8Array(256);
  let uniqueCount = 0;
  for (let x = 0; x < 256; x++) {
    let val = 0;
    for (let bit = 0; bit < 8; bit++) {
      if ((x >>> (7 - bit)) & 1) {
        val ^= basis[bit]!;
      }
    }
    basisLut[x] = val;
    if (seen[val] === 0) {
      seen[val] = 1;
      uniqueCount++;
    }
  }
  if (uniqueCount !== 256) {
    throw new Error("fairplay: invalid ExtendedCK payload: extended payload basis is singular");
  }
  return extractVideoKey(words, basisLut);
}
