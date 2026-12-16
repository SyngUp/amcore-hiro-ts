// Pure-TS port of Hiro@e3e24da hiro/classic_seed_expand.py.
// Expands (x16, context384, key60, meta10Raw, meta18Raw) into the 384-byte per-account
// Classic media VM seed using only Web-standard AES-128-ECB.

import { aesEcbDecrypt } from "../crypto/aes.js";
import {
  _CT_MASK,
  _D_TAB,
  _K_WRAP,
  _M16,
  _M32,
  _RSI16,
  _S8_TAIL,
  _T_BASE,
  deriveKey16Kernel,
} from "./classic-seed-expand-kernels.js";

export { _RSI16, _S8_TAIL };

function u8(v: number): number {
  return v & 0xff;
}

type Pre14 = readonly [number, number, number, number, number, number, number, number, number, number, number, number, number, number];
function preCombine(s: readonly number[]): Pre14 {
  const [s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15] = s as unknown as [
    number, number, number, number, number, number, number, number,
    number, number, number, number, number, number, number, number,
  ];
  const cl = u8((s0 - 0x73) ^ u8(0xa7 * s14 + 0x12));
  const r14Base = u8(0x59 * u8(s6 - s2));
  const m168 = u8(0x59 * u8(s4 - s10) + 0xeb);
  const r9 = u8(0xa7 * s9 + 0x12);
  const m230 = u8(u8(0xa7 * s15 + 0x12) & r9) ^ 0x07;
  const sil = u8(u8(0xa7 * s1 + 0x12) ^ (r14Base ^ 0x15));
  const m140 = u8(cl + 0x5b);
  const m4e0 = u8(s0 + m140 + 0x32) ^ 0x50;
  const cl2 = u8(u8(0xa7 * s7 + 0x12) ^ m4e0);
  const m160 = cl2 ^ 0x2f;
  const m200 = sil ^ 0x7b;
  const m1a0 = u8(u8(0xa7 * s6 + (m200 ^ 0x6e) + 0x12)) ^ 0x5b;
  const m188 = u8(0xa7 * u8(s5 + s3));
  const m1e8 = u8(u8(m188 + 0x24) | u8(0xa7 * s13 + 0x12)) ^ 0x50;
  const mB8 = u8(0xa7 * u8(s12 + s7) + 0xbf);
  const m238 = u8(u8(0xa7 * s11 + mB8 + 0x2f)) ^ 0xec;
  const m1b0 = u8(r14Base + 0x5d) ^ 0x2f;
  const m170 = u8(0xa7 * s8 - mB8 + 0xad);
  const m1c8 = u8(m170 * r9 + 0xfb);
  return [m168, m140, m4e0, m160, m200, m188, mB8, m170, m1c8, m230, m1a0, m1e8, m238, m1b0] as const;
}

function expandHalf2(key16: Uint8Array, in16: Uint8Array, uIn16: Uint8Array, state384: Uint8Array): Uint8Array {
  const ct = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    ct[i] = _T_BASE[3 - (i & 3)]![key16[i]!]! ^ _CT_MASK[i]!;
  }
  const masterKey = aesEcbDecrypt(_K_WRAP, ct);
  const dec384 = aesEcbDecrypt(masterKey, state384);

  let s: number[] = [u8(0xa7 * in16[0]! + 0x85), ...in16.slice(1)];
  const out = new Uint8Array(384);
  for (let blk = 0; blk < 24; blk++) {
    const [
      m168, m140, m4e0, m160, m200, m188, mB8, m170,
      m1c8, m230, m1a0, m1e8, m238, m1b0,
    ] = preCombine(s);
    const off = 16 * blk;
    const iv = blk === 0 ? uIn16 : state384.subarray(off - 16, off);
    const d: number[] = [];
    for (let i = 0; i < 16; i++) {
      d.push(_D_TAB[i]![(dec384[off + i]! ^ iv[i]! ^ 0x12) & 0xff]!);
    }

    const m90 = u8(d[2]! + m140! + 0x77);
    const m80 = d[6]! ^ m1b0!;
    const mA0 = d[15]!;
    const mA8 = u8(d[4]! + m170!);
    const mC8 = d[3]!;
    const m100 = d[7]! ^ m160!;
    const m70 = d[11]!;
    const m138 = d[10]! ^ m1a0!;
    const m88 = u8(d[14]! - m168! + 0x2a);
    const m150 = d[5]! ^ m1e8!;
    const r14 = u8(d[1]! - m1c8! + 0xfb);
    const r8 = u8(d[13]! - m188! + 0x53);
    const r15 = d[12]! ^ m4e0!;
    const m48 = s[10]!;
    const o0 = u8(0x59 * m48 + d[0]! + 0xee);
    const mb8p = u8(mB8! + 0x65);
    const o8 = (d[8]! ^ mb8p) ^ 0x49;
    const dl9 = d[9]!;

    out[off] = o0;
    out[off + 1] = r14;
    out[off + 2] = u8(m90 + 0x2e);
    out[off + 3] = u8((mC8 ^ 0x34) + 0x0d);
    out[off + 4] = mA8;
    out[off + 5] = m150 ^ 0xf0;
    out[off + 6] = m80 ^ 0xa2;
    out[off + 7] = m100 ^ 0xfa;
    out[off + 8] = o8;
    out[off + 9] = dl9 ^ m200! ^ 0xf6;
    out[off + 10] = m138 ^ 0x96;
    out[off + 11] = m70 ^ m238! ^ 0xbe;
    out[off + 12] = r15 ^ 0x13;
    out[off + 13] = u8(r8 - 0x77);
    out[off + 14] = u8(m88 - 0x3f);
    out[off + 15] = mA0 ^ m230! ^ 0xd6;

    s = [
      u8(u8(r15 ^ 0xec) + u8(m4e0 ^ 0x50) + 0x74),
      u8(23 * (dl9 ^ 0x8c) + 0x62),
      u8(23 * u8(u8(m1b0 ^ 0x2f) + u8(m80 ^ 0xa2)) + 0x62),
      u8(23 * (mC8 ^ 0xcb) + 0x79),
      u8(23 * u8(u8(0xa7 * m48 + 0x12) ^ o0) + 0x62),
      u8(23 * u8(m188 - r8) + 0x4f),
      u8(23 * u8(u8(m1a0 ^ 0x5b) + u8(m138 ^ 0x96)) + 0x62),
      u8(23 * u8(u8(m160 ^ 0x7f) + u8(m100 ^ 0xfa)) + 0x62),
      u8(23 * (mA8 & m170) + 0x62),
      u8(23 * (r14 | u8(m1c8 + 5)) + 0x62),
      u8(23 * u8(m168 - m88) + 0xee),
      u8(23 * (m70 ^ 0xd2) + 0x62),
      u8(23 * u8(o8 + mb8p) + 0x62),
      u8(23 * u8(u8(m1e8 ^ 0x50) + u8(m150 ^ 0x0f)) + 0x79),
      u8(23 * u8(m90 + m140) + 0x57),
      u8(23 * (mA0 ^ 0xd1) + 0x62),
    ];
  }
  return out;
}

function asBytes(value: Uint8Array | ArrayBufferView, label: string): Uint8Array {
  if (!ArrayBuffer.isView(value)) throw new TypeError(`${label} must be bytes-like`);
  return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
}

/** Derive the 384-byte Classic media VM seed from account fields and sinf2 metadata. */
export function deriveSeed(
  x16: Uint8Array | ArrayBufferView,
  context384: Uint8Array | ArrayBufferView,
  key60: Uint8Array | ArrayBufferView,
  meta10Raw: number | bigint,
  meta18Raw: number | bigint,
): Uint8Array {
  const bIn16 = asBytes(x16, "x16");
  const bState = asBytes(context384, "context384");
  const bKey = asBytes(key60, "key60");
  if (bIn16.length !== 16) throw new Error(`x16 must be 16 bytes, got ${bIn16.length}`);
  if (bState.length !== 384) throw new Error(`context must be 384 bytes, got ${bState.length}`);
  if (bKey.length !== 60) throw new Error(`descriptor key must be 60 bytes, got ${bKey.length}`);

  const uIn16 = new Uint8Array(16);
  for (let i = 0; i < 16; i++) uIn16[i] = (0xa7 * bIn16[i]! + 0x12) & 0xff;
  const mask39 = 0x7fffffffffn;
  const ta = Number(BigInt.asUintN(64, BigInt(meta10Raw)) & mask39);
  const tb = Number(BigInt.asUintN(64, BigInt(meta18Raw)) & mask39);
  const key16 = deriveKey16Kernel(uIn16, bKey, ta, tb);
  return expandHalf2(key16, bIn16, uIn16, bState);
}

export const classicSeedExpand = { deriveSeed };
