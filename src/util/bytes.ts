// Shared byte helpers for the zero-dependency pure-TS core.

const HEX = "0123456789abcdef";

export function toHex(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += HEX[b[i]! >> 4]! + HEX[b[i]! & 15]!;
  return s;
}

export function fromHex(hex: string): Uint8Array {
  const clean = hex.replace(/\s+/g, "");
  if (clean.length % 2 !== 0) throw new Error(`fromHex: odd length ${clean.length}`);
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const v = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(v)) throw new Error(`fromHex: invalid hex at ${i * 2}`);
    out[i] = v;
  }
  return out;
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_REV = (() => {
  const t = new Int16Array(256).fill(-1);
  for (let i = 0; i < 64; i++) t[B64.charCodeAt(i)] = i;
  t["-".charCodeAt(0)] = 62;
  t["_".charCodeAt(0)] = 63;
  return t;
})();

export function toB64(b: Uint8Array): string {
  let s = "";
  let i = 0;
  for (; i + 2 < b.length; i += 3) {
    const n = (b[i]! << 16) | (b[i + 1]! << 8) | b[i + 2]!;
    s += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + B64[(n >> 6) & 63]! + B64[n & 63]!;
  }
  const rem = b.length - i;
  if (rem === 1) {
    const n = b[i]! << 16;
    s += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + "==";
  } else if (rem === 2) {
    const n = (b[i]! << 16) | (b[i + 1]! << 8);
    s += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + B64[(n >> 6) & 63]! + "=";
  }
  return s;
}

/** Decodes standard or URL-safe base64 (padded or unpadded); ignores whitespace. */
export function fromB64(s: string): Uint8Array {
  const clean = s.replace(/[\s=]+/g, "");
  if (clean.length % 4 === 1) throw new Error("fromB64: invalid length");
  const out = new Uint8Array(Math.floor((clean.length * 3) / 4));
  let o = 0;
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < clean.length; i++) {
    const code = clean.charCodeAt(i);
    const v = code < 256 ? B64_REV[code]! : -1;
    if (v < 0) throw new Error(`fromB64: invalid character at ${i}`);
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  return out.subarray(0, o);
}

const te = new TextEncoder();
const td = new TextDecoder();
export const utf8 = (s: string): Uint8Array => te.encode(s);
export const fromUtf8 = (b: Uint8Array): string => td.decode(b);

export function concat(...parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

export function xorInto(dst: Uint8Array, src: Uint8Array): void {
  for (let i = 0; i < dst.length; i++) dst[i]! ^= src[i]!;
}

export const u32be = (b: Uint8Array, o = 0): number =>
  ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;
export const u32le = (b: Uint8Array, o = 0): number =>
  (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;
export const u16be = (b: Uint8Array, o = 0): number => (b[o]! << 8) | b[o + 1]!;

export function putU32be(b: Uint8Array, o: number, v: number): void {
  b[o] = v >>> 24;
  b[o + 1] = v >>> 16;
  b[o + 2] = v >>> 8;
  b[o + 3] = v;
}
export function putU32le(b: Uint8Array, o: number, v: number): void {
  b[o] = v;
  b[o + 1] = v >>> 8;
  b[o + 2] = v >>> 16;
  b[o + 3] = v >>> 24;
}
export function putU16be(b: Uint8Array, o: number, v: number): void {
  b[o] = v >>> 8;
  b[o + 1] = v;
}

export function u64be(b: Uint8Array, o = 0): bigint {
  return (BigInt(u32be(b, o)) << 32n) | BigInt(u32be(b, o + 4));
}
export function u64le(b: Uint8Array, o = 0): bigint {
  return (BigInt(u32le(b, o + 4)) << 32n) | BigInt(u32le(b, o));
}
export function putU64be(b: Uint8Array, o: number, v: bigint): void {
  const x = BigInt.asUintN(64, v);
  putU32be(b, o, Number(x >> 32n));
  putU32be(b, o + 4, Number(x & 0xffffffffn));
}
export function putU64le(b: Uint8Array, o: number, v: bigint): void {
  const x = BigInt.asUintN(64, v);
  putU32le(b, o, Number(x & 0xffffffffn));
  putU32le(b, o + 4, Number(x >> 32n));
}

export class ByteWriter {
  private buf: Uint8Array;
  private n = 0;

  constructor(cap = 256) {
    this.buf = new Uint8Array(cap);
  }

  private grow(extra: number): void {
    if (this.n + extra <= this.buf.length) return;
    let cap = this.buf.length * 2;
    while (cap < this.n + extra) cap *= 2;
    const nb = new Uint8Array(cap);
    nb.set(this.buf.subarray(0, this.n));
    this.buf = nb;
  }

  get length(): number {
    return this.n;
  }

  bytes(b: Uint8Array): this {
    this.grow(b.length);
    this.buf.set(b, this.n);
    this.n += b.length;
    return this;
  }

  u8(v: number): this {
    this.grow(1);
    this.buf[this.n++] = v;
    return this;
  }

  u16be(v: number): this {
    this.grow(2);
    putU16be(this.buf, this.n, v);
    this.n += 2;
    return this;
  }

  u32be(v: number): this {
    this.grow(4);
    putU32be(this.buf, this.n, v);
    this.n += 4;
    return this;
  }

  u32le(v: number): this {
    this.grow(4);
    putU32le(this.buf, this.n, v);
    this.n += 4;
    return this;
  }

  u64be(v: bigint): this {
    this.grow(8);
    putU64be(this.buf, this.n, v);
    this.n += 8;
    return this;
  }

  u64le(v: bigint): this {
    this.grow(8);
    putU64le(this.buf, this.n, v);
    this.n += 8;
    return this;
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.n);
  }
}
