// Strictly zero-dependency pure-TypeScript RFC 1321 MD5.

const SHIFT = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const K = new Uint32Array(64);
for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;

export class Md5 {
  private a0 = 0x67452301;
  private b0 = 0xefcdab89;
  private c0 = 0x98badcfe;
  private d0 = 0x10325476;
  private readonly buf = new Uint8Array(64);
  private bufLen = 0;
  private totalLen = 0n;

  private compress(block: Uint8Array, off: number): void {
    const m = new Uint32Array(16);
    for (let i = 0; i < 16; i++) {
      const p = off + i * 4;
      m[i] = (block[p]! | (block[p + 1]! << 8) | (block[p + 2]! << 16) | (block[p + 3]! << 24)) >>> 0;
    }
    let a = this.a0;
    let b = this.b0;
    let c = this.c0;
    let d = this.d0;
    for (let i = 0; i < 64; i++) {
      let f: number;
      let g: number;
      if (i < 16) {
        f = (b & c) | (~b & d);
        g = i;
      } else if (i < 32) {
        f = (d & b) | (~d & c);
        g = (5 * i + 1) & 15;
      } else if (i < 48) {
        f = b ^ c ^ d;
        g = (3 * i + 5) & 15;
      } else {
        f = c ^ (b | ~d);
        g = (7 * i) & 15;
      }
      const sum = (a + f + K[i]! + m[g]!) >>> 0;
      const rot = ((sum << SHIFT[i]!) | (sum >>> (32 - SHIFT[i]!))) >>> 0;
      a = d;
      d = c;
      c = b;
      b = (b + rot) >>> 0;
    }
    this.a0 = (this.a0 + a) >>> 0;
    this.b0 = (this.b0 + b) >>> 0;
    this.c0 = (this.c0 + c) >>> 0;
    this.d0 = (this.d0 + d) >>> 0;
  }

  update(data: Uint8Array): this {
    this.totalLen += BigInt(data.byteLength);
    let off = 0;
    if (this.bufLen > 0) {
      const take = Math.min(64 - this.bufLen, data.byteLength);
      this.buf.set(data.subarray(0, take), this.bufLen);
      this.bufLen += take;
      off += take;
      if (this.bufLen === 64) {
        this.compress(this.buf, 0);
        this.bufLen = 0;
      }
    }
    while (off + 64 <= data.byteLength) {
      this.compress(data, off);
      off += 64;
    }
    if (off < data.byteLength) {
      this.buf.set(data.subarray(off), 0);
      this.bufLen = data.byteLength - off;
    }
    return this;
  }

  digest(): Uint8Array {
    const bitLen = this.totalLen * 8n;
    const pad = new Uint8Array(this.bufLen < 56 ? 64 - this.bufLen : 128 - this.bufLen);
    pad[0] = 0x80;
    const dv = new DataView(pad.buffer);
    dv.setUint32(pad.byteLength - 8, Number(bitLen & 0xffffffffn), true);
    dv.setUint32(pad.byteLength - 4, Number((bitLen >> 32n) & 0xffffffffn), true);
    this.update(pad);
    const out = new Uint8Array(16);
    const odv = new DataView(out.buffer);
    odv.setUint32(0, this.a0, true);
    odv.setUint32(4, this.b0, true);
    odv.setUint32(8, this.c0, true);
    odv.setUint32(12, this.d0, true);
    return out;
  }
}

export function md5(data: Uint8Array): Uint8Array {
  return new Md5().update(data).digest();
}
