// Strictly zero-dependency pure-TypeScript FIPS 180-4 SHA-1.

const W = new Uint32Array(80);

function rotl(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

export class Sha1 {
  private h0 = 0x67452301;
  private h1 = 0xefcdab89;
  private h2 = 0x98badcfe;
  private h3 = 0x10325476;
  private h4 = 0xc3d2e1f0;
  private readonly buf = new Uint8Array(64);
  private bufLen = 0;
  private totalLen = 0n;

  private compress(block: Uint8Array, off: number): void {
    for (let i = 0; i < 16; i++) {
      const p = off + i * 4;
      W[i] = ((block[p]! << 24) | (block[p + 1]! << 16) | (block[p + 2]! << 8) | block[p + 3]!) >>> 0;
    }
    for (let i = 16; i < 80; i++) {
      W[i] = rotl((W[i - 3]! ^ W[i - 8]! ^ W[i - 14]! ^ W[i - 16]!) >>> 0, 1);
    }

    let a = this.h0;
    let b = this.h1;
    let c = this.h2;
    let d = this.h3;
    let e = this.h4;

    for (let i = 0; i < 80; i++) {
      let f: number;
      let k: number;
      if (i < 20) {
        f = ((b & c) | (~b & d)) >>> 0;
        k = 0x5a827999;
      } else if (i < 40) {
        f = (b ^ c ^ d) >>> 0;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = ((b & c) | (b & d) | (c & d)) >>> 0;
        k = 0x8f1bbcdc;
      } else {
        f = (b ^ c ^ d) >>> 0;
        k = 0xca62c1d6;
      }
      const temp = (rotl(a, 5) + f + e + k + W[i]!) >>> 0;
      e = d;
      d = c;
      c = rotl(b, 30);
      b = a;
      a = temp;
    }

    this.h0 = (this.h0 + a) >>> 0;
    this.h1 = (this.h1 + b) >>> 0;
    this.h2 = (this.h2 + c) >>> 0;
    this.h3 = (this.h3 + d) >>> 0;
    this.h4 = (this.h4 + e) >>> 0;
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
    dv.setUint32(pad.byteLength - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
    dv.setUint32(pad.byteLength - 4, Number(bitLen & 0xffffffffn), false);
    this.update(pad);

    const out = new Uint8Array(20);
    const odv = new DataView(out.buffer);
    odv.setUint32(0, this.h0, false);
    odv.setUint32(4, this.h1, false);
    odv.setUint32(8, this.h2, false);
    odv.setUint32(12, this.h3, false);
    odv.setUint32(16, this.h4, false);
    return out;
  }
}

export function sha1(data: Uint8Array): Uint8Array {
  return new Sha1().update(data).digest();
}
