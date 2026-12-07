// ISO BMFF / MP4 box reader, writer, and streaming chunk assembler.

import { concat, putU32be, u32be, u64be, utf8 } from "../util/bytes.js";

const td = new TextDecoder();

export interface Box {
  type: string;
  start: number;
  size: number;
  header: number;
  dataStart: number;
  end: number;
}

export function boxType(buf: Uint8Array, off: number): string {
  return td.decode(buf.subarray(off + 4, off + 8));
}

export function readBox(buf: Uint8Array, off: number, end = buf.length): Box {
  if (off + 8 > end) throw new Error(`mp4: truncated box header at ${off}`);
  let size = u32be(buf, off);
  let header = 8;
  if (size === 1) {
    if (off + 16 > end) throw new Error(`mp4: truncated 64-bit box header at ${off}`);
    size = Number(u64be(buf, off + 8));
    header = 16;
  } else if (size === 0) {
    size = end - off;
  }
  if (size < header || off + size > end) {
    throw new Error(`mp4: invalid box ${boxType(buf, off)} size ${size} at ${off}`);
  }
  return {
    type: boxType(buf, off),
    start: off,
    size,
    header,
    dataStart: off + header,
    end: off + size,
  };
}

export function writeBox(type: string, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(8 + payload.byteLength);
  putU32be(out, 0, out.byteLength);
  out.set(utf8(type), 4);
  out.set(payload, 8);
  return out;
}

export function eachBox(buf: Uint8Array, start: number, end: number, fn: (b: Box) => void): void {
  for (let p = start; p < end; ) {
    const b = readBox(buf, p, end);
    fn(b);
    p = b.end;
  }
}

export function findChild(buf: Uint8Array, start: number, end: number, type: string): Box | null {
  for (let p = start; p < end; ) {
    const b = readBox(buf, p, end);
    if (b.type === type) return b;
    p = b.end;
  }
  return null;
}

/**
 * Incremental top-level ISO BMFF box reader for streaming fMP4 decryption.
 * Yields complete top-level boxes as arbitrary network chunks arrive.
 */
export class Mp4BoxChunker {
  private buf: Uint8Array = new Uint8Array(0);

  push(chunk: Uint8Array): Array<{ type: string; raw: Uint8Array }> {
    if (chunk.byteLength > 0) {
      this.buf = this.buf.byteLength > 0 ? concat(this.buf, chunk) : chunk;
    }
    const out: Array<{ type: string; raw: Uint8Array }> = [];
    let off = 0;
    while (off + 8 <= this.buf.byteLength) {
      let size = u32be(this.buf, off);
      let header = 8;
      if (size === 1) {
        if (off + 16 > this.buf.byteLength) break;
        size = Number(u64be(this.buf, off + 8));
        header = 16;
      }
      if (size < header) {
        throw new Error(`mp4: invalid streaming box size ${size} for ${boxType(this.buf, off)}`);
      }
      if (off + size > this.buf.byteLength) break;
      out.push({
        type: boxType(this.buf, off),
        raw: this.buf.slice(off, off + size),
      });
      off += size;
    }
    if (off > 0) {
      this.buf = this.buf.subarray(off);
    }
    return out;
  }

  get bufferedBytes(): number {
    return this.buf.byteLength;
  }
}
