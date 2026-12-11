// ISO BMFF / MP4 box reader, writer, and streaming chunk assembler.

import { concat, putU32be, putU64be, u32be, u64be, utf8 } from "../util/bytes.js";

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

export function boxHeaderSizeForPayload(payloadByteLength: number | bigint): 8 | 16 {
  const len = typeof payloadByteLength === "bigint" ? payloadByteLength : BigInt(payloadByteLength);
  return len + 8n > 0xffffffffn ? 16 : 8;
}

export function writeBoxHeader(type: string, payloadByteLength: number | bigint): Uint8Array {
  const len = typeof payloadByteLength === "bigint" ? payloadByteLength : BigInt(payloadByteLength);
  const fourCC = utf8(type);
  if (fourCC.byteLength !== 4) {
    throw new Error(`mp4: box type must be 4 bytes, got ${fourCC.byteLength}`);
  }
  if (len + 8n > 0xffffffffn) {
    const hdr = new Uint8Array(16);
    putU32be(hdr, 0, 1);
    hdr.set(fourCC, 4);
    putU64be(hdr, 8, len + 16n);
    return hdr;
  }
  const hdr = new Uint8Array(8);
  putU32be(hdr, 0, Number(len + 8n));
  hdr.set(fourCC, 4);
  return hdr;
}

export function writeBox(type: string, payload: Uint8Array): Uint8Array {
  const hdr = writeBoxHeader(type, payload.byteLength);
  const out = new Uint8Array(hdr.byteLength + payload.byteLength);
  out.set(hdr, 0);
  out.set(payload, hdr.byteLength);
  return out;
}

export function writeBoxParts(type: string, parts: readonly Uint8Array[]): Uint8Array {
  let payloadLen = 0;
  for (const p of parts) payloadLen += p.byteLength;
  const hdr = writeBoxHeader(type, payloadLen);
  const out = new Uint8Array(hdr.byteLength + payloadLen);
  out.set(hdr, 0);
  let off = hdr.byteLength;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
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
 * Returns true when `buf[start..end]` is partitioned cleanly by one or more
 * explicit-size child boxes with printable ASCII fourccs (Hiro 83e7622).
 */
export function boxesFillExactly(buf: Uint8Array, start: number, end: number): boolean {
  if (start + 8 > end) return false;
  let off = start;
  let count = 0;
  while (off + 8 <= end) {
    let size = u32be(buf, off);
    let header = 8;
    if (size === 1) {
      if (off + 16 > end) return false;
      size = Number(u64be(buf, off + 8));
      header = 16;
    } else if (size === 0) {
      return false;
    }
    if (size < header || off + size > end) return false;
    for (let i = 4; i < 8; i++) {
      const b = buf[off + i]!;
      if (b < 0x20 || b > 0x7e) return false;
    }
    count++;
    off += size;
  }
  return off === end && count > 0;
}

const VIDEO_SAMPLE_ENTRIES = new Set(["encv", "avc1", "hvc1", "hev1", "dvh1", "drmi"]);

/**
 * Locates the start of child boxes inside an Audio/VisualSampleEntry,
 * supporting ISO v0 (28B), QuickTime SoundDescription v1 (44B) and v2 (64B),
 * VisualSampleEntry (78B), synthetic 8B fixtures, and a scan fallback (Hiro 83e7622).
 */
export function sampleEntryChildStart(
  buf: Uint8Array,
  boxTypeName: string,
  dataStart: number,
  end: number,
): number {
  const isVideo = VIDEO_SAMPLE_ENTRIES.has(boxTypeName);
  const candidates = isVideo ? [78, 8] : [28, 44, 64, 8];
  for (const skip of candidates) {
    const pos = dataStart + skip;
    if (pos + 8 > end) continue;
    if (boxesFillExactly(buf, pos, end)) return pos;
  }
  for (let pos = dataStart + 8; pos + 8 <= end; pos++) {
    if (boxesFillExactly(buf, pos, end)) return pos;
  }
  return dataStart + (isVideo ? 78 : 28);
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
