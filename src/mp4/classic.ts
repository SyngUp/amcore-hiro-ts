// Non-fragmented Classic MP4/M4V/M4P sample decryption and codec box patching
// (Hiro@e3e24da media.py: decrypt_classic_mp4 / patch_classic_codec_boxes).

import { aesCbcDecrypt } from "../crypto/aes.js";
import { u16be, u32be, u64be } from "../util/bytes.js";
import { CoreError } from "../util/errors.js";

const BLOCK = 16;
const CLASSIC_VIDEO_OFFSET = 16;
const CLASSIC_VIDEO_STRIDE = 512;
const CLASSIC_VIDEO_CHUNK = 32;

const CLASSIC_TRACK_HANDLERS: Record<string, string> = {
  audio: "soun",
  video: "vide",
  subtitle: "clcp",
};

export interface RawBox {
  type: string;
  start: number;
  payload: number;
  end: number;
}

function fourcc(data: Uint8Array, off: number): string {
  return String.fromCharCode(data[off]!, data[off + 1]!, data[off + 2]!, data[off + 3]!);
}

function mediaError(message: string): CoreError {
  return new CoreError("unavailable", "mp4.classic", message);
}

/** Iterate raw ISO-BMFF boxes, yielding `(type, start, payloadStart, end)` like Hiro media._iter_raw_boxes. */
export function* iterRawBoxes(data: Uint8Array, start = 0, end = data.length): Generator<RawBox> {
  let offset = start;
  while (offset + 8 <= end) {
    let size = u32be(data, offset);
    const type = fourcc(data, offset + 4);
    let header = 8;
    if (size === 1) {
      if (offset + 16 > end) throw mediaError(`truncated extended box header: ${type}`);
      size = Number(u64be(data, offset + 8));
      header = 16;
    } else if (size === 0) {
      size = end - offset;
    }
    if (size < header || offset + size > end) {
      throw mediaError(`malformed box ${type} at ${offset}`);
    }
    yield { type, start: offset, payload: offset + header, end: offset + size };
    offset += size;
  }
}

function findRawBox(data: Uint8Array, start: number, end: number, target: string): RawBox | null {
  for (const box of iterRawBoxes(data, start, end)) {
    if (box.type === target) return box;
  }
  return null;
}

function classicTrackStbl(
  data: Uint8Array,
  trakPayload: number,
  trakEnd: number,
): { handler: string; stbl: RawBox } | null {
  const mdia = findRawBox(data, trakPayload, trakEnd, "mdia");
  if (!mdia) return null;
  const hdlr = findRawBox(data, mdia.payload, mdia.end, "hdlr");
  if (!hdlr || hdlr.payload + 12 > hdlr.end) return null;
  const handler = fourcc(data, hdlr.payload + 8);
  const minf = findRawBox(data, mdia.payload, mdia.end, "minf");
  if (!minf) return null;
  const stbl = findRawBox(data, minf.payload, minf.end, "stbl");
  if (!stbl) return null;
  return { handler, stbl };
}

export function listClassicTrackHandlers(data: Uint8Array): string[] {
  const moov = findRawBox(data, 0, data.length, "moov");
  if (!moov) throw mediaError("no moov box in classic media container");
  const handlers: string[] = [];
  for (const box of iterRawBoxes(data, moov.payload, moov.end)) {
    if (box.type !== "trak") continue;
    const info = classicTrackStbl(data, box.payload, box.end);
    if (info) handlers.push(info.handler);
  }
  return handlers;
}

export function listClassicTrackSamples(data: Uint8Array, handler: string): Array<[number, number]> {
  const moov = findRawBox(data, 0, data.length, "moov");
  if (!moov) throw mediaError("no moov box in classic media container");
  for (const box of iterRawBoxes(data, moov.payload, moov.end)) {
    if (box.type !== "trak") continue;
    const info = classicTrackStbl(data, box.payload, box.end);
    if (!info || info.handler !== handler) continue;
    const { stbl } = info;
    const stsz = findRawBox(data, stbl.payload, stbl.end, "stsz");
    const stsc = findRawBox(data, stbl.payload, stbl.end, "stsc");
    const stco = findRawBox(data, stbl.payload, stbl.end, "stco");
    const co64 = findRawBox(data, stbl.payload, stbl.end, "co64");
    if (!stsz || !stsc || (!stco && !co64)) continue;
    const sampleSize = u32be(data, stsz.payload + 4);
    const sampleCount = u32be(data, stsz.payload + 8);
    const sizes: number[] = [];
    if (sampleSize !== 0) {
      for (let i = 0; i < sampleCount; i++) sizes.push(sampleSize);
    } else {
      for (let i = 0; i < sampleCount; i++) sizes.push(u32be(data, stsz.payload + 12 + 4 * i));
    }
    let chunks: number[];
    if (stco) {
      const chunkCount = u32be(data, stco.payload + 4);
      chunks = [];
      for (let i = 0; i < chunkCount; i++) chunks.push(u32be(data, stco.payload + 8 + 4 * i));
    } else {
      const chunkCount = u32be(data, co64!.payload + 4);
      chunks = [];
      for (let i = 0; i < chunkCount; i++) chunks.push(Number(u64be(data, co64!.payload + 8 + 8 * i)));
    }
    const stscCount = u32be(data, stsc.payload + 4);
    if (stscCount <= 0) return [];
    const entries: Array<[number, number, number]> = [];
    for (let i = 0; i < stscCount; i++) {
      const off = stsc.payload + 8 + 12 * i;
      entries.push([u32be(data, off), u32be(data, off + 4), u32be(data, off + 8)]);
    }
    const samples: Array<[number, number]> = [];
    let sampleIdx = 0;
    let entIdx = 0;
    for (let chunkIdx = 0; chunkIdx < chunks.length; chunkIdx++) {
      const chunkOff = chunks[chunkIdx]!;
      const chunkNum = chunkIdx + 1;
      while (entIdx + 1 < entries.length && chunkNum >= entries[entIdx + 1]![0]) entIdx++;
      const spc = entries[entIdx]![1];
      let off = chunkOff;
      for (let i = 0; i < spc; i++) {
        if (sampleIdx >= sampleCount) break;
        const sz = sizes[sampleIdx]!;
        samples.push([off, sz]);
        off += sz;
        sampleIdx++;
      }
    }
    return samples;
  }
  return [];
}

export function decryptClassicAudioSamples(
  buf: Uint8Array,
  samples: ReadonlyArray<readonly [number, number]>,
  key: Uint8Array,
  iv: Uint8Array,
): number {
  let decrypted = 0;
  const totalLen = buf.length;
  for (const [off, size] of samples) {
    if (off < 0 || off + size > totalLen) throw mediaError("classic sample offset out of container bounds");
    const nblk = Math.floor(size / BLOCK) * BLOCK;
    if (nblk <= 0) continue;
    const plain = aesCbcDecrypt(key, iv, buf.slice(off, off + nblk));
    buf.set(plain, off);
    decrypted++;
  }
  return decrypted;
}

export function decryptClassicVideoSamples(
  buf: Uint8Array,
  samples: ReadonlyArray<readonly [number, number]>,
  key: Uint8Array,
  iv: Uint8Array,
): number {
  let decrypted = 0;
  const totalLen = buf.length;
  for (const [off, size] of samples) {
    if (off < 0 || off + size > totalLen) throw mediaError("classic video sample offset out of container bounds");
    const chunks: Array<[number, number]> = [];
    let pos = CLASSIC_VIDEO_OFFSET;
    while (pos < size) {
      const nblk = Math.floor(Math.min(CLASSIC_VIDEO_CHUNK, size - pos) / BLOCK) * BLOCK;
      if (nblk > 0) chunks.push([pos, nblk]);
      pos += CLASSIC_VIDEO_STRIDE;
    }
    if (chunks.length === 0) continue;
    const ciphertext = new Uint8Array(chunks.reduce((n, [, len]) => n + len, 0));
    let cOff = 0;
    for (const [p, n] of chunks) {
      ciphertext.set(buf.subarray(off + p, off + p + n), cOff);
      cOff += n;
    }
    const plaintext = aesCbcDecrypt(key, iv, ciphertext);
    let cursor = 0;
    for (const [p, n] of chunks) {
      buf.set(plaintext.subarray(cursor, cursor + n), off + p);
      cursor += n;
    }
    decrypted++;
  }
  return decrypted;
}

function classicSampleEntryChildren(
  buf: Uint8Array,
  handler: string,
  entryPayload: number,
  entryEnd: number,
): RawBox[] {
  const candidates: number[] = [];
  if (handler === "vide") {
    candidates.push(entryPayload + 78, entryPayload + 8);
  } else if (handler === "soun") {
    if (entryPayload + 28 <= entryEnd) {
      const version = u16be(buf, entryPayload + 8);
      if (version === 0) candidates.push(entryPayload + 28);
      else if (version === 1) candidates.push(entryPayload + 44);
      else if (version === 2) candidates.push(entryPayload + 64);
    }
    candidates.push(entryPayload + 8);
  } else {
    candidates.push(entryPayload + 8);
  }

  for (const childStart of candidates) {
    if (childStart > entryEnd) continue;
    const boxes: RawBox[] = [];
    let pos = childStart;
    let valid = true;
    while (pos < entryEnd) {
      if (pos + 8 > entryEnd) { valid = false; break; }
      let bSize = u32be(buf, pos);
      const bType = fourcc(buf, pos + 4);
      let hdr = 8;
      if (bSize === 1) {
        if (pos + 16 > entryEnd) { valid = false; break; }
        bSize = Number(u64be(buf, pos + 8));
        hdr = 16;
      } else if (bSize === 0) {
        bSize = entryEnd - pos;
        hdr = 8;
      }
      if (bSize < hdr || pos + bSize > entryEnd) { valid = false; break; }
      for (let i = 0; i < 4; i++) {
        const ch = buf[pos + 4 + i]!;
        if (ch < 0x20 || ch > 0x7e) { valid = false; break; }
      }
      if (!valid) break;
      boxes.push({ type: bType, start: pos, payload: pos + hdr, end: pos + bSize });
      pos += bSize;
    }
    if (valid && pos === entryEnd && boxes.length > 0) return boxes;
  }
  return [];
}

export function patchClassicCodecBoxes(
  buf: Uint8Array,
  opts: { handlers?: Iterable<string> } = {},
): Record<string, number> {
  const counts: Record<string, number> = { mp4a: 0, avc1: 0, free: 0 };
  const moov = findRawBox(buf, 0, buf.length, "moov");
  if (!moov) return counts;
  const allowed = opts.handlers ? new Set(opts.handlers) : null;
  const entryMap: Record<string, string> = { drms: "mp4a", drmi: "avc1", p608: "c608" };
  for (const box of iterRawBoxes(buf, moov.payload, moov.end)) {
    if (box.type !== "trak") continue;
    const info = classicTrackStbl(buf, box.payload, box.end);
    if (!info) continue;
    const { handler, stbl } = info;
    if (allowed && !allowed.has(handler)) continue;
    const stsd = findRawBox(buf, stbl.payload, stbl.end, "stsd");
    if (!stsd || stsd.payload + 8 > stsd.end) continue;
    const entryCount = u32be(buf, stsd.payload + 4);
    let seenEntries = 0;
    for (const e of iterRawBoxes(buf, stsd.payload + 8, stsd.end)) {
      if (seenEntries >= entryCount) break;
      seenEntries++;
      const newTag = entryMap[e.type];
      if (newTag) {
        const bytes = [newTag.charCodeAt(0), newTag.charCodeAt(1), newTag.charCodeAt(2), newTag.charCodeAt(3)];
        buf[e.start + 4] = bytes[0]!;
        buf[e.start + 5] = bytes[1]!;
        buf[e.start + 6] = bytes[2]!;
        buf[e.start + 7] = bytes[3]!;
        counts[newTag] = (counts[newTag] ?? 0) + 1;
      }
      for (const child of classicSampleEntryChildren(buf, handler, e.payload, e.end)) {
        if (child.type === "sinf") {
          buf[child.start + 4] = 0x66;
          buf[child.start + 5] = 0x72;
          buf[child.start + 6] = 0x65;
          buf[child.start + 7] = 0x65;
          counts.free = (counts.free ?? 0) + 1;
        }
      }
    }
  }
  return counts;
}

export type ClassicKeyMaterial = [Uint8Array, Uint8Array] | { key: Uint8Array; iv: Uint8Array };

export interface ClassicDecryptStats {
  tracks_decrypted: Record<string, number>;
  boxes_patched: Record<string, number>;
  total_bytes: number;
}

export interface ClassicDecryptResult {
  data: Uint8Array;
  stats: ClassicDecryptStats;
}

export function decryptClassicMp4(
  data: Uint8Array,
  keysByTrack: Record<string, ClassicKeyMaterial>,
  opts: { patchBoxes?: boolean } = {},
): ClassicDecryptResult {
  const buf = data.slice();
  const presentHandlers = new Set(listClassicTrackHandlers(buf));
  const tracksDecrypted: Record<string, number> = {};
  const decryptedHandlers = new Set<string>();
  for (const [trackName, handler] of Object.entries(CLASSIC_TRACK_HANDLERS)) {
    if (!presentHandlers.has(handler)) continue;
    const material = keysByTrack[trackName];
    if (!material) continue;
    let key: Uint8Array;
    let iv: Uint8Array;
    if (Array.isArray(material)) {
      [key, iv] = material;
    } else {
      key = material.key;
      iv = material.iv;
    }
    const samples = listClassicTrackSamples(buf, handler);
    decryptedHandlers.add(handler);
    if (samples.length === 0) {
      tracksDecrypted[trackName] = 0;
      continue;
    }
    tracksDecrypted[trackName] = trackName === "video"
      ? decryptClassicVideoSamples(buf, samples, key, iv)
      : decryptClassicAudioSamples(buf, samples, key, iv);
  }
  if (Object.keys(tracksDecrypted).length === 0) {
    throw mediaError("no matching encrypted tracks decrypted in classic container");
  }
  const patched = opts.patchBoxes === false
    ? { mp4a: 0, avc1: 0, free: 0 }
    : patchClassicCodecBoxes(buf, { handlers: decryptedHandlers });
  return {
    data: buf,
    stats: {
      tracks_decrypted: tracksDecrypted,
      boxes_patched: patched,
      total_bytes: buf.length,
    },
  };
}
