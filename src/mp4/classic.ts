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

export interface ClassicSampleEntry extends RawBox {
  encrypted: boolean;
}

export interface ClassicTrackSample {
  offset: number;
  size: number;
  descIndex: number;
}

interface ClassicTrackInfo {
  handler: string;
  stbl: RawBox;
  entries: ClassicSampleEntry[];
  sampleCount: number;
  samples: ClassicTrackSample[];
  sampleTableConsistent: boolean;
}

const ENCRYPTED_SAMPLE_ENTRY_TAGS = new Set(["drms", "drmi", "p608", "enca", "encv", "encs"]);

export function classicStsdEntries(
  data: Uint8Array,
  handler: string,
  stbl: RawBox,
): ClassicSampleEntry[] {
  const stsd = findRawBox(data, stbl.payload, stbl.end, "stsd");
  if (!stsd || stsd.payload + 8 > stsd.end) return [];
  const entryCount = u32be(data, stsd.payload + 4);
  const entries: ClassicSampleEntry[] = [];
  let seen = 0;
  for (const e of iterRawBoxes(data, stsd.payload + 8, stsd.end)) {
    if (seen >= entryCount) break;
    seen++;
    const hasSinf = classicSampleEntryChildren(data, handler, e.payload, e.end).some((c) => c.type === "sinf");
    entries.push({ ...e, encrypted: ENCRYPTED_SAMPLE_ENTRY_TAGS.has(e.type) || hasSinf });
  }
  return entries;
}

const MAX_CLASSIC_EXPANDED_SAMPLES = 10_000_000;

export interface ClassicSampleSizeTable {
  readonly count: number;
  sizeAt(index: number): number;
}

/**
 * Validate an ISO BMFF `stsz` or compact `stz2` box inside `stbl` lazily without
 * allocating a separate sizes array (ISO/IEC 14496-12 §8.7.3.2 & §8.7.3.3).
 */
export function parseClassicSampleSizeTable(
  data: Uint8Array,
  stblPayload: number,
  stblEnd: number,
): { table: ClassicSampleSizeTable | null; consistent: boolean } {
  const stsz = findRawBox(data, stblPayload, stblEnd, "stsz");
  if (stsz) {
    if (stsz.payload + 12 > stsz.end) return { table: null, consistent: false };
    const sampleSize = u32be(data, stsz.payload + 4);
    const sampleCount = u32be(data, stsz.payload + 8);
    if (sampleSize !== 0) {
      return {
        table: { count: sampleCount, sizeAt: () => sampleSize },
        consistent: true,
      };
    }
    const tableStart = stsz.payload + 12;
    const available = Math.max(0, Math.floor((stsz.end - tableStart) / 4));
    if (sampleCount > available) return { table: null, consistent: false };
    return {
      table: { count: sampleCount, sizeAt: (i) => u32be(data, tableStart + 4 * i) },
      consistent: true,
    };
  }

  const stz2 = findRawBox(data, stblPayload, stblEnd, "stz2");
  if (!stz2) return { table: null, consistent: true };
  if (stz2.payload + 12 > stz2.end) return { table: null, consistent: false };
  const fieldSize = data[stz2.payload + 7]!;
  const sampleCount = u32be(data, stz2.payload + 8);
  const tableStart = stz2.payload + 12;
  const avail = stz2.end - tableStart;
  if (fieldSize === 16) {
    if (sampleCount * 2 > avail) return { table: null, consistent: false };
    return {
      table: { count: sampleCount, sizeAt: (i) => u16be(data, tableStart + i * 2) },
      consistent: true,
    };
  }
  if (fieldSize === 8) {
    if (sampleCount > avail) return { table: null, consistent: false };
    return {
      table: { count: sampleCount, sizeAt: (i) => data[tableStart + i]! },
      consistent: true,
    };
  }
  if (fieldSize === 4) {
    if (Math.ceil(sampleCount / 2) > avail) return { table: null, consistent: false };
    return {
      table: {
        count: sampleCount,
        sizeAt: (i) => {
          const b = data[tableStart + (i >>> 1)]!;
          return (i & 1) === 0 ? (b >>> 4) : (b & 0x0f);
        },
      },
      consistent: true,
    };
  }
  return { table: null, consistent: false };
}

export interface ClassicSampleTableResult {
  sampleCount: number;
  samples: ClassicTrackSample[];
  consistent: boolean;
  missingBoxes?: boolean;
  skippedLargePlaintext?: boolean;
}

/**
 * Validate and expand one track's `stbl` sample table (`stsz`/`stz2` + `stsc` + `stco`/`co64`)
 * with strict bounds checks (preventing out-of-bounds reads/OOM) and exact raw mapping validation.
 */
export function parseClassicSampleTable(
  data: Uint8Array,
  stbl: RawBox,
  entryCount: number,
  requireExpand: boolean,
): ClassicSampleTableResult {
  const sizeRes = parseClassicSampleSizeTable(data, stbl.payload, stbl.end);
  if (!sizeRes.consistent) {
    return { sampleCount: 0, samples: [], consistent: false };
  }
  const stsc = findRawBox(data, stbl.payload, stbl.end, "stsc");
  const stco = findRawBox(data, stbl.payload, stbl.end, "stco");
  const co64 = findRawBox(data, stbl.payload, stbl.end, "co64");
  if (!sizeRes.table || !stsc || (!stco && !co64)) {
    return { sampleCount: 0, samples: [], consistent: false, missingBoxes: true };
  }

  const sizeTable = sizeRes.table;
  const sampleCount = sizeTable.count;

  // Validate chunk offset box bounds before reading.
  let chunkCount = 0;
  let chunkOffsetAt: (idx: number) => number;
  if (stco) {
    if (stco.payload + 8 > stco.end) return { sampleCount: 0, samples: [], consistent: false };
    chunkCount = u32be(data, stco.payload + 4);
    if (chunkCount * 4 > stco.end - (stco.payload + 8)) {
      return { sampleCount: 0, samples: [], consistent: false };
    }
    const base = stco.payload + 8;
    chunkOffsetAt = (idx) => u32be(data, base + 4 * idx);
  } else {
    const c64 = co64!;
    if (c64.payload + 8 > c64.end) return { sampleCount: 0, samples: [], consistent: false };
    chunkCount = u32be(data, c64.payload + 4);
    if (chunkCount * 8 > c64.end - (c64.payload + 8)) {
      return { sampleCount: 0, samples: [], consistent: false };
    }
    const base = c64.payload + 8;
    chunkOffsetAt = (idx) => Number(u64be(data, base + 8 * idx));
  }

  // Validate stsc box bounds before reading.
  if (stsc.payload + 8 > stsc.end) return { sampleCount: 0, samples: [], consistent: false };
  const stscCount = u32be(data, stsc.payload + 4);
  if (stscCount * 12 > stsc.end - (stsc.payload + 8)) {
    return { sampleCount: 0, samples: [], consistent: false };
  }
  if (stscCount === 0) {
    return { sampleCount, samples: [], consistent: sampleCount === 0 };
  }

  const stscBase = stsc.payload + 8;
  const stscFirstChunk = (i: number) => u32be(data, stscBase + 12 * i);
  const stscSpc = (i: number) => u32be(data, stscBase + 12 * i + 4);
  const stscDesc = (i: number) => u32be(data, stscBase + 12 * i + 8);

  // Pre-validate exact raw stsc+chunk mapping total and sample_description_index bounds
  // before allocating any per-sample objects.
  let rawMapped = 0;
  let entIdx = 0;
  for (let chunkIdx = 0; chunkIdx < chunkCount; chunkIdx++) {
    const chunkNum = chunkIdx + 1;
    while (entIdx + 1 < stscCount && chunkNum >= stscFirstChunk(entIdx + 1)) entIdx++;
    const spc = stscSpc(entIdx);
    if (spc > 0 && entryCount > 0) {
      const desc = stscDesc(entIdx);
      if (desc < 1 || desc > entryCount) {
        return { sampleCount, samples: [], consistent: false };
      }
    }
    rawMapped += spc;
    if (!Number.isSafeInteger(rawMapped)) {
      return { sampleCount, samples: [], consistent: false };
    }
  }
  if (rawMapped !== sampleCount) {
    return { sampleCount, samples: [], consistent: false };
  }
  if (sampleCount === 0) {
    return { sampleCount: 0, samples: [], consistent: true };
  }
  if (sampleCount > MAX_CLASSIC_EXPANDED_SAMPLES) {
    if (requireExpand) {
      return { sampleCount, samples: [], consistent: false };
    }
    return { sampleCount, samples: [], consistent: true, skippedLargePlaintext: true };
  }

  const samples: ClassicTrackSample[] = new Array<ClassicTrackSample>(sampleCount);
  let sampleIdx = 0;
  entIdx = 0;
  for (let chunkIdx = 0; chunkIdx < chunkCount; chunkIdx++) {
    const chunkNum = chunkIdx + 1;
    while (entIdx + 1 < stscCount && chunkNum >= stscFirstChunk(entIdx + 1)) entIdx++;
    const spc = stscSpc(entIdx);
    const descIndex = stscDesc(entIdx) || 1;
    let off = chunkOffsetAt(chunkIdx);
    for (let i = 0; i < spc; i++) {
      const sz = sizeTable.sizeAt(sampleIdx);
      samples[sampleIdx] = { offset: off, size: sz, descIndex };
      off += sz;
      sampleIdx++;
    }
  }
  return { sampleCount, samples, consistent: sampleIdx === sampleCount };
}

function readClassicTracks(data: Uint8Array): ClassicTrackInfo[] {
  const moov = findRawBox(data, 0, data.length, "moov");
  if (!moov) throw mediaError("no moov box in classic media container");
  const tracks: ClassicTrackInfo[] = [];
  for (const box of iterRawBoxes(data, moov.payload, moov.end)) {
    if (box.type !== "trak") continue;
    const info = classicTrackStbl(data, box.payload, box.end);
    if (!info) continue;
    const { handler, stbl } = info;
    const entries = classicStsdEntries(data, handler, stbl);
    const isEncrypted = entries.some((e) => e.encrypted);
    const parsed = parseClassicSampleTable(data, stbl, entries.length, isEncrypted);
    tracks.push({
      handler,
      stbl,
      entries,
      sampleCount: parsed.sampleCount,
      samples: parsed.samples,
      sampleTableConsistent: parsed.consistent,
    });
  }
  return tracks;
}

function inspectClassicMedia(data: Uint8Array): {
  durationSec: number;
  sampleRate?: number;
  bitDepth?: number;
} {
  const moov = findRawBox(data, 0, data.length, "moov");
  if (!moov) return { durationSec: 0 };
  let durationSec = 0;
  let sampleRate: number | undefined;
  let bitDepth: number | undefined;
  const mvhd = findRawBox(data, moov.payload, moov.end, "mvhd");
  if (mvhd && mvhd.payload + 20 <= mvhd.end) {
    const v = data[mvhd.payload]!;
    let timescale = 0;
    let duration = 0;
    if (v === 1 && mvhd.payload + 32 <= mvhd.end) {
      timescale = u32be(data, mvhd.payload + 20);
      duration = Number(u64be(data, mvhd.payload + 24));
    } else if (v === 0) {
      timescale = u32be(data, mvhd.payload + 12);
      duration = u32be(data, mvhd.payload + 16);
    }
    if (timescale > 0 && duration > 0) durationSec = duration / timescale;
  }
  for (const box of iterRawBoxes(data, moov.payload, moov.end)) {
    if (box.type !== "trak") continue;
    const info = classicTrackStbl(data, box.payload, box.end);
    if (!info || info.handler !== "soun") continue;
    const stsd = findRawBox(data, info.stbl.payload, info.stbl.end, "stsd");
    if (!stsd) continue;
    for (const e of iterRawBoxes(data, stsd.payload + 8, stsd.end)) {
      if (e.payload + 28 <= e.end) {
        const sampleSize = u16be(data, e.payload + 18);
        const rateFixed = u32be(data, e.payload + 24);
        const rate = rateFixed >>> 16;
        if ([8, 16, 20, 24, 32].includes(sampleSize)) bitDepth = sampleSize;
        if ((rateFixed & 0xffff) === 0 && rate >= 8000 && rate <= 384000) sampleRate = rate;
      }
      break;
    }
    if (sampleRate !== undefined) break;
  }
  return { durationSec, sampleRate, bitDepth };
}

export function inspectClassicMp4(data: Uint8Array): {
  durationSec: number;
  sampleRate?: number;
  bitDepth?: number;
} {
  return inspectClassicMedia(data);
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
  const track = readClassicTracks(data).find((t) => t.handler === handler);
  if (!track) return [];
  return track.samples.map((s) => [s.offset, s.size]);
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

function extractClassicSinfFrma(buf: Uint8Array, sinf: RawBox): string | null {
  for (const child of iterRawBoxes(buf, sinf.payload, sinf.end)) {
    if (child.type === "frma" && child.end - child.payload >= 4) {
      const codec = fourcc(buf, child.payload);
      if (/^[\x20-\x7e]{4}$/.test(codec)) return codec;
    }
  }
  return null;
}

export function patchClassicCodecBoxes(
  buf: Uint8Array,
  opts: {
    handlers?: Iterable<string>;
    trackStblStarts?: Iterable<number>;
    onlyEncrypted?: boolean;
  } = {},
): Record<string, number> {
  const counts: Record<string, number> = { mp4a: 0, avc1: 0, free: 0 };
  const allowed = opts.handlers ? new Set(opts.handlers) : null;
  const allowedStbl = opts.trackStblStarts ? new Set(opts.trackStblStarts) : null;
  const entryMap: Record<string, string> = { drms: "mp4a", drmi: "avc1", p608: "c608", enca: "mp4a", encv: "avc1" };
  for (const track of readClassicTracks(buf)) {
    const { handler, stbl, entries } = track;
    if (allowed && !allowed.has(handler)) continue;
    if (allowedStbl && !allowedStbl.has(stbl.start)) continue;
    for (const entry of entries) {
      if (opts.onlyEncrypted && !entry.encrypted) continue;
      const children = classicSampleEntryChildren(buf, handler, entry.payload, entry.end);
      // Preserve exact original audio/video codec from sinf/frma when rewriting
      // encrypted sample entries (drms/drmi/enca/encv), while keeping p608 -> c608
      // and leaving already-plaintext entries untouched (Go #33 + Hiro parity).
      const fallbackTag = entryMap[entry.type];
      let newTag = fallbackTag;
      if (fallbackTag && entry.type !== "p608") {
        for (const child of children) {
          if (child.type === "sinf") {
            const frma = extractClassicSinfFrma(buf, child);
            if (frma) {
              newTag = frma;
              break;
            }
          }
        }
      }
      if (newTag && newTag !== entry.type) {
        buf[entry.start + 4] = newTag.charCodeAt(0);
        buf[entry.start + 5] = newTag.charCodeAt(1);
        buf[entry.start + 6] = newTag.charCodeAt(2);
        buf[entry.start + 7] = newTag.charCodeAt(3);
        counts[newTag] = (counts[newTag] ?? 0) + 1;
      }
      for (const child of children) {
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
  const tracks = readClassicTracks(buf);
  const presentHandlers = new Set(tracks.map((t) => t.handler));
  const tracksDecrypted: Record<string, number> = {};
  const decryptedHandlers = new Set<string>();
  const decryptedStblStarts = new Set<number>();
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
    const handlerTracks = tracks.filter((t) => t.handler === handler);
    const encryptedTracks = handlerTracks.filter((t) => t.entries.some((e) => e.encrypted));
    let selected: ClassicTrackInfo;
    if (encryptedTracks.length === 1) {
      selected = encryptedTracks[0]!;
    } else if (encryptedTracks.length > 1) {
      throw mediaError(`multiple encrypted ${trackName} tracks; cannot disambiguate`);
    } else {
      continue;
    }
    if (!selected.sampleTableConsistent) {
      throw mediaError(`classic ${trackName} track sample table is inconsistent`);
    }
    if (selected.sampleCount > 0 && selected.samples.length === 0) {
      throw mediaError(`classic ${trackName} track has sample_count but no samples`);
    }
    const encryptedEntriesExist = selected.entries.some((e) => e.encrypted);
    const samplesToDecrypt: Array<[number, number]> = [];
    for (const sample of selected.samples) {
      if (encryptedEntriesExist) {
        const entry = selected.entries[sample.descIndex - 1];
        if (!entry || !entry.encrypted) continue;
      }
      samplesToDecrypt.push([sample.offset, sample.size]);
    }
    if (encryptedEntriesExist && selected.samples.length > 0 && samplesToDecrypt.length === 0) {
      throw mediaError(`classic ${trackName} track has no encrypted sample description matched by samples`);
    }
    if (samplesToDecrypt.length === 0) {
      tracksDecrypted[trackName] = 0;
      continue;
    }
    const count = trackName === "video"
      ? decryptClassicVideoSamples(buf, samplesToDecrypt, key, iv)
      : decryptClassicAudioSamples(buf, samplesToDecrypt, key, iv);
    tracksDecrypted[trackName] = count;
    decryptedHandlers.add(handler);
    decryptedStblStarts.add(selected.stbl.start);
  }
  if (Object.keys(tracksDecrypted).length === 0) {
    throw mediaError("no matching encrypted tracks decrypted in classic container");
  }
  const patched = opts.patchBoxes === false
    ? { mp4a: 0, avc1: 0, free: 0 }
    : patchClassicCodecBoxes(buf, {
        handlers: decryptedHandlers,
        trackStblStarts: decryptedStblStarts,
        onlyEncrypted: true,
      });
  return {
    data: buf,
    stats: {
      tracks_decrypted: tracksDecrypted,
      boxes_patched: patched,
      total_bytes: buf.length,
    },
  };
}
