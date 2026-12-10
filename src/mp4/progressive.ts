// Streaming progressive M4A muxer with ALAC 24/192 stsd normalization,
// optional ALAC terminator repair, iTunes ilst tagging, and faststart support.

import { concat, putU16be, putU32be, putU64be, u16be, u32be, u64be, utf8 } from "../util/bytes.js";
import { repairAlacPacketsInPlace } from "./alac-conceal.js";
import {
  createEmptyAlacRepairReport,
  extractAlacParamsFromInit,
  type AlacParams,
  type AlacRepairReport,
} from "./alacfix.js";
import { eachBox, findChild, readBox, sampleEntryChildStart, writeBox, type Box } from "./box.js";
import { buildUdtaMetaBox, type MP4TrackTags } from "./tags.js";

export interface OutputSink {
  write(chunk: Uint8Array): Promise<void> | void;
  close(): Promise<void> | void;
}

export class MemorySink implements OutputSink {
  private readonly chunks: Uint8Array[] = [];
  private total = 0;

  write(chunk: Uint8Array): void {
    if (chunk.byteLength === 0) return;
    this.chunks.push(chunk.slice());
    this.total += chunk.byteLength;
  }

  close(): void {
    // no-op
  }

  toUint8Array(): Uint8Array {
    return concat(...this.chunks);
  }

  get bytesWritten(): number {
    return this.total;
  }
}

export class BlobPartsSink implements OutputSink {
  private readonly parts: BlobPart[] = [];
  private total = 0;

  write(chunk: Uint8Array): void {
    if (chunk.byteLength === 0) return;
    this.parts.push(chunk.slice());
    this.total += chunk.byteLength;
  }

  close(): void {
    // no-op
  }

  toBlob(type = "audio/mp4"): Blob {
    return new Blob(this.parts, { type });
  }

  get bytesWritten(): number {
    return this.total;
  }
}

function putI32be(b: Uint8Array, off: number, val: number): void {
  new DataView(b.buffer, b.byteOffset, b.byteLength).setInt32(off, val, false);
}

function i32be(b: Uint8Array, off: number): number {
  return new DataView(b.buffer, b.byteOffset, b.byteLength).getInt32(off, false);
}

function mulDivRound(val: bigint, num: bigint, den: bigint): bigint {
  if (den === 0n || num === den) return val;
  return (val * num + den / 2n) / den;
}

function buildFtypBox(majorBrand = "M4A "): Uint8Array {
  const payload = new Uint8Array(20);
  payload.set(utf8(majorBrand), 0);
  putU32be(payload, 4, 0);
  payload.set(utf8(majorBrand), 8);
  payload.set(utf8("isom"), 12);
  payload.set(utf8("iso2"), 16);
  return writeBox("ftyp", payload);
}

export function normalizeAlacStsd(stsdRaw: Uint8Array): Uint8Array {
  const out = stsdRaw.slice();
  const stsd = readBox(out, 0, out.length);
  const entry = findChild(out, stsd.dataStart + 8, stsd.end, "alac");
  if (!entry) return out;
  const childStart = sampleEntryChildStart(out, entry.type, entry.dataStart, entry.end);
  if (childStart >= entry.end) return out;

  let cookie: Uint8Array | null = null;
  const alacAtom = findChild(out, childStart, entry.end, "alac");
  if (alacAtom) cookie = out.subarray(alacAtom.dataStart, alacAtom.end);
  else {
    const wave = findChild(out, childStart, entry.end, "wave");
    if (wave) {
      const inner = findChild(out, wave.dataStart, wave.end, "alac");
      if (inner) cookie = out.subarray(inner.dataStart, inner.end);
    }
  }
  if (!cookie || cookie.byteLength < 24) return out;

  const off = cookie.byteLength >= 28 && u32be(cookie, 0) === 0 ? 4 : 0;
  const bitDepth = cookie[off + 5]!;
  let sampleRate = cookie.byteLength >= off + 24 ? u32be(cookie, off + 20) : 0;
  if (bitDepth > 0) putU16be(out, entry.dataStart + 18, bitDepth);
  if (sampleRate > 0) {
    while (sampleRate > 0xffff) sampleRate = Math.floor(sampleRate / 2);
    putU16be(out, entry.dataStart + 24, sampleRate);
    putU16be(out, entry.dataStart + 26, 0);
  }
  return out;
}

interface MvhdInfo {
  version: number;
  flags: number;
  creationTime: bigint;
  modificationTime: bigint;
  timescale: number;
  duration: bigint;
  tail: Uint8Array;
  nextTrackId: number;
}

function parseMvhd(buf: Uint8Array, b: Box): MvhdInfo {
  const p = b.dataStart;
  const version = buf[p]!;
  const flags = u32be(buf, p) & 0xffffff;
  if (version === 1) {
    return {
      version,
      flags,
      creationTime: u64be(buf, p + 4),
      modificationTime: u64be(buf, p + 12),
      timescale: u32be(buf, p + 20),
      duration: u64be(buf, p + 24),
      tail: buf.slice(p + 32, b.end - 4),
      nextTrackId: u32be(buf, b.end - 4),
    };
  }
  return {
    version: 0,
    flags,
    creationTime: BigInt(u32be(buf, p + 4)),
    modificationTime: BigInt(u32be(buf, p + 8)),
    timescale: u32be(buf, p + 12),
    duration: BigInt(u32be(buf, p + 16)),
    tail: buf.slice(p + 20, b.end - 4),
    nextTrackId: u32be(buf, b.end - 4),
  };
}

function encodeMvhd(m: MvhdInfo): Uint8Array {
  const use64 = m.duration > 0xffffffffn || m.creationTime > 0xffffffffn || m.modificationTime > 0xffffffffn;
  const head = new Uint8Array(use64 ? 32 : 20);
  putU32be(head, 0, ((use64 ? 1 : 0) << 24) | m.flags);
  if (use64) {
    putU64be(head, 4, m.creationTime);
    putU64be(head, 12, m.modificationTime);
    putU32be(head, 20, m.timescale);
    putU64be(head, 24, m.duration);
  } else {
    putU32be(head, 4, Number(m.creationTime));
    putU32be(head, 8, Number(m.modificationTime));
    putU32be(head, 12, m.timescale);
    putU32be(head, 16, Number(m.duration));
  }
  const tailId = new Uint8Array(4);
  putU32be(tailId, 0, m.nextTrackId);
  return writeBox("mvhd", concat(head, m.tail, tailId));
}

interface TkhdInfo {
  flags: number;
  creationTime: bigint;
  modificationTime: bigint;
  trackId: number;
  duration: bigint;
  tail: Uint8Array;
}

function parseTkhd(buf: Uint8Array, b: Box): TkhdInfo {
  const p = b.dataStart;
  const version = buf[p]!;
  const flags = u32be(buf, p) & 0xffffff;
  if (version === 1) {
    return {
      flags,
      creationTime: u64be(buf, p + 4),
      modificationTime: u64be(buf, p + 12),
      trackId: u32be(buf, p + 20),
      duration: u64be(buf, p + 28),
      tail: buf.slice(p + 36, b.end),
    };
  }
  return {
    flags,
    creationTime: BigInt(u32be(buf, p + 4)),
    modificationTime: BigInt(u32be(buf, p + 8)),
    trackId: u32be(buf, p + 12),
    duration: BigInt(u32be(buf, p + 20)),
    tail: buf.slice(p + 24, b.end),
  };
}

function encodeTkhd(t: TkhdInfo): Uint8Array {
  const use64 = t.duration > 0xffffffffn || t.creationTime > 0xffffffffn || t.modificationTime > 0xffffffffn;
  const head = new Uint8Array(use64 ? 36 : 24);
  putU32be(head, 0, ((use64 ? 1 : 0) << 24) | t.flags);
  if (use64) {
    putU64be(head, 4, t.creationTime);
    putU64be(head, 12, t.modificationTime);
    putU32be(head, 20, t.trackId);
    putU64be(head, 28, t.duration);
  } else {
    putU32be(head, 4, Number(t.creationTime));
    putU32be(head, 8, Number(t.modificationTime));
    putU32be(head, 12, t.trackId);
    putU32be(head, 20, Number(t.duration));
  }
  return writeBox("tkhd", concat(head, t.tail));
}

interface MdhdInfo {
  flags: number;
  creationTime: bigint;
  modificationTime: bigint;
  timescale: number;
  duration: bigint;
  lang: number;
}

function parseMdhd(buf: Uint8Array, b: Box): MdhdInfo {
  const p = b.dataStart;
  const version = buf[p]!;
  const flags = u32be(buf, p) & 0xffffff;
  if (version === 1) {
    return {
      flags,
      creationTime: u64be(buf, p + 4),
      modificationTime: u64be(buf, p + 12),
      timescale: u32be(buf, p + 20),
      duration: u64be(buf, p + 24),
      lang: u16be(buf, p + 32),
    };
  }
  return {
    flags,
    creationTime: BigInt(u32be(buf, p + 4)),
    modificationTime: BigInt(u32be(buf, p + 8)),
    timescale: u32be(buf, p + 12),
    duration: BigInt(u32be(buf, p + 16)),
    lang: u16be(buf, p + 20),
  };
}

function encodeMdhd(m: MdhdInfo): Uint8Array {
  const use64 = m.duration > 0xffffffffn || m.creationTime > 0xffffffffn || m.modificationTime > 0xffffffffn;
  const body = new Uint8Array(use64 ? 36 : 24);
  putU32be(body, 0, ((use64 ? 1 : 0) << 24) | m.flags);
  if (use64) {
    putU64be(body, 4, m.creationTime);
    putU64be(body, 12, m.modificationTime);
    putU32be(body, 20, m.timescale);
    putU64be(body, 24, m.duration);
    putU16be(body, 32, m.lang);
  } else {
    putU32be(body, 4, Number(m.creationTime));
    putU32be(body, 8, Number(m.modificationTime));
    putU32be(body, 12, m.timescale);
    putU32be(body, 16, Number(m.duration));
    putU16be(body, 20, m.lang);
  }
  return writeBox("mdhd", body);
}

interface ElstEntry {
  segmentDuration: bigint;
  mediaTime: bigint;
  mediaRateInt: number;
  mediaRateFrac: number;
}

function parseElst(buf: Uint8Array, b: Box): { flags: number; entries: ElstEntry[] } {
  const p = b.dataStart;
  const version = buf[p]!;
  const flags = u32be(buf, p) & 0xffffff;
  const count = u32be(buf, p + 4);
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let q = p + 8;
  const entries: ElstEntry[] = [];
  for (let i = 0; i < count; i++) {
    if (version === 1) {
      entries.push({
        segmentDuration: u64be(buf, q),
        mediaTime: dv.getBigInt64(q + 8, false),
        mediaRateInt: dv.getInt16(q + 16, false),
        mediaRateFrac: dv.getInt16(q + 18, false),
      });
      q += 20;
    } else {
      entries.push({
        segmentDuration: BigInt(u32be(buf, q)),
        mediaTime: BigInt(dv.getInt32(q + 4, false)),
        mediaRateInt: dv.getInt16(q + 8, false),
        mediaRateFrac: dv.getInt16(q + 10, false),
      });
      q += 12;
    }
  }
  return { flags, entries };
}

function encodeEdts(flags: number, entries: ElstEntry[]): Uint8Array {
  const use64 = entries.some((e) => e.segmentDuration > 0xffffffffn || e.mediaTime > 0x7fffffffn || e.mediaTime < -0x80000000n);
  const body = new Uint8Array(8 + entries.length * (use64 ? 20 : 12));
  const dv = new DataView(body.buffer);
  putU32be(body, 0, ((use64 ? 1 : 0) << 24) | flags);
  putU32be(body, 4, entries.length);
  let q = 8;
  for (const e of entries) {
    if (use64) {
      putU64be(body, q, e.segmentDuration);
      dv.setBigInt64(q + 8, e.mediaTime, false);
      dv.setInt16(q + 16, e.mediaRateInt, false);
      dv.setInt16(q + 18, e.mediaRateFrac, false);
      q += 20;
    } else {
      putU32be(body, q, Number(e.segmentDuration));
      dv.setInt32(q + 4, Number(e.mediaTime), false);
      dv.setInt16(q + 8, e.mediaRateInt, false);
      dv.setInt16(q + 10, e.mediaRateFrac, false);
      q += 12;
    }
  }
  return writeBox("edts", writeBox("elst", body));
}

function encodeStts(counts: number[], deltas: number[]): Uint8Array {
  const body = new Uint8Array(8 + counts.length * 8);
  putU32be(body, 4, counts.length);
  for (let i = 0; i < counts.length; i++) {
    putU32be(body, 8 + i * 8, counts[i]!);
    putU32be(body, 12 + i * 8, deltas[i]!);
  }
  return writeBox("stts", body);
}

function encodeCtts(counts: number[], offsets: number[]): Uint8Array {
  const hasNeg = offsets.some((o) => o < 0);
  const body = new Uint8Array(8 + counts.length * 8);
  if (hasNeg) body[0] = 1;
  putU32be(body, 4, counts.length);
  for (let i = 0; i < counts.length; i++) {
    putU32be(body, 8 + i * 8, counts[i]!);
    putI32be(body, 12 + i * 8, offsets[i]!);
  }
  return writeBox("ctts", body);
}

function encodeStsc(chunkSampleCounts: number[]): Uint8Array {
  const entries: Array<{ firstChunk: number; samplesPerChunk: number }> = [];
  for (let i = 0; i < chunkSampleCounts.length; i++) {
    const sc = chunkSampleCounts[i]!;
    if (entries.length === 0 || entries[entries.length - 1]!.samplesPerChunk !== sc) {
      entries.push({ firstChunk: i + 1, samplesPerChunk: sc });
    }
  }
  const body = new Uint8Array(8 + entries.length * 12);
  putU32be(body, 4, entries.length);
  for (let i = 0; i < entries.length; i++) {
    putU32be(body, 8 + i * 12, entries[i]!.firstChunk);
    putU32be(body, 12 + i * 12, entries[i]!.samplesPerChunk);
    putU32be(body, 16 + i * 12, 1);
  }
  return writeBox("stsc", body);
}

function encodeStsz(sampleSizes: number[]): Uint8Array {
  const body = new Uint8Array(12 + sampleSizes.length * 4);
  putU32be(body, 8, sampleSizes.length);
  for (let i = 0; i < sampleSizes.length; i++) {
    putU32be(body, 12 + i * 4, sampleSizes[i]!);
  }
  return writeBox("stsz", body);
}

function encodeChunkOffsets(offsets: bigint[], delta = 0n): Uint8Array {
  const adjusted = offsets.map((o) => o + delta);
  const use64 = adjusted.some((o) => o > 0xffffffffn);
  if (use64) {
    const body = new Uint8Array(8 + adjusted.length * 8);
    putU32be(body, 4, adjusted.length);
    for (let i = 0; i < adjusted.length; i++) putU64be(body, 8 + i * 8, adjusted[i]!);
    return writeBox("co64", body);
  }
  const body = new Uint8Array(8 + adjusted.length * 4);
  putU32be(body, 4, adjusted.length);
  for (let i = 0; i < adjusted.length; i++) putU32be(body, 8 + i * 4, Number(adjusted[i]!));
  return writeBox("stco", body);
}

function parseTrexDefaults(
  init: Uint8Array,
  moov: Box,
): { defaultDuration: number; defaultSize: number; defaultFlags: number } {
  const mvex = findChild(init, moov.dataStart, moov.end, "mvex");
  if (!mvex) return { defaultDuration: 0, defaultSize: 0, defaultFlags: 0 };
  const trex = findChild(init, mvex.dataStart, mvex.end, "trex");
  if (!trex || trex.end - trex.dataStart < 24) return { defaultDuration: 0, defaultSize: 0, defaultFlags: 0 };
  return {
    defaultDuration: u32be(init, trex.dataStart + 12),
    defaultSize: u32be(init, trex.dataStart + 16),
    defaultFlags: u32be(init, trex.dataStart + 20),
  };
}

function encodeStss(syncSamples: number[]): Uint8Array {
  const body = new Uint8Array(8 + syncSamples.length * 4);
  putU32be(body, 4, syncSamples.length);
  for (let i = 0; i < syncSamples.length; i++) {
    putU32be(body, 8 + i * 4, syncSamples[i]!);
  }
  return writeBox("stss", body);
}

/** Extracts every (moof, mdat) pair inside a potentially multi-moof fragment buffer. */
function collectMoofMdatPairs(frag: Uint8Array): Array<{ moof: Box; mdat: Box }> {
  const pairs: Array<{ moof: Box; mdat: Box }> = [];
  let pendingMoof: Box | null = null;
  eachBox(frag, 0, frag.byteLength, (b) => {
    if (b.type === "moof") {
      pendingMoof = b;
    } else if (b.type === "mdat" && pendingMoof) {
      pairs.push({ moof: pendingMoof, mdat: b });
      pendingMoof = null;
    }
  });
  return pairs;
}

export interface ProgressiveMuxOptions {
  /** Place moov before mdat (faststart). Default true. */
  faststart?: boolean;
  /** Inspect & repair ALAC packet terminators in-place. Default true. */
  repairAlac?: boolean;
  /** Conceal upstream-damaged ALAC escape frames via bilateral VAR(16)/AR(24). Default true. */
  concealAlacEscape?: boolean;
}

export interface ProgressiveMuxResult {
  data: Uint8Array;
  repairedAlacPackets: number;
  alacRepairReport?: AlacRepairReport;
}

/**
 * Flattens a decrypted init segment + decrypted fMP4 fragments (including multi-moof segments)
 * into a standard progressive M4A with iTunes metadata (ilst/covr/©lyr), ALAC 24/192 stsd
 * normalization, optional ALAC terminator repair & escape-frame concealment, and faststart.
 */
export function muxProgressiveM4A(
  cleanInit: Uint8Array,
  decryptedFragments: Uint8Array[],
  tags: MP4TrackTags,
  opts: ProgressiveMuxOptions = {},
): ProgressiveMuxResult {
  const faststart = opts.faststart ?? true;
  const repairAlac = opts.repairAlac ?? true;
  const concealAlacEscape = opts.concealAlacEscape ?? true;

  const moovBox = findChild(cleanInit, 0, cleanInit.length, "moov");
  if (!moovBox) throw new Error("progressive mux: init missing moov");
  const mvhdBox = findChild(cleanInit, moovBox.dataStart, moovBox.end, "mvhd");
  const trakBox = findChild(cleanInit, moovBox.dataStart, moovBox.end, "trak");
  if (!mvhdBox || !trakBox) throw new Error("progressive mux: init missing mvhd/trak");
  const tkhdBox = findChild(cleanInit, trakBox.dataStart, trakBox.end, "tkhd");
  const edtsBox = findChild(cleanInit, trakBox.dataStart, trakBox.end, "edts");
  const mdiaBox = findChild(cleanInit, trakBox.dataStart, trakBox.end, "mdia");
  if (!tkhdBox || !mdiaBox) throw new Error("progressive mux: init missing tkhd/mdia");
  const mdhdBox = findChild(cleanInit, mdiaBox.dataStart, mdiaBox.end, "mdhd");
  const hdlrBox = findChild(cleanInit, mdiaBox.dataStart, mdiaBox.end, "hdlr");
  const minfBox = findChild(cleanInit, mdiaBox.dataStart, mdiaBox.end, "minf");
  if (!mdhdBox || !hdlrBox || !minfBox) throw new Error("progressive mux: init missing mdhd/hdlr/minf");
  const smhdBox = findChild(cleanInit, minfBox.dataStart, minfBox.end, "smhd");
  const dinfBox = findChild(cleanInit, minfBox.dataStart, minfBox.end, "dinf");
  const stblBox = findChild(cleanInit, minfBox.dataStart, minfBox.end, "stbl");
  if (!stblBox) throw new Error("progressive mux: init missing stbl");
  const stsdBox = findChild(cleanInit, stblBox.dataStart, stblBox.end, "stsd");
  if (!stsdBox) throw new Error("progressive mux: init missing stsd");

  const alacParams: AlacParams | null = repairAlac ? extractAlacParamsFromInit(cleanInit) : null;
  const alacPacketViews: Uint8Array[] = [];

  const trexDefaults = parseTrexDefaults(cleanInit, moovBox);
  const ftyp = buildFtypBox("M4A ");
  const freeBox = writeBox("free", new Uint8Array(0));
  const baseMdatStart = BigInt(ftyp.byteLength + freeBox.byteLength + 8);

  const mdatChunks: Uint8Array[] = [];
  let mdatWritten = 0n;
  const sampleSizes: number[] = [];
  const sttsCounts: number[] = [];
  const sttsDeltas: number[] = [];
  let hasCtts = false;
  const cttsCounts: number[] = [];
  const cttsOffsets: number[] = [];
  const chunkOffsets: bigint[] = [];
  const chunkSampleCounts: number[] = [];
  let totalDuration = 0n;

  const appendStts = (delta: number) => {
    const n = sttsDeltas.length;
    if (n > 0 && sttsDeltas[n - 1] === delta) sttsCounts[n - 1]! += 1;
    else {
      sttsCounts.push(1);
      sttsDeltas.push(delta);
    }
  };
  const appendCtts = (offset: number) => {
    if (offset !== 0) hasCtts = true;
    const n = cttsOffsets.length;
    if (n > 0 && cttsOffsets[n - 1] === offset) cttsCounts[n - 1]! += 1;
    else {
      cttsCounts.push(1);
      cttsOffsets.push(offset);
    }
  };

  for (const frag of decryptedFragments) {
    for (const { moof, mdat } of collectMoofMdatPairs(frag)) {
      const traf = findChild(frag, moof.dataStart, moof.end, "traf");
      if (!traf) continue;

      const tfhd = findChild(frag, traf.dataStart, traf.end, "tfhd");
      let defDur = trexDefaults.defaultDuration;
      let defSize = trexDefaults.defaultSize;
      if (tfhd) {
        const p = tfhd.dataStart;
        const flags = u32be(frag, p) & 0xffffff;
        let q = p + 8;
        if (flags & 0x000001) q += 8;
        if (flags & 0x000002) q += 4;
        if (flags & 0x000008) {
          defDur = u32be(frag, q);
          q += 4;
        }
        if (flags & 0x000010) defSize = u32be(frag, q);
      }

      const truns: Box[] = [];
      eachBox(frag, traf.dataStart, traf.end, (b) => {
        if (b.type === "trun") truns.push(b);
      });

      let fragSampleCount = 0;
      let fragDataBytes = 0;
      const fragPayloadParts: Uint8Array[] = [];
      let cursor = mdat.dataStart;

      for (const trun of truns) {
        const p = trun.dataStart;
        const flags = u32be(frag, p) & 0xffffff;
        const count = u32be(frag, p + 4);
        let q = p + 8;
        if (flags & 0x000001) {
          cursor = moof.start + i32be(frag, q);
          q += 4;
        }
        if (flags & 0x000004) q += 4;

        const localSizes: number[] = [];
        let trunBytes = 0;
        for (let i = 0; i < count; i++) {
          let dur = defDur;
          let sz = defSize;
          let cto = 0;
          if (flags & 0x000100) {
            dur = u32be(frag, q);
            q += 4;
          }
          if (flags & 0x000200) {
            sz = u32be(frag, q);
            q += 4;
          }
          if (flags & 0x000400) q += 4;
          if (flags & 0x000800) {
            cto = i32be(frag, q);
            q += 4;
          }
          sampleSizes.push(sz);
          localSizes.push(sz);
          appendStts(dur);
          appendCtts(cto);
          totalDuration += BigInt(dur);
          trunBytes += sz;
        }

        if (trunBytes > 0) {
          if (cursor < mdat.dataStart || cursor + trunBytes > mdat.end) {
            throw new Error("progressive mux: trun sample range exceeds mdat bounds");
          }
          const slice = alacParams ? frag.slice(cursor, cursor + trunBytes) : frag.subarray(cursor, cursor + trunBytes);
          if (alacParams) {
            let sOff = 0;
            for (const sz of localSizes) {
              alacPacketViews.push(slice.subarray(sOff, sOff + sz));
              sOff += sz;
            }
          }
          fragPayloadParts.push(slice);
          cursor += trunBytes;
          fragDataBytes += trunBytes;
        }
        fragSampleCount += count;
      }

      if (fragSampleCount > 0) {
        chunkOffsets.push(baseMdatStart + mdatWritten);
        chunkSampleCounts.push(fragSampleCount);
        for (const part of fragPayloadParts) mdatChunks.push(part);
        mdatWritten += BigInt(fragDataBytes);
      }
    }
  }

  if (sampleSizes.length === 0) throw new Error("progressive mux: no audio samples found");

  let alacRepairReport: AlacRepairReport | undefined;
  let repairedAlacPackets = 0;
  if (alacParams) {
    alacRepairReport =
      alacPacketViews.length > 0
        ? repairAlacPacketsInPlace(alacPacketViews, alacParams, { concealEscape: concealAlacEscape })
        : createEmptyAlacRepairReport(alacParams.maxSamplesPerFrame);
    repairedAlacPackets = alacRepairReport.patchedPackets;
  }

  const mdatBox = writeBox("mdat", concat(...mdatChunks));

  const mvhd = parseMvhd(cleanInit, mvhdBox);
  const tkhd = parseTkhd(cleanInit, tkhdBox);
  const mdhd = parseMdhd(cleanInit, mdhdBox);
  const inMovieTimescale = mvhd.timescale || mdhd.timescale;
  let movieTimescale = inMovieTimescale;
  let outEdts: Uint8Array | null = null;
  let movieDuration = mulDivRound(totalDuration, BigInt(movieTimescale), BigInt(mdhd.timescale));

  if (edtsBox) {
    const elstBox = findChild(cleanInit, edtsBox.dataStart, edtsBox.end, "elst");
    if (elstBox) {
      const parsedElst = parseElst(cleanInit, elstBox);
      if (parsedElst.entries.length > 0) {
        const hasIndefinite = parsedElst.entries.some((e) => e.mediaTime >= 0n && e.segmentDuration === 0n);
        if (hasIndefinite) movieTimescale = mdhd.timescale;
        let totalEditDur = 0n;
        const resolved = parsedElst.entries.map((entry) => {
          let segDur = entry.segmentDuration;
          if (entry.mediaTime >= 0n && segDur === 0n) {
            segDur = mulDivRound(totalDuration - entry.mediaTime, BigInt(movieTimescale), BigInt(mdhd.timescale));
          } else if (movieTimescale !== inMovieTimescale) {
            segDur = mulDivRound(segDur, BigInt(movieTimescale), BigInt(inMovieTimescale));
          }
          totalEditDur += segDur;
          return { ...entry, segmentDuration: segDur };
        });
        movieDuration = totalEditDur;
        outEdts = encodeEdts(parsedElst.flags, resolved);
      }
    }
  }

  mvhd.timescale = movieTimescale;
  mvhd.duration = movieDuration;
  if (mvhd.nextTrackId <= tkhd.trackId) mvhd.nextTrackId = tkhd.trackId + 1;
  tkhd.duration = movieDuration;
  mdhd.duration = totalDuration;

  const preservedGroupBoxes: Uint8Array[] = [];
  const td = new TextDecoder();
  eachBox(cleanInit, stblBox.dataStart, stblBox.end, (b) => {
    if ((b.type === "sgpd" || b.type === "sbgp") && b.end - b.dataStart >= 8) {
      const grp = td.decode(cleanInit.subarray(b.dataStart + 4, b.dataStart + 8));
      if (grp !== "seig" && grp !== "seam") preservedGroupBoxes.push(cleanInit.slice(b.start, b.end));
    }
  });

  const stsd = normalizeAlacStsd(cleanInit.slice(stsdBox.start, stsdBox.end));
  const stts = encodeStts(sttsCounts, sttsDeltas);
  const ctts = hasCtts ? encodeCtts(cttsCounts, cttsOffsets) : null;
  const stsc = encodeStsc(chunkSampleCounts);
  const stsz = encodeStsz(sampleSizes);
  const smhd = smhdBox ? cleanInit.slice(smhdBox.start, smhdBox.end) : writeBox("smhd", new Uint8Array(8));
  const dinf = dinfBox
    ? cleanInit.slice(dinfBox.start, dinfBox.end)
    : writeBox(
        "dinf",
        writeBox(
          "dref",
          concat(new Uint8Array([0, 0, 0, 0, 0, 0, 0, 1]), writeBox("url ", new Uint8Array([0, 0, 0, 1]))),
        ),
      );
  const hdlrRaw = cleanInit.slice(hdlrBox.start, hdlrBox.end);
  const udta = buildUdtaMetaBox(tags);

  const buildMoov = (offsetDelta: bigint): Uint8Array => {
    const stbl = writeBox(
      "stbl",
      concat(
        stsd,
        stts,
        ...(ctts ? [ctts] : []),
        stsc,
        stsz,
        encodeChunkOffsets(chunkOffsets, offsetDelta),
        ...preservedGroupBoxes,
      ),
    );
    const minf = writeBox("minf", concat(smhd, dinf, stbl));
    const mdia = writeBox("mdia", concat(encodeMdhd(mdhd), hdlrRaw, minf));
    const trak = writeBox("trak", concat(encodeTkhd(tkhd), ...(outEdts ? [outEdts] : []), mdia));
    return writeBox("moov", concat(encodeMvhd(mvhd), trak, udta));
  };

  if (!faststart) {
    return {
      data: concat(ftyp, freeBox, mdatBox, buildMoov(0n)),
      repairedAlacPackets,
      alacRepairReport,
    };
  }

  // Faststart: moov sits immediately after ftyp (before free+mdat), so chunk offsets shift by moov.byteLength.
  let moov = buildMoov(0n);
  let shift = BigInt(moov.byteLength);
  moov = buildMoov(shift);
  if (BigInt(moov.byteLength) !== shift) {
    // Re-adjust once if stco promoted to co64 due to offset shift.
    shift = BigInt(moov.byteLength);
    moov = buildMoov(shift);
  }
  return {
    data: concat(ftyp, moov, freeBox, mdatBox),
    repairedAlacPackets,
    alacRepairReport,
  };
}

export interface ProgressiveTrackInput {
  cleanInit: Uint8Array;
  decryptedFragments: Uint8Array[];
  /** Explicit track ID (defaults to 1-based index). */
  trackId?: number;
}

/**
 * Pure-TS multi-track progressive MP4 defragmenter (supports video + audio Music Videos
 * with `vmhd`/`smhd`, `stss` sync samples, `ctts`, `elst`, faststart, and iTunes tags).
 */
export function muxProgressiveMP4(
  tracks: ProgressiveTrackInput[],
  tags?: MP4TrackTags,
  opts: ProgressiveMuxOptions = {},
): ProgressiveMuxResult {
  if (tracks.length === 0) throw new Error("progressive mp4 mux: at least one track is required");
  const faststart = opts.faststart ?? true;
  const repairAlac = opts.repairAlac ?? true;
  const concealAlacEscape = opts.concealAlacEscape ?? true;

  const firstMoov = findChild(tracks[0]!.cleanInit, 0, tracks[0]!.cleanInit.byteLength, "moov");
  const firstMvhd = firstMoov ? findChild(tracks[0]!.cleanInit, firstMoov.dataStart, firstMoov.end, "mvhd") : null;
  if (!firstMoov || !firstMvhd) throw new Error("progressive mp4 mux: first track missing moov/mvhd");
  const mvhd = parseMvhd(tracks[0]!.cleanInit, firstMvhd);
  const movieTimescale = mvhd.timescale || 1000;

  const ftyp = buildFtypBox("mp42");
  const freeBox = writeBox("free", new Uint8Array(0));
  const baseMdatStart = BigInt(ftyp.byteLength + freeBox.byteLength + 8);
  const mdatChunks: Uint8Array[] = [];
  let mdatWritten = 0n;

  interface BuiltTrack {
    tkhd: TkhdInfo;
    mdhd: MdhdInfo;
    hdlrRaw: Uint8Array;
    mediaHeaderBox: Uint8Array;
    dinf: Uint8Array;
    stsd: Uint8Array;
    stts: Uint8Array;
    ctts: Uint8Array | null;
    stss: Uint8Array | null;
    stsc: Uint8Array;
    stsz: Uint8Array;
    chunkOffsets: bigint[];
    outEdts: Uint8Array | null;
    preservedGroupBoxes: Uint8Array[];
  }

  const builtTracks: BuiltTrack[] = [];
  let maxMovieDur = 0n;
  let repairedAlacPackets = 0;
  let alacRepairReport: AlacRepairReport | undefined;
  const td = new TextDecoder();

  for (let tIdx = 0; tIdx < tracks.length; tIdx++) {
    const input = tracks[tIdx]!;
    const cleanInit = input.cleanInit;
    const moovBox = findChild(cleanInit, 0, cleanInit.byteLength, "moov");
    if (!moovBox) throw new Error(`progressive mp4 mux: track ${tIdx + 1} missing moov`);
    const trakBox = findChild(cleanInit, moovBox.dataStart, moovBox.end, "trak");
    if (!trakBox) throw new Error(`progressive mp4 mux: track ${tIdx + 1} missing trak`);
    const tkhdBox = findChild(cleanInit, trakBox.dataStart, trakBox.end, "tkhd");
    const edtsBox = findChild(cleanInit, trakBox.dataStart, trakBox.end, "edts");
    const mdiaBox = findChild(cleanInit, trakBox.dataStart, trakBox.end, "mdia");
    if (!tkhdBox || !mdiaBox) throw new Error(`progressive mp4 mux: track ${tIdx + 1} missing tkhd/mdia`);
    const mdhdBox = findChild(cleanInit, mdiaBox.dataStart, mdiaBox.end, "mdhd");
    const hdlrBox = findChild(cleanInit, mdiaBox.dataStart, mdiaBox.end, "hdlr");
    const minfBox = findChild(cleanInit, mdiaBox.dataStart, mdiaBox.end, "minf");
    if (!mdhdBox || !hdlrBox || !minfBox) throw new Error(`progressive mp4 mux: track ${tIdx + 1} missing mdhd/hdlr/minf`);
    const stblBox = findChild(cleanInit, minfBox.dataStart, minfBox.end, "stbl");
    const stsdBox = stblBox ? findChild(cleanInit, stblBox.dataStart, stblBox.end, "stsd") : null;
    if (!stblBox || !stsdBox) throw new Error(`progressive mp4 mux: track ${tIdx + 1} missing stbl/stsd`);

    const handlerType =
      hdlrBox.end - hdlrBox.dataStart >= 12
        ? td.decode(cleanInit.subarray(hdlrBox.dataStart + 8, hdlrBox.dataStart + 12))
        : "soun";
    const isVideo = handlerType === "vide";
    const vmhdBox = findChild(cleanInit, minfBox.dataStart, minfBox.end, "vmhd");
    const smhdBox = findChild(cleanInit, minfBox.dataStart, minfBox.end, "smhd");
    const nmhdBox = findChild(cleanInit, minfBox.dataStart, minfBox.end, "nmhd");
    const mediaHeaderBox = vmhdBox
      ? cleanInit.slice(vmhdBox.start, vmhdBox.end)
      : smhdBox
        ? cleanInit.slice(smhdBox.start, smhdBox.end)
        : nmhdBox
          ? cleanInit.slice(nmhdBox.start, nmhdBox.end)
          : writeBox(isVideo ? "vmhd" : "smhd", new Uint8Array(isVideo ? 12 : 8));

    const dinfBox = findChild(cleanInit, minfBox.dataStart, minfBox.end, "dinf");
    const dinf = dinfBox
      ? cleanInit.slice(dinfBox.start, dinfBox.end)
      : writeBox(
          "dinf",
          writeBox(
            "dref",
            concat(new Uint8Array([0, 0, 0, 0, 0, 0, 0, 1]), writeBox("url ", new Uint8Array([0, 0, 0, 1]))),
          ),
        );

    const alacParams: AlacParams | null = !isVideo && repairAlac ? extractAlacParamsFromInit(cleanInit) : null;
    const alacPacketViews: Uint8Array[] = [];
    const trexDefaults = parseTrexDefaults(cleanInit, moovBox);

    const sampleSizes: number[] = [];
    const sttsCounts: number[] = [];
    const sttsDeltas: number[] = [];
    let hasCtts = false;
    const cttsCounts: number[] = [];
    const cttsOffsets: number[] = [];
    const syncSamples: number[] = [];
    const chunkOffsets: bigint[] = [];
    const chunkSampleCounts: number[] = [];
    let totalDuration = 0n;

    const appendStts = (delta: number) => {
      const n = sttsDeltas.length;
      if (n > 0 && sttsDeltas[n - 1] === delta) sttsCounts[n - 1]! += 1;
      else {
        sttsCounts.push(1);
        sttsDeltas.push(delta);
      }
    };
    const appendCtts = (offset: number) => {
      if (offset !== 0) hasCtts = true;
      const n = cttsOffsets.length;
      if (n > 0 && cttsOffsets[n - 1] === offset) cttsCounts[n - 1]! += 1;
      else {
        cttsCounts.push(1);
        cttsOffsets.push(offset);
      }
    };

    for (const frag of input.decryptedFragments) {
      for (const { moof, mdat } of collectMoofMdatPairs(frag)) {
        const traf = findChild(frag, moof.dataStart, moof.end, "traf");
        if (!traf) continue;

        const tfhd = findChild(frag, traf.dataStart, traf.end, "tfhd");
        let defDur = trexDefaults.defaultDuration;
        let defSize = trexDefaults.defaultSize;
        let defFlags = trexDefaults.defaultFlags;
        if (tfhd) {
          const p = tfhd.dataStart;
          const flags = u32be(frag, p) & 0xffffff;
          let q = p + 8;
          if (flags & 0x000001) q += 8;
          if (flags & 0x000002) q += 4;
          if (flags & 0x000008) {
            defDur = u32be(frag, q);
            q += 4;
          }
          if (flags & 0x000010) {
            defSize = u32be(frag, q);
            q += 4;
          }
          if (flags & 0x000020) defFlags = u32be(frag, q);
        }

        const truns: Box[] = [];
        eachBox(frag, traf.dataStart, traf.end, (b) => {
          if (b.type === "trun") truns.push(b);
        });

        let fragSampleCount = 0;
        let fragDataBytes = 0;
        const fragPayloadParts: Uint8Array[] = [];
        let cursor = mdat.dataStart;

        for (const trun of truns) {
          const p = trun.dataStart;
          const flags = u32be(frag, p) & 0xffffff;
          const count = u32be(frag, p + 4);
          let q = p + 8;
          if (flags & 0x000001) {
            cursor = moof.start + i32be(frag, q);
            q += 4;
          }
          let firstSampleFlags = defFlags;
          const hasFirstFlags = (flags & 0x000004) !== 0;
          if (hasFirstFlags) {
            firstSampleFlags = u32be(frag, q);
            q += 4;
          }

          const localSizes: number[] = [];
          let trunBytes = 0;
          for (let i = 0; i < count; i++) {
            let dur = defDur;
            let sz = defSize;
            let sampleFlags = i === 0 && hasFirstFlags ? firstSampleFlags : defFlags;
            let cto = 0;
            if (flags & 0x000100) {
              dur = u32be(frag, q);
              q += 4;
            }
            if (flags & 0x000200) {
              sz = u32be(frag, q);
              q += 4;
            }
            if (flags & 0x000400) {
              sampleFlags = u32be(frag, q);
              q += 4;
            }
            if (flags & 0x000800) {
              cto = i32be(frag, q);
              q += 4;
            }
            sampleSizes.push(sz);
            localSizes.push(sz);
            if (isVideo) {
              // ISO 14496-12: sample_is_non_sync_sample is bit 16 (0x00010000).
              if ((sampleFlags & 0x00010000) === 0) {
                syncSamples.push(sampleSizes.length);
              }
            }
            appendStts(dur);
            appendCtts(cto);
            totalDuration += BigInt(dur);
            trunBytes += sz;
          }

          if (trunBytes > 0) {
            if (cursor < mdat.dataStart || cursor + trunBytes > mdat.end) {
              throw new Error("progressive mp4 mux: trun sample range exceeds mdat bounds");
            }
            const slice = alacParams ? frag.slice(cursor, cursor + trunBytes) : frag.subarray(cursor, cursor + trunBytes);
            if (alacParams) {
              let sOff = 0;
              for (const sz of localSizes) {
                alacPacketViews.push(slice.subarray(sOff, sOff + sz));
                sOff += sz;
              }
            }
            fragPayloadParts.push(slice);
            cursor += trunBytes;
            fragDataBytes += trunBytes;
          }
          fragSampleCount += count;
        }

        if (fragSampleCount > 0) {
          chunkOffsets.push(baseMdatStart + mdatWritten);
          chunkSampleCounts.push(fragSampleCount);
          for (const part of fragPayloadParts) mdatChunks.push(part);
          mdatWritten += BigInt(fragDataBytes);
        }
      }
    }

    if (sampleSizes.length === 0) {
      throw new Error(`progressive mp4 mux: track ${tIdx + 1} has no samples`);
    }

    if (alacParams) {
      const rep = repairAlacPacketsInPlace(alacPacketViews, alacParams, { concealEscape: concealAlacEscape });
      repairedAlacPackets += rep.patchedPackets;
      alacRepairReport = rep;
    }

    const tkhd = parseTkhd(cleanInit, tkhdBox);
    const mdhd = parseMdhd(cleanInit, mdhdBox);
    const trackId = input.trackId ?? tIdx + 1;
    tkhd.trackId = trackId;
    mdhd.duration = totalDuration;

    let trackMovieDur = mulDivRound(totalDuration, BigInt(movieTimescale), BigInt(mdhd.timescale));
    let outEdts: Uint8Array | null = null;
    if (edtsBox) {
      const elstBox = findChild(cleanInit, edtsBox.dataStart, edtsBox.end, "elst");
      if (elstBox) {
        const parsedElst = parseElst(cleanInit, elstBox);
        if (parsedElst.entries.length > 0) {
          const trackMvhd = findChild(cleanInit, moovBox.dataStart, moovBox.end, "mvhd");
          const inTs = trackMvhd ? parseMvhd(cleanInit, trackMvhd).timescale || mdhd.timescale : movieTimescale;
          let sum = 0n;
          const resolved = parsedElst.entries.map((entry) => {
            let segDur = entry.segmentDuration;
            if (entry.mediaTime >= 0n && segDur === 0n) {
              segDur = mulDivRound(totalDuration - entry.mediaTime, BigInt(movieTimescale), BigInt(mdhd.timescale));
            } else if (movieTimescale !== inTs) {
              segDur = mulDivRound(segDur, BigInt(movieTimescale), BigInt(inTs));
            }
            sum += segDur;
            return { ...entry, segmentDuration: segDur };
          });
          trackMovieDur = sum;
          outEdts = encodeEdts(parsedElst.flags, resolved);
        }
      }
    }
    tkhd.duration = trackMovieDur;
    if (trackMovieDur > maxMovieDur) maxMovieDur = trackMovieDur;

    const preservedGroupBoxes: Uint8Array[] = [];
    eachBox(cleanInit, stblBox.dataStart, stblBox.end, (b) => {
      if ((b.type === "sgpd" || b.type === "sbgp") && b.end - b.dataStart >= 8) {
        const grp = td.decode(cleanInit.subarray(b.dataStart + 4, b.dataStart + 8));
        if (grp !== "seig" && grp !== "seam") preservedGroupBoxes.push(cleanInit.slice(b.start, b.end));
      }
    });

    const stsd = isVideo
      ? cleanInit.slice(stsdBox.start, stsdBox.end)
      : normalizeAlacStsd(cleanInit.slice(stsdBox.start, stsdBox.end));

    builtTracks.push({
      tkhd,
      mdhd,
      hdlrRaw: cleanInit.slice(hdlrBox.start, hdlrBox.end),
      mediaHeaderBox,
      dinf,
      stsd,
      stts: encodeStts(sttsCounts, sttsDeltas),
      ctts: hasCtts ? encodeCtts(cttsCounts, cttsOffsets) : null,
      stss: isVideo && syncSamples.length > 0 && syncSamples.length < sampleSizes.length ? encodeStss(syncSamples) : null,
      stsc: encodeStsc(chunkSampleCounts),
      stsz: encodeStsz(sampleSizes),
      chunkOffsets,
      outEdts,
      preservedGroupBoxes,
    });
  }

  mvhd.timescale = movieTimescale;
  mvhd.duration = maxMovieDur;
  mvhd.nextTrackId = Math.max(...builtTracks.map((t) => t.tkhd.trackId)) + 1;

  const mdatBox = writeBox("mdat", concat(...mdatChunks));
  const udta = tags ? buildUdtaMetaBox(tags) : null;

  const buildMoov = (offsetDelta: bigint): Uint8Array => {
    const traks = builtTracks.map((bt) => {
      const stbl = writeBox(
        "stbl",
        concat(
          bt.stsd,
          bt.stts,
          ...(bt.ctts ? [bt.ctts] : []),
          ...(bt.stss ? [bt.stss] : []),
          bt.stsc,
          bt.stsz,
          encodeChunkOffsets(bt.chunkOffsets, offsetDelta),
          ...bt.preservedGroupBoxes,
        ),
      );
      const minf = writeBox("minf", concat(bt.mediaHeaderBox, bt.dinf, stbl));
      const mdia = writeBox("mdia", concat(encodeMdhd(bt.mdhd), bt.hdlrRaw, minf));
      return writeBox("trak", concat(encodeTkhd(bt.tkhd), ...(bt.outEdts ? [bt.outEdts] : []), mdia));
    });
    return writeBox("moov", concat(encodeMvhd(mvhd), ...traks, ...(udta ? [udta] : [])));
  };

  if (!faststart) {
    return {
      data: concat(ftyp, freeBox, mdatBox, buildMoov(0n)),
      repairedAlacPackets,
      alacRepairReport,
    };
  }

  let moov = buildMoov(0n);
  let shift = BigInt(moov.byteLength);
  moov = buildMoov(shift);
  if (BigInt(moov.byteLength) !== shift) {
    shift = BigInt(moov.byteLength);
    moov = buildMoov(shift);
  }
  return {
    data: concat(ftyp, moov, freeBox, mdatBox),
    repairedAlacPackets,
    alacRepairReport,
  };
}
