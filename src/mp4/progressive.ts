// Streaming progressive M4A muxer with ALAC 24/192 stsd normalization,
// optional ALAC terminator repair, iTunes ilst tagging, and faststart support.

import { concat, putU16be, putU32be, putU64be, toHex, u16be, u32be, u64be, utf8 } from "../util/bytes.js";
import { repairAlacPacketsInPlace } from "./alac-conceal.js";
import {
  createEmptyAlacRepairReport,
  extractAlacPackageInfo,
  extractAlacParamsFromInit,
  formatAlacBrokenTag,
  MP4_ALAC_BROKEN_KEY,
  type AlacParams,
  type AlacRepairReport,
} from "./alacfix.js";
import {
  boxHeaderSizeForPayload,
  eachBox,
  findChild,
  readBox,
  sampleEntryChildStart,
  writeBox,
  writeBoxParts,
  type Box,
} from "./box.js";
import { buildUdtaMetaBox, type MP4TrackTags } from "./tags.js";
import { compactUdta, paddedMoovParts } from "./metadata.js";

/**
 * `free` immediately after `ilst` lets TagLib and Mutagen update metadata
 * without shifting `mdat`. Untagged movies without `ilst` use a top-level slot.
 */
export const FASTSTART_FREE_PADDING_BYTES = 16 * 1024;
export const MIN_MP4_FREE_BOX_BYTES = 8;
const SBGP_FRAGMENT_INDEX_BASE = 65536;
const MAX_UINT32 = 0xffffffff;
const td = new TextDecoder();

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

function validatePadding(totalSizeBytes: number): void {
  if (totalSizeBytes === 0) return;
  if (
    !Number.isInteger(totalSizeBytes) ||
    totalSizeBytes < MIN_MP4_FREE_BOX_BYTES ||
    totalSizeBytes > MAX_UINT32
  ) {
    throw new Error(
      `progressive mux: freePaddingBytes must be 0 or between ${MIN_MP4_FREE_BOX_BYTES} and ${MAX_UINT32}, got ${totalSizeBytes}`,
    );
  }
}

function assembleProgressive(
  ftyp: Uint8Array,
  buildMoov: (offset: bigint) => Uint8Array,
  mdat: Uint8Array,
  mdatHeaderSize: number,
  faststart: boolean,
  padding: number,
): Uint8Array {
  const base = BigInt(ftyp.length + mdatHeaderSize);
  if (!faststart) {
    // Explicit tail padding travels with moov, not with the audio.
    return concat(ftyp, mdat, ...paddedMoovParts(buildMoov(base), padding));
  }
  // Count the slot once. Don't allocate or copy its zeros during stco/co64 convergence.
  const start = base + BigInt(padding);
  let moov = buildMoov(start);
  for (let iter = 0; iter < 16; iter++) {
    const next = buildMoov(start + BigInt(moov.length));
    if (next.length === moov.length) return concat(ftyp, ...paddedMoovParts(next, padding), mdat);
    moov = next;
  }
  throw new Error("progressive mux: chunk offsets failed to converge");
}

function normalizeMvhdHeader(m: MvhdInfo): void {
  if (m.tail.byteLength >= 6) {
    if (u32be(m.tail, 0) === 0) putU32be(m.tail, 0, 0x00010000);
    if (u16be(m.tail, 4) === 0) putU16be(m.tail, 4, 0x0100);
  }
}

function normalizeTkhdHeader(t: TkhdInfo, isAudio: boolean): void {
  t.flags = 0x000003; // track_enabled | track_in_movie
  if (isAudio && t.tail.byteLength >= 14 && u16be(t.tail, 12) === 0) {
    putU16be(t.tail, 12, 0x0100);
  }
}

function validateAndResolveEditList(
  parsedElst: { flags: number; entries: ElstEntry[] },
  totalDuration: bigint,
  inMovieTimescale: number,
  mdhdTimescale: number,
  adoptMdhdTimescale: boolean,
): { movieTimescale: number; movieDuration: bigint; outEdts: Uint8Array } | null {
  if (parsedElst.entries.length === 0) return null;

  let indefiniteCount = 0;
  for (const e of parsedElst.entries) {
    if (e.mediaTime < -1n) {
      throw new Error("progressive mux: unsupported negative edit list media_time");
    }
    if (e.mediaTime === -1n) {
      if (e.segmentDuration === 0n) {
        throw new Error("progressive mux: unsupported zero-duration empty edit list entry");
      }
      continue;
    }
    if (e.mediaRateInt !== 1 || e.mediaRateFrac !== 0) {
      throw new Error("progressive mux: unsupported non-forward edit list entry");
    }
    if (e.segmentDuration === 0n) {
      indefiniteCount++;
      if (indefiniteCount > 1) {
        throw new Error("progressive mux: unsupported multiple indefinite edit list entries");
      }
    }
  }

  let movieTimescale = inMovieTimescale;
  if (adoptMdhdTimescale && indefiniteCount > 0) {
    // Adopting mdhd.timescale keeps priming presentation duration exact to the audio sample
    // instead of quantizing to coarse movie timescales (e.g. 1000 Hz).
    movieTimescale = mdhdTimescale;
  }

  let totalEditDur = 0n;
  const resolved: ElstEntry[] = [];
  for (const entry of parsedElst.entries) {
    let segDur = entry.segmentDuration;
    if (entry.mediaTime >= 0n && segDur === 0n) {
      if (entry.mediaTime >= totalDuration) {
        throw new Error(
          `progressive mux: edit list media_time ${entry.mediaTime} >= media duration ${totalDuration}`,
        );
      }
      segDur = mulDivRound(totalDuration - entry.mediaTime, BigInt(movieTimescale), BigInt(mdhdTimescale));
      if (segDur === 0n) {
        throw new Error("progressive mux: edit list presentation duration rounds to zero");
      }
    } else if (movieTimescale !== inMovieTimescale) {
      segDur = mulDivRound(segDur, BigInt(movieTimescale), BigInt(inMovieTimescale));
    }
    totalEditDur += segDur;
    resolved.push({ ...entry, segmentDuration: segDur });
  }

  return {
    movieTimescale,
    movieDuration: totalEditDur,
    outEdts: encodeEdts(parsedElst.flags, resolved),
  };
}

function isEncryptionGroupingType(typ: string): boolean {
  return typ === "seig" || typ === "seam";
}

interface ParsedSgpd {
  version: number;
  flags: number;
  groupingType: string;
  defaultGroupDescriptionIndex: number;
  entries: Uint8Array[];
}

interface ParsedSbgp {
  version: number;
  flags: number;
  groupingType: string;
  groupingTypeParameter: number;
  sampleCounts: number[];
  groupIndices: number[];
}

function parseSgpdBox(buf: Uint8Array, b: Box): ParsedSgpd | null {
  const p = b.dataStart;
  if (b.end - p < 12) throw new Error("progressive mux: truncated sgpd box");
  const version = buf[p]!;
  const flags = u32be(buf, p) & 0xffffff;
  const groupingType = td.decode(buf.subarray(p + 4, p + 8));
  if (isEncryptionGroupingType(groupingType)) return null;
  if (version < 1) {
    throw new Error(`progressive mux: unsupported sgpd v${version} for "${groupingType}"`);
  }
  let q = p + 8;
  const defaultLength = u32be(buf, q);
  q += 4;
  let defaultGroupDescriptionIndex = 0;
  if (version >= 2) {
    if (q + 4 > b.end) throw new Error("progressive mux: truncated sgpd v2 header");
    defaultGroupDescriptionIndex = u32be(buf, q);
    q += 4;
  }
  if (q + 4 > b.end) throw new Error("progressive mux: truncated sgpd entry_count");
  const entryCount = u32be(buf, q);
  q += 4;
  const entries: Uint8Array[] = [];
  for (let i = 0; i < entryCount; i++) {
    let len = defaultLength;
    if (defaultLength === 0) {
      if (q + 4 > b.end) throw new Error("progressive mux: truncated sgpd description_length");
      len = u32be(buf, q);
      q += 4;
    }
    if (q + len > b.end) throw new Error("progressive mux: truncated sgpd entry payload");
    entries.push(buf.slice(q, q + len));
    q += len;
  }
  return { version, flags, groupingType, defaultGroupDescriptionIndex, entries };
}

function parseSbgpBox(buf: Uint8Array, b: Box): ParsedSbgp | null {
  const p = b.dataStart;
  if (b.end - p < 12) throw new Error("progressive mux: truncated sbgp box");
  const version = buf[p]!;
  const flags = u32be(buf, p) & 0xffffff;
  const groupingType = td.decode(buf.subarray(p + 4, p + 8));
  if (isEncryptionGroupingType(groupingType)) return null;
  if (version > 1) {
    throw new Error(`progressive mux: unsupported sbgp v${version} for "${groupingType}"`);
  }
  let q = p + 8;
  let groupingTypeParameter = 0;
  if (version === 1) {
    if (q + 4 > b.end) throw new Error("progressive mux: truncated sbgp v1 parameter");
    groupingTypeParameter = u32be(buf, q);
    q += 4;
  }
  if (q + 4 > b.end) throw new Error("progressive mux: truncated sbgp entry_count");
  const entryCount = u32be(buf, q);
  q += 4;
  if (q + entryCount * 8 > b.end) throw new Error("progressive mux: truncated sbgp entries");
  const sampleCounts: number[] = [];
  const groupIndices: number[] = [];
  for (let i = 0; i < entryCount; i++) {
    sampleCounts.push(u32be(buf, q));
    groupIndices.push(u32be(buf, q + 4));
    q += 8;
  }
  return { version, flags, groupingType, groupingTypeParameter, sampleCounts, groupIndices };
}

class SampleGroupState {
  readonly groupingType: string;
  sgpdVersion: number;
  sgpdFlags: number;
  defaultGroupId: number;
  readonly initEntryCount: number;
  readonly entries: Uint8Array[] = [];
  readonly entryKeys = new Map<string, number>();

  hasSbgp = false;
  sbgpVersion = 0;
  sbgpFlags = 0;
  sbgpParam = 0;
  readonly sampleCounts: number[] = [];
  readonly groupIndices: number[] = [];

  constructor(
    groupingType: string,
    sgpdVersion: number,
    sgpdFlags: number,
    defaultGroupId = 0,
    initEntries: readonly Uint8Array[] = [],
  ) {
    this.groupingType = groupingType;
    this.sgpdVersion = sgpdVersion < 1 ? 1 : sgpdVersion;
    this.sgpdFlags = sgpdFlags;
    this.defaultGroupId = defaultGroupId;
    this.initEntryCount = initEntries.length;
    for (const entry of initEntries) {
      const key = toHex(entry);
      this.entries.push(entry);
      const idx = this.entries.length;
      if (!this.entryKeys.has(key)) this.entryKeys.set(key, idx);
    }
  }

  internEntry(entry: Uint8Array): number {
    const key = toHex(entry);
    const existing = this.entryKeys.get(key);
    if (existing !== undefined) return existing;
    this.entries.push(entry);
    const idx = this.entries.length;
    this.entryKeys.set(key, idx);
    return idx;
  }

  appendRun(count: number, descIndex: number): void {
    let rem = count;
    while (rem > 0) {
      const chunk = Math.min(rem, MAX_UINT32);
      const n = this.groupIndices.length;
      if (n > 0 && this.groupIndices[n - 1] === descIndex && this.sampleCounts[n - 1]! + chunk <= MAX_UINT32) {
        this.sampleCounts[n - 1]! += chunk;
      } else {
        this.sampleCounts.push(chunk);
        this.groupIndices.push(descIndex);
      }
      rem -= chunk;
    }
  }

  buildSgpd(): Uint8Array | null {
    if (this.entries.length === 0) return null;
    const ver = Math.max(1, this.sgpdVersion);
    const firstLen = this.entries[0]!.byteLength;
    const uniform = firstLen > 0 && this.entries.every((e) => e.byteLength === firstLen);
    const headerLen = ver >= 2 ? 20 : 16;
    let payloadLen = headerLen;
    for (const e of this.entries) payloadLen += (uniform ? 0 : 4) + e.byteLength;
    const body = new Uint8Array(payloadLen);
    putU32be(body, 0, ((ver & 0xff) << 24) | (this.sgpdFlags & 0xffffff));
    body.set(utf8(this.groupingType), 4);
    putU32be(body, 8, uniform ? firstLen : 0);
    let q = 12;
    if (ver >= 2) {
      putU32be(body, q, this.defaultGroupId);
      q += 4;
    }
    putU32be(body, q, this.entries.length);
    q += 4;
    for (const e of this.entries) {
      if (!uniform) {
        putU32be(body, q, e.byteLength);
        q += 4;
      }
      body.set(e, q);
      q += e.byteLength;
    }
    return writeBox("sgpd", body);
  }

  buildSbgp(): Uint8Array | null {
    if (!this.hasSbgp || this.sampleCounts.length === 0) return null;
    const headerLen = this.sbgpVersion === 1 ? 16 : 12;
    const body = new Uint8Array(headerLen + this.sampleCounts.length * 8);
    putU32be(body, 0, ((this.sbgpVersion & 0xff) << 24) | (this.sbgpFlags & 0xffffff));
    body.set(utf8(this.groupingType), 4);
    let q = 8;
    if (this.sbgpVersion === 1) {
      putU32be(body, q, this.sbgpParam);
      q += 4;
    }
    putU32be(body, q, this.sampleCounts.length);
    q += 4;
    for (let i = 0; i < this.sampleCounts.length; i++) {
      putU32be(body, q, this.sampleCounts[i]!);
      putU32be(body, q + 4, this.groupIndices[i]!);
      q += 8;
    }
    return writeBox("sbgp", body);
  }
}

/**
 * Flattens init `stbl/sgpd` and per-fragment `traf/sgpd` + `traf/sbgp` boxes
 * (e.g. AAC/HE-AAC `roll` sample groups) into merged progressive `stbl` boxes,
 * matching AMDL `internal/media/progressive_mux.go`.
 */
class SampleGroupCollector {
  private readonly groups = new Map<string, SampleGroupState>();
  private readonly order: SampleGroupState[] = [];
  private readonly passthroughInitSbgps: Uint8Array[] = [];

  initFromStbl(buf: Uint8Array, stbl: Box): void {
    eachBox(buf, stbl.dataStart, stbl.end, (b) => {
      if (b.type === "sgpd") {
        const parsed = parseSgpdBox(buf, b);
        if (!parsed) return;
        if (this.groups.has(parsed.groupingType)) {
          throw new Error(`progressive mux: duplicate init stbl sgpd "${parsed.groupingType}"`);
        }
        const st = new SampleGroupState(
          parsed.groupingType,
          parsed.version,
          parsed.flags,
          parsed.defaultGroupDescriptionIndex,
          parsed.entries,
        );
        this.groups.set(st.groupingType, st);
        this.order.push(st);
      } else if (b.type === "sbgp") {
        const parsed = parseSbgpBox(buf, b);
        if (!parsed) return;
        if (parsed.sampleCounts.length > 0) {
          this.passthroughInitSbgps.push(buf.slice(b.start, b.end));
        }
      }
    });
  }

  collectFragmentTraf(frag: Uint8Array, traf: Box, priorSamples: number, fragSamples: number): void {
    const fragSgpds = new Map<string, ParsedSgpd>();
    const fragSbgps: ParsedSbgp[] = [];

    eachBox(frag, traf.dataStart, traf.end, (b) => {
      if (b.type === "sgpd") {
        const parsed = parseSgpdBox(frag, b);
        if (!parsed) return;
        if (fragSgpds.has(parsed.groupingType)) {
          throw new Error(`progressive mux: duplicate fragment sgpd for "${parsed.groupingType}"`);
        }
        fragSgpds.set(parsed.groupingType, parsed);
      } else if (b.type === "sbgp") {
        const parsed = parseSbgpBox(frag, b);
        if (!parsed) return;
        fragSbgps.push(parsed);
      }
    });

    const seenInFrag = new Set<string>();
    for (const sbgp of fragSbgps) {
      const gt = sbgp.groupingType;
      if (seenInFrag.has(gt)) {
        throw new Error(`progressive mux: duplicate fragment sbgp for "${gt}"`);
      }
      seenInFrag.add(gt);

      let st = this.groups.get(gt);
      if (!st) {
        const fg = fragSgpds.get(gt);
        st = new SampleGroupState(gt, fg?.version ?? 1, fg?.flags ?? 0, 0);
        this.groups.set(gt, st);
        this.order.push(st);
      }
      if (!st.hasSbgp) {
        st.hasSbgp = true;
        st.sbgpVersion = sbgp.version;
        st.sbgpFlags = sbgp.flags;
        st.sbgpParam = sbgp.groupingTypeParameter;
        if (priorSamples > 0) st.appendRun(priorSamples, st.defaultGroupId);
      } else if (
        st.sbgpVersion !== sbgp.version ||
        st.sbgpFlags !== sbgp.flags ||
        st.sbgpParam !== sbgp.groupingTypeParameter
      ) {
        throw new Error(`progressive mux: inconsistent sbgp version/flags for "${gt}"`);
      }

      let covered = 0;
      for (let i = 0; i < sbgp.sampleCounts.length; i++) {
        const cnt = sbgp.sampleCounts[i]!;
        if (cnt === 0) throw new Error(`progressive mux: zero sample count in sbgp "${gt}"`);
        const idx = sbgp.groupIndices[i]!;
        let mapped = 0;
        if (idx === 0) {
          mapped = 0;
        } else if (idx > SBGP_FRAGMENT_INDEX_BASE) {
          const fg = fragSgpds.get(gt);
          const localIdx = idx - SBGP_FRAGMENT_INDEX_BASE - 1;
          if (!fg || localIdx < 0 || localIdx >= fg.entries.length) {
            throw new Error(
              `progressive mux: sbgp "${gt}" references missing fragment sgpd entry ${idx - SBGP_FRAGMENT_INDEX_BASE}`,
            );
          }
          mapped = st.internEntry(fg.entries[localIdx]!);
        } else if (idx === SBGP_FRAGMENT_INDEX_BASE) {
          throw new Error(`progressive mux: invalid sbgp "${gt}" group description index ${idx}`);
        } else {
          if (idx > st.initEntryCount) {
            throw new Error(
              `progressive mux: sbgp "${gt}" references init sgpd entry ${idx} of ${st.initEntryCount}`,
            );
          }
          mapped = idx;
        }
        st.appendRun(cnt, mapped);
        covered += cnt;
      }
      if (covered > fragSamples) {
        throw new Error(`progressive mux: sbgp "${gt}" covers ${covered} samples, fragment has ${fragSamples}`);
      }
      if (covered < fragSamples) {
        st.appendRun(fragSamples - covered, st.defaultGroupId);
      }
    }

    // Handle fragment-level sgpd v2+ default_group_description_index when traf omits sbgp.
    if (fragSamples > 0) {
      for (const [gt, fg] of fragSgpds) {
        if (seenInFrag.has(gt) || fg.defaultGroupDescriptionIndex === 0) continue;
        seenInFrag.add(gt);
        let st = this.groups.get(gt);
        if (!st) {
          st = new SampleGroupState(gt, fg.version, fg.flags, 0);
          this.groups.set(gt, st);
          this.order.push(st);
        }
        const defIdx = fg.defaultGroupDescriptionIndex;
        let mapped = 0;
        if (defIdx > SBGP_FRAGMENT_INDEX_BASE) {
          const localIdx = defIdx - SBGP_FRAGMENT_INDEX_BASE - 1;
          if (localIdx < 0 || localIdx >= fg.entries.length) {
            throw new Error(
              `progressive mux: sgpd "${gt}" default_group_description_index references missing fragment entry ${defIdx - SBGP_FRAGMENT_INDEX_BASE}`,
            );
          }
          mapped = st.internEntry(fg.entries[localIdx]!);
        } else if (defIdx === SBGP_FRAGMENT_INDEX_BASE) {
          throw new Error(`progressive mux: invalid sgpd "${gt}" default_group_description_index ${defIdx}`);
        } else if (st.initEntryCount > 0 && defIdx <= st.initEntryCount) {
          mapped = defIdx;
        } else if (defIdx >= 1 && defIdx <= fg.entries.length) {
          mapped = st.internEntry(fg.entries[defIdx - 1]!);
        } else {
          throw new Error(
            `progressive mux: sgpd "${gt}" default_group_description_index ${defIdx} out of range`,
          );
        }
        if (!st.hasSbgp) {
          st.hasSbgp = true;
          st.sbgpVersion = 0;
          st.sbgpFlags = 0;
          st.sbgpParam = 0;
          if (priorSamples > 0) st.appendRun(priorSamples, st.defaultGroupId);
        }
        st.appendRun(fragSamples, mapped);
      }

      for (const st of this.order) {
        if (st.hasSbgp && !seenInFrag.has(st.groupingType)) {
          st.appendRun(fragSamples, st.defaultGroupId);
        }
      }
    }
  }

  buildBoxes(): Uint8Array[] {
    const out: Uint8Array[] = [];
    for (const st of this.order) {
      const sgpd = st.buildSgpd();
      if (sgpd) out.push(sgpd);
      const sbgp = st.buildSbgp();
      if (sbgp) out.push(sbgp);
    }
    for (const raw of this.passthroughInitSbgps) out.push(raw);
    return out;
  }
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
  const body = new Uint8Array(8 + counts.length * 8);
  body[0] = 1; // Signed int32 sample_offset (matches AMDL progressive_mux.go CttsBox{Version: 1})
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

function encodeChunkOffsets(offsets: bigint[], delta = 0n, forceCo64 = false): Uint8Array {
  const adjusted = offsets.map((o) => o + delta);
  const use64 = forceCo64 || adjusted.some((o) => o > 0xffffffffn);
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

function resolveTrunCursor(
  moofStart: number,
  mdat: Box,
  hasBaseDataOffset: boolean,
  baseDataOffset: bigint,
  trunDataOffset: number,
): number {
  if (hasBaseDataOffset) {
    const abs = baseDataOffset + BigInt(trunDataOffset);
    if (abs >= BigInt(mdat.dataStart) && abs <= BigInt(mdat.end)) {
      return Number(abs);
    }
  }
  return moofStart + trunDataOffset;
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
  /**
   * Size in bytes of the `free` box immediately after `ilst` (after `moov` if absent).
   * Default: `FASTSTART_FREE_PADDING_BYTES` (16 KiB) when `faststart` is true, `0` when false.
   * Pass `0` to omit the `free` box, or an integer >= 8.
   */
  freePaddingBytes?: number;
  /** Force 64-bit `co64` chunk offsets instead of 32-bit `stco`. Default false. */
  forceCo64?: boolean;
  /** Inspect & repair ALAC packet terminators in-place. Default true. */
  repairAlac?: boolean;
  /** Conceal upstream-damaged ALAC escape frames via bilateral VAR(16)/AR(24). Default true. */
  concealAlacEscape?: boolean;
  /** Embed Hiro/AMDL-compatible `----:com.apple.iTunes:AlacBroken` diagnostic tag on damaged ALAC tracks. Default true. */
  embedAlacBrokenTag?: boolean;
  /** Tool identifier placed in `by=` of `AlacBroken` tag. Default `"amcore-hiro-ts"`. */
  alacBrokenBy?: string;
}

export interface ProgressiveMuxResult {
  data: Uint8Array;
  repairedAlacPackets: number;
  alacRepairReport?: AlacRepairReport;
}

/**
 * Flattens a decrypted init segment + decrypted fMP4 fragments (including multi-moof segments)
 * into a standard progressive M4A (`ftyp -> moov -> mdat`, with 16 KiB of metadata padding),
 * with iTunes metadata (`ilst/covr/©lyr/cnID`), `moov/udta` & `trak/udta` (`ludt`) preservation,
 * fragment `sgpd/sbgp` (`roll`) flattening, ALAC 24/192 `stsd` normalization, and optional ALAC repair.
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
  const forceCo64 = opts.forceCo64 ?? false;
  const freePaddingBytes = opts.freePaddingBytes ?? (faststart ? FASTSTART_FREE_PADDING_BYTES : 0);

  const moovBox = findChild(cleanInit, 0, cleanInit.length, "moov");
  if (!moovBox) throw new Error("progressive mux: init missing moov");
  const mvhdBox = findChild(cleanInit, moovBox.dataStart, moovBox.end, "mvhd");
  const trakBox = findChild(cleanInit, moovBox.dataStart, moovBox.end, "trak");
  const existingMoovUdtaBox = findChild(cleanInit, moovBox.dataStart, moovBox.end, "udta");
  if (!mvhdBox || !trakBox) throw new Error("progressive mux: init missing mvhd/trak");
  const tkhdBox = findChild(cleanInit, trakBox.dataStart, trakBox.end, "tkhd");
  const edtsBox = findChild(cleanInit, trakBox.dataStart, trakBox.end, "edts");
  const mdiaBox = findChild(cleanInit, trakBox.dataStart, trakBox.end, "mdia");
  const trakUdtaBox = findChild(cleanInit, trakBox.dataStart, trakBox.end, "udta");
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

  const sampleGroups = new SampleGroupCollector();
  sampleGroups.initFromStbl(cleanInit, stblBox);

  const alacParams: AlacParams | null = repairAlac ? extractAlacParamsFromInit(cleanInit) : null;
  const alacPacketViews: Uint8Array[] = [];

  const trexDefaults = parseTrexDefaults(cleanInit, moovBox);
  const ftyp = buildFtypBox("M4A ");
  validatePadding(freePaddingBytes);

  const mdatChunks: Uint8Array[] = [];
  let mdatWritten = 0n;
  const sampleSizes: number[] = [];
  const sttsCounts: number[] = [];
  const sttsDeltas: number[] = [];
  let hasCtts = false;
  const cttsCounts: number[] = [];
  const cttsOffsets: number[] = [];
  const chunkRelOffsets: bigint[] = [];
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

      const priorSamples = sampleSizes.length;
      const tfhd = findChild(frag, traf.dataStart, traf.end, "tfhd");
      let hasBaseDataOffset = false;
      let baseDataOffset = 0n;
      let defDur = trexDefaults.defaultDuration;
      let defSize = trexDefaults.defaultSize;
      if (tfhd) {
        const p = tfhd.dataStart;
        const flags = u32be(frag, p) & 0xffffff;
        let q = p + 8;
        if (flags & 0x000001) {
          hasBaseDataOffset = true;
          baseDataOffset = u64be(frag, q);
          q += 8;
        }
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
      let cursor =
        hasBaseDataOffset && baseDataOffset >= BigInt(mdat.dataStart) && baseDataOffset <= BigInt(mdat.end)
          ? Number(baseDataOffset)
          : mdat.dataStart;

      for (const trun of truns) {
        const p = trun.dataStart;
        const flags = u32be(frag, p) & 0xffffff;
        const count = u32be(frag, p + 4);
        let q = p + 8;
        if (flags & 0x000001) {
          cursor = resolveTrunCursor(moof.start, mdat, hasBaseDataOffset, baseDataOffset, i32be(frag, q));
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

      sampleGroups.collectFragmentTraf(frag, traf, priorSamples, fragSampleCount);

      if (fragSampleCount > 0) {
        chunkRelOffsets.push(mdatWritten);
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
    const pkg = extractAlacPackageInfo(cleanInit);
    alacRepairReport =
      alacPacketViews.length > 0
        ? repairAlacPacketsInPlace(alacPacketViews, alacParams, {
            concealEscape: concealAlacEscape,
            packageInfo: pkg,
          })
        : createEmptyAlacRepairReport(
            alacParams.maxSamplesPerFrame,
            alacParams.sampleSize,
            alacParams.sampleRate,
            pkg,
          );
    repairedAlacPackets = alacRepairReport.patchedPackets;
  }

  const mdatHeaderSize = boxHeaderSizeForPayload(mdatWritten);
  const mdatBox = writeBoxParts("mdat", mdatChunks);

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
      const resolved = validateAndResolveEditList(
        parsedElst,
        totalDuration,
        inMovieTimescale,
        mdhd.timescale,
        true,
      );
      if (resolved) {
        movieTimescale = resolved.movieTimescale;
        movieDuration = resolved.movieDuration;
        outEdts = resolved.outEdts;
      }
    }
  }

  mvhd.timescale = movieTimescale;
  mvhd.duration = movieDuration;
  normalizeMvhdHeader(mvhd);
  if (mvhd.nextTrackId <= tkhd.trackId) mvhd.nextTrackId = tkhd.trackId + 1;
  tkhd.duration = movieDuration;
  normalizeTkhdHeader(tkhd, true);
  mdhd.duration = totalDuration;

  const groupBoxes = sampleGroups.buildBoxes();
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
  const trakUdtaRaw = trakUdtaBox ? cleanInit.slice(trakUdtaBox.start, trakUdtaBox.end) : null;
  const existingMoovUdta = existingMoovUdtaBox
    ? cleanInit.slice(existingMoovUdtaBox.start, existingMoovUdtaBox.end)
    : undefined;
  let effectiveTags = tags;
  if ((opts.embedAlacBrokenTag ?? true) && alacRepairReport) {
    const brokenTag = formatAlacBrokenTag(alacRepairReport, {
      by: opts.alacBrokenBy ?? "amcore-hiro-ts",
    });
    if (brokenTag) {
      effectiveTags = {
        ...tags,
        custom: { ...(tags.custom ?? {}), [MP4_ALAC_BROKEN_KEY]: brokenTag },
      };
    }
  }
  const udta = buildUdtaMetaBox(effectiveTags, existingMoovUdta);

  const buildMoov = (mdatDataOffset: bigint): Uint8Array => {
    const stbl = writeBox(
      "stbl",
      concat(
        stsd,
        stts,
        ...(ctts ? [ctts] : []),
        stsc,
        stsz,
        encodeChunkOffsets(chunkRelOffsets, mdatDataOffset, forceCo64),
        ...groupBoxes,
      ),
    );
    const minf = writeBox("minf", concat(smhd, dinf, stbl));
    const mdia = writeBox("mdia", concat(encodeMdhd(mdhd), hdlrRaw, minf));
    const trak = writeBox(
      "trak",
      concat(encodeTkhd(tkhd), ...(outEdts ? [outEdts] : []), mdia, ...(trakUdtaRaw ? [trakUdtaRaw] : [])),
    );
    return writeBox("moov", concat(encodeMvhd(mvhd), trak, udta));
  };

  return {
    data: assembleProgressive(ftyp, buildMoov, mdatBox, mdatHeaderSize, faststart, freePaddingBytes),
    repairedAlacPackets,
    alacRepairReport,
  };
}

export interface ProgressiveSubtitleCue {
  startMs: number;
  endMs: number;
  text: string;
}

export interface ProgressiveSubtitleTrackInput {
  cues: readonly ProgressiveSubtitleCue[];
  language?: string;
  name?: string;
  trackId?: number;
}

export interface ProgressiveTrackInput {
  cleanInit: Uint8Array;
  decryptedFragments: Uint8Array[];
  /** Explicit track ID (defaults to 1-based index). */
  trackId?: number;
}

export interface ProgressiveMP4MuxOptions extends ProgressiveMuxOptions {
  /** Interleave chunks across tracks by presentation/decode timestamp (Go #30). Default true. */
  interleave?: boolean;
  /** Optional 3GPP `tx3g` timed-text subtitle tracks to mux alongside audio/video (Go #57). */
  subtitleTracks?: readonly ProgressiveSubtitleTrackInput[];
}

/**
 * Extracts the first `traf/tfdt` decode timestamp in milliseconds from an fMP4 fragment.
 * Used as `mediaOriginMs` for RFC 8216 `X-TIMESTAMP-MAP` WebVTT rebasing.
 */
export function extractFragmentOriginMs(fragment: Uint8Array, timescale: number): number | null {
  if (!(timescale > 0)) return null;
  const moof = findChild(fragment, 0, fragment.byteLength, "moof");
  if (!moof) return null;
  const traf = findChild(fragment, moof.dataStart, moof.end, "traf");
  if (!traf) return null;
  const tfdt = findChild(fragment, traf.dataStart, traf.end, "tfdt");
  if (!tfdt || tfdt.end - tfdt.dataStart < 8) return null;
  const version = fragment[tfdt.dataStart]!;
  const ticks =
    version === 1 && tfdt.end - tfdt.dataStart >= 12
      ? u64be(fragment, tfdt.dataStart + 4)
      : BigInt(u32be(fragment, tfdt.dataStart + 4));
  return Math.round((Number(ticks) * 1000) / timescale);
}

function packIso639Lang(lang?: string): number {
  const clean = (lang ?? "und").trim().toLowerCase().split("-")[0] ?? "und";
  const iso3Map: Record<string, string> = {
    en: "eng",
    zh: "zho",
    ja: "jpn",
    ko: "kor",
    es: "spa",
    fr: "fra",
    de: "deu",
    it: "ita",
    pt: "por",
    ru: "rus",
    ar: "ara",
  };
  const code = (clean.length === 3 ? clean : iso3Map[clean] ?? "und").slice(0, 3);
  const c0 = Math.max(0, Math.min(31, code.charCodeAt(0) - 0x60));
  const c1 = Math.max(0, Math.min(31, code.charCodeAt(1) - 0x60));
  const c2 = Math.max(0, Math.min(31, code.charCodeAt(2) - 0x60));
  return (c0 << 10) | (c1 << 5) | c2;
}

function buildTx3gStsdBox(): Uint8Array {
  // Minimal 3GPP tx3g sample entry with Serif font table (ftab).
  const ftab = writeBox(
    "ftab",
    concat(new Uint8Array([0, 1, 0, 1, 5]), utf8("Serif")),
  );
  const entryFixed = new Uint8Array(38);
  putU16be(entryFixed, 6, 1); // data_reference_index
  entryFixed[12] = 0x01; // horizontal justification (center)
  entryFixed[13] = 0xff; // vertical justification (bottom)
  putU16be(entryFixed, 30, 1); // font_id
  entryFixed[33] = 18; // font_size
  entryFixed[34] = 0xff; // white RGBA
  entryFixed[35] = 0xff;
  entryFixed[36] = 0xff;
  entryFixed[37] = 0xff;
  const tx3g = writeBox("tx3g", concat(entryFixed, ftab));
  const prefix = new Uint8Array(8);
  putU32be(prefix, 4, 1);
  return writeBox("stsd", concat(prefix, tx3g));
}

function encodeTx3gSample(text: string): Uint8Array {
  const raw = utf8(text);
  const len = Math.min(0xffff, raw.byteLength);
  const out = new Uint8Array(2 + len);
  putU16be(out, 0, len);
  out.set(raw.subarray(0, len), 2);
  return out;
}

/**
 * Pure-TS multi-track progressive MP4 defragmenter (supports time-interleaved video + audio
 * Music Videos with `vmhd`/`smhd`, optional `tx3g` subtitle tracks, `stss` sync samples,
 * `ctts`, `elst`, sample groups, faststart, and iTunes tags).
 */
export function muxProgressiveMP4(
  tracks: ProgressiveTrackInput[],
  tags?: MP4TrackTags,
  opts: ProgressiveMP4MuxOptions = {},
): ProgressiveMuxResult {
  if (tracks.length === 0) throw new Error("progressive mp4 mux: at least one track is required");
  const faststart = opts.faststart ?? true;
  const repairAlac = opts.repairAlac ?? true;
  const concealAlacEscape = opts.concealAlacEscape ?? true;
  const forceCo64 = opts.forceCo64 ?? false;
  const interleave = opts.interleave ?? true;
  const freePaddingBytes = opts.freePaddingBytes ?? (faststart ? FASTSTART_FREE_PADDING_BYTES : 0);

  const firstMoov = findChild(tracks[0]!.cleanInit, 0, tracks[0]!.cleanInit.byteLength, "moov");
  const firstMvhd = firstMoov ? findChild(tracks[0]!.cleanInit, firstMoov.dataStart, firstMoov.end, "mvhd") : null;
  if (!firstMoov || !firstMvhd) throw new Error("progressive mp4 mux: first track missing moov/mvhd");
  const existingMoovUdtaBox = findChild(tracks[0]!.cleanInit, firstMoov.dataStart, firstMoov.end, "udta");
  const mvhd = parseMvhd(tracks[0]!.cleanInit, firstMvhd);
  const movieTimescale = mvhd.timescale || 1000;

  const ftyp = buildFtypBox("mp42");
  validatePadding(freePaddingBytes);

  interface ScheduledChunk {
    decodeTimeSec: number;
    trackIdx: number;
    chunkIdx: number;
    parts: Uint8Array[];
    byteLength: number;
  }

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
    chunkRelOffsets: bigint[];
    outEdts: Uint8Array | null;
    trakUdtaRaw: Uint8Array | null;
    groupBoxes: Uint8Array[];
  }

  const scheduledChunks: ScheduledChunk[] = [];
  const builtTracks: BuiltTrack[] = [];
  let maxMovieDur = 0n;
  let repairedAlacPackets = 0;
  let alacRepairReport: AlacRepairReport | undefined;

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
    const trakUdtaBox = findChild(cleanInit, trakBox.dataStart, trakBox.end, "udta");
    if (!tkhdBox || !mdiaBox) throw new Error(`progressive mp4 mux: track ${tIdx + 1} missing tkhd/mdia`);
    const mdhdBox = findChild(cleanInit, mdiaBox.dataStart, mdiaBox.end, "mdhd");
    const hdlrBox = findChild(cleanInit, mdiaBox.dataStart, mdiaBox.end, "hdlr");
    const minfBox = findChild(cleanInit, mdiaBox.dataStart, mdiaBox.end, "minf");
    if (!mdhdBox || !hdlrBox || !minfBox) throw new Error(`progressive mp4 mux: track ${tIdx + 1} missing mdhd/hdlr/minf`);
    const stblBox = findChild(cleanInit, minfBox.dataStart, minfBox.end, "stbl");
    const stsdBox = stblBox ? findChild(cleanInit, stblBox.dataStart, stblBox.end, "stsd") : null;
    if (!stblBox || !stsdBox) throw new Error(`progressive mp4 mux: track ${tIdx + 1} missing stbl/stsd`);

    const sampleGroups = new SampleGroupCollector();
    sampleGroups.initFromStbl(cleanInit, stblBox);

    const handlerType =
      hdlrBox.end - hdlrBox.dataStart >= 12
        ? td.decode(cleanInit.subarray(hdlrBox.dataStart + 8, hdlrBox.dataStart + 12))
        : "soun";
    const isVideo = handlerType === "vide";
    const isAudio = handlerType === "soun";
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
    const mdhdParsedForTiming = parseMdhd(cleanInit, mdhdBox);
    const trackTimescale = mdhdParsedForTiming.timescale || 1000;

    const sampleSizes: number[] = [];
    const sttsCounts: number[] = [];
    const sttsDeltas: number[] = [];
    let hasCtts = false;
    const cttsCounts: number[] = [];
    const cttsOffsets: number[] = [];
    const syncSamples: number[] = [];
    const chunkRelOffsets: bigint[] = [];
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

        const priorSamples = sampleSizes.length;
        const tfhd = findChild(frag, traf.dataStart, traf.end, "tfhd");
        let hasBaseDataOffset = false;
        let baseDataOffset = 0n;
        let defDur = trexDefaults.defaultDuration;
        let defSize = trexDefaults.defaultSize;
        let defFlags = trexDefaults.defaultFlags;
        if (tfhd) {
          const p = tfhd.dataStart;
          const flags = u32be(frag, p) & 0xffffff;
          let q = p + 8;
          if (flags & 0x000001) {
            hasBaseDataOffset = true;
            baseDataOffset = u64be(frag, q);
            q += 8;
          }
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

        const chunkStartSec = Number(totalDuration) / trackTimescale;
        let fragSampleCount = 0;
        let fragDataBytes = 0;
        const fragPayloadParts: Uint8Array[] = [];
        let cursor =
          hasBaseDataOffset && baseDataOffset >= BigInt(mdat.dataStart) && baseDataOffset <= BigInt(mdat.end)
            ? Number(baseDataOffset)
            : mdat.dataStart;

        for (const trun of truns) {
          const p = trun.dataStart;
          const flags = u32be(frag, p) & 0xffffff;
          const count = u32be(frag, p + 4);
          let q = p + 8;
          if (flags & 0x000001) {
            cursor = resolveTrunCursor(moof.start, mdat, hasBaseDataOffset, baseDataOffset, i32be(frag, q));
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

        sampleGroups.collectFragmentTraf(frag, traf, priorSamples, fragSampleCount);

        if (fragSampleCount > 0) {
          const chunkIdx = chunkSampleCounts.length;
          chunkRelOffsets.push(0n);
          chunkSampleCounts.push(fragSampleCount);
          scheduledChunks.push({
            decodeTimeSec: chunkStartSec,
            trackIdx: tIdx,
            chunkIdx,
            parts: fragPayloadParts,
            byteLength: fragDataBytes,
          });
        }
      }
    }

    if (sampleSizes.length === 0) {
      throw new Error(`progressive mp4 mux: track ${tIdx + 1} has no samples`);
    }

    if (alacParams) {
      const pkg = extractAlacPackageInfo(cleanInit);
      const rep = repairAlacPacketsInPlace(alacPacketViews, alacParams, {
        concealEscape: concealAlacEscape,
        packageInfo: pkg,
      });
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
        const trackMvhd = findChild(cleanInit, moovBox.dataStart, moovBox.end, "mvhd");
        const inTs = trackMvhd ? parseMvhd(cleanInit, trackMvhd).timescale || mdhd.timescale : movieTimescale;
        const resolved = validateAndResolveEditList(parsedElst, totalDuration, inTs, mdhd.timescale, false);
        if (resolved) {
          trackMovieDur = mulDivRound(resolved.movieDuration, BigInt(movieTimescale), BigInt(resolved.movieTimescale));
          // Re-scale elst entries to shared movieTimescale if needed.
          if (resolved.movieTimescale !== movieTimescale) {
            const rescaled = parsedElst.entries.map((entry) => {
              let segDur = entry.segmentDuration;
              if (entry.mediaTime >= 0n && segDur === 0n) {
                segDur = mulDivRound(totalDuration - entry.mediaTime, BigInt(movieTimescale), BigInt(mdhd.timescale));
              } else {
                segDur = mulDivRound(segDur, BigInt(movieTimescale), BigInt(inTs));
              }
              return { ...entry, segmentDuration: segDur };
            });
            trackMovieDur = rescaled.reduce((acc, e) => acc + e.segmentDuration, 0n);
            outEdts = encodeEdts(parsedElst.flags, rescaled);
          } else {
            outEdts = resolved.outEdts;
          }
        }
      }
    }
    tkhd.duration = trackMovieDur;
    normalizeTkhdHeader(tkhd, isAudio);
    if (trackMovieDur > maxMovieDur) maxMovieDur = trackMovieDur;

    const groupBoxes = sampleGroups.buildBoxes();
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
      chunkRelOffsets,
      outEdts,
      trakUdtaRaw: trakUdtaBox ? cleanInit.slice(trakUdtaBox.start, trakUdtaBox.end) : null,
      groupBoxes,
    });
  }

  // Optional 3GPP tx3g subtitle tracks (Go #57).
  for (const subInput of opts.subtitleTracks ?? []) {
    const cleanCues = subInput.cues
      .filter((c) => c.text.trim() !== "" && c.endMs > c.startMs)
      .sort((a, b) => a.startMs - b.startMs);
    if (cleanCues.length === 0) continue;

    const subTrackIdx = builtTracks.length;
    const subTrackId = subInput.trackId ?? Math.max(0, ...builtTracks.map((t) => t.tkhd.trackId)) + 1;
    const subTimescale = 1000;
    const subSampleSizes: number[] = [];
    const subSttsCounts: number[] = [];
    const subSttsDeltas: number[] = [];
    const subChunkRelOffsets: bigint[] = [];
    const subChunkSampleCounts: number[] = [];
    const appendSubStts = (delta: number) => {
      const n = subSttsDeltas.length;
      if (n > 0 && subSttsDeltas[n - 1] === delta) subSttsCounts[n - 1]! += 1;
      else {
        subSttsCounts.push(1);
        subSttsDeltas.push(delta);
      }
    };

    // Flatten potentially overlapping cues into monotonic non-overlapping intervals,
    // merging concurrently active lines with "\n" so simultaneous dialogue is never dropped.
    const boundsSet = new Set<number>([0]);
    const normCues = cleanCues.map((c) => {
      const s = Math.max(0, Math.trunc(c.startMs));
      const e = Math.max(s + 1, Math.trunc(c.endMs));
      boundsSet.add(s);
      boundsSet.add(e);
      return { startMs: s, endMs: e, text: c.text };
    });
    const bounds = [...boundsSet].sort((a, b) => a - b);
    let cursorMs = 0;
    for (let bi = 0; bi + 1 < bounds.length; bi++) {
      const segStart = bounds[bi]!;
      const segEnd = bounds[bi + 1]!;
      if (segEnd <= segStart) continue;
      const activeTexts: string[] = [];
      for (const cue of normCues) {
        if (cue.startMs <= segStart && cue.endMs >= segEnd) {
          if (!activeTexts.includes(cue.text)) activeTexts.push(cue.text);
        }
      }
      const sample = encodeTx3gSample(activeTexts.join("\n"));
      const cIdx = subChunkSampleCounts.length;
      subChunkRelOffsets.push(0n);
      subChunkSampleCounts.push(1);
      subSampleSizes.push(sample.byteLength);
      appendSubStts(segEnd - segStart);
      scheduledChunks.push({
        decodeTimeSec: segStart / subTimescale,
        trackIdx: subTrackIdx,
        chunkIdx: cIdx,
        parts: [sample],
        byteLength: sample.byteLength,
      });
      cursorMs = segEnd;
    }

    const subMovieDur = mulDivRound(BigInt(cursorMs), BigInt(movieTimescale), BigInt(subTimescale));
    if (subMovieDur > maxMovieDur) maxMovieDur = subMovieDur;
    const tkhdTail = new Uint8Array(60);
    // Identity matrix (0x00010000 at diagonal entries 0, 4, 0x40000000 at 8).
    putU32be(tkhdTail, 16, 0x00010000);
    putU32be(tkhdTail, 32, 0x00010000);
    putU32be(tkhdTail, 48, 0x40000000);
    const subTkhd: TkhdInfo = {
      flags: 0x000003,
      creationTime: mvhd.creationTime,
      modificationTime: mvhd.modificationTime,
      trackId: subTrackId,
      duration: subMovieDur,
      tail: tkhdTail,
    };
    const subMdhd: MdhdInfo = {
      flags: 0,
      creationTime: mvhd.creationTime,
      modificationTime: mvhd.modificationTime,
      timescale: subTimescale,
      duration: BigInt(cursorMs),
      lang: packIso639Lang(subInput.language),
    };
    const hdlrName = utf8((subInput.name || "SubtitleHandler") + "\0");
    const hdlrBody = new Uint8Array(24 + hdlrName.byteLength);
    hdlrBody.set(utf8("sbtl"), 8);
    hdlrBody.set(hdlrName, 24);
    const dinf = writeBox(
      "dinf",
      writeBox(
        "dref",
        concat(new Uint8Array([0, 0, 0, 0, 0, 0, 0, 1]), writeBox("url ", new Uint8Array([0, 0, 0, 1]))),
      ),
    );
    builtTracks.push({
      tkhd: subTkhd,
      mdhd: subMdhd,
      hdlrRaw: writeBox("hdlr", hdlrBody),
      mediaHeaderBox: writeBox("nmhd", new Uint8Array(4)),
      dinf,
      stsd: buildTx3gStsdBox(),
      stts: encodeStts(subSttsCounts, subSttsDeltas),
      ctts: null,
      stss: null,
      stsc: encodeStsc(subChunkSampleCounts),
      stsz: encodeStsz(subSampleSizes),
      chunkRelOffsets: subChunkRelOffsets,
      outEdts: null,
      trakUdtaRaw: null,
      groupBoxes: [],
    });
  }

  // Interleave chunks across tracks by presentation/decode timestamp (Go #30).
  if (interleave && builtTracks.length > 1) {
    scheduledChunks.sort((a, b) => {
      if (a.decodeTimeSec !== b.decodeTimeSec) return a.decodeTimeSec - b.decodeTimeSec;
      if (a.trackIdx !== b.trackIdx) return a.trackIdx - b.trackIdx;
      return a.chunkIdx - b.chunkIdx;
    });
  }
  const mdatChunks: Uint8Array[] = [];
  let mdatWritten = 0n;
  for (const ch of scheduledChunks) {
    builtTracks[ch.trackIdx]!.chunkRelOffsets[ch.chunkIdx] = mdatWritten;
    for (const part of ch.parts) mdatChunks.push(part);
    mdatWritten += BigInt(ch.byteLength);
  }

  mvhd.timescale = movieTimescale;
  mvhd.duration = maxMovieDur;
  normalizeMvhdHeader(mvhd);
  mvhd.nextTrackId = Math.max(...builtTracks.map((t) => t.tkhd.trackId)) + 1;

  const mdatHeaderSize = boxHeaderSizeForPayload(mdatWritten);
  const mdatBox = writeBoxParts("mdat", mdatChunks);
  const existingMoovUdta = existingMoovUdtaBox
    ? tracks[0]!.cleanInit.slice(existingMoovUdtaBox.start, existingMoovUdtaBox.end)
    : undefined;
  let effectiveTags = tags;
  if (effectiveTags && (opts.embedAlacBrokenTag ?? true) && alacRepairReport) {
    const brokenTag = formatAlacBrokenTag(alacRepairReport, {
      by: opts.alacBrokenBy ?? "amcore-hiro-ts",
    });
    if (brokenTag) {
      effectiveTags = {
        ...effectiveTags,
        custom: { ...(effectiveTags.custom ?? {}), [MP4_ALAC_BROKEN_KEY]: brokenTag },
      };
    }
  }
  const udta = effectiveTags ? buildUdtaMetaBox(effectiveTags, existingMoovUdta) : compactUdta(existingMoovUdta);

  const buildMoov = (mdatDataOffset: bigint): Uint8Array => {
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
          encodeChunkOffsets(bt.chunkRelOffsets, mdatDataOffset, forceCo64),
          ...bt.groupBoxes,
        ),
      );
      const minf = writeBox("minf", concat(bt.mediaHeaderBox, bt.dinf, stbl));
      const mdia = writeBox("mdia", concat(encodeMdhd(bt.mdhd), bt.hdlrRaw, minf));
      return writeBox(
        "trak",
        concat(encodeTkhd(bt.tkhd), ...(bt.outEdts ? [bt.outEdts] : []), mdia, ...(bt.trakUdtaRaw ? [bt.trakUdtaRaw] : [])),
      );
    });
    return writeBox("moov", concat(encodeMvhd(mvhd), ...traks, ...(udta ? [udta] : [])));
  };

  return {
    data: assembleProgressive(ftyp, buildMoov, mdatBox, mdatHeaderSize, faststart, freePaddingBytes),
    repairedAlacPackets,
    alacRepairReport,
  };
}
