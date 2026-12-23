// Pure-TS on-demand Classic MP4/M4V random-access reader, streaming decryptor,
// and Classic-to-fMP4 segmenter (ported from amcore-hiro-go/classic/stream_reader.go + fmp4.go).
// Reads only top-level box headers + moov via Range requests, decrypts samples on demand,
// and emits MSE-compatible fMP4 init + moof/mdat segments without buffering whole files.

import { aesCbcDecrypt } from "../crypto/aes.js";
import type { HttpClient } from "../net/http.js";
import { concat, putU32be, putU64be, u16be, u32be, u64be, utf8 } from "../util/bytes.js";
import { CoreError } from "../util/errors.js";
import { eachBox, findChild, writeBox, type Box } from "./box.js";
import { iterRawBoxes, patchClassicCodecBoxes, type ClassicKeyMaterial } from "./classic.js";

const BLOCK = 16;
const CLASSIC_VIDEO_OFFSET = 16;
const CLASSIC_VIDEO_STRIDE = 512;
const CLASSIC_VIDEO_CHUNK = 32;

const HANDLER_TO_TRACK_NAME: Record<string, string> = {
  soun: "audio",
  vide: "video",
  clcp: "subtitle",
};

/** Allocates an independent Uint8Array copy (safe even when input is a Node.js Buffer). */
function copyBytes(u: Uint8Array, start = 0, end = u.byteLength): Uint8Array {
  const sub = u.subarray(start, end);
  const out = new Uint8Array(sub.byteLength);
  out.set(sub);
  return out;
}

export interface ClassicRandomAccessSource {
  readonly size: number;
  readRange(offset: number, length: number): Promise<Uint8Array>;
}

/** In-memory random-access source backed by a Uint8Array (useful for tests & Blob slices). */
export class MemoryRangeSource implements ClassicRandomAccessSource {
  readonly size: number;
  private readonly buf: Uint8Array;

  constructor(buf: Uint8Array) {
    this.buf = buf;
    this.size = buf.byteLength;
  }

  async readRange(offset: number, length: number): Promise<Uint8Array> {
    if (offset < 0 || length < 0 || offset + length > this.size) {
      throw new CoreError("unavailable", "mp4.classicStream", `range [${offset}, ${offset + length}) out of bounds (${this.size})`);
    }
    return copyBytes(this.buf, offset, offset + length);
  }
}

/** HTTP Range-backed random-access source over any `HttpClient` (browser direct fetch or Wisp/Node). */
export class HttpRangeSource implements ClassicRandomAccessSource {
  readonly size: number;
  private readonly http: HttpClient;
  private readonly url: string;
  private readonly headers: Record<string, string>;
  private readonly signal?: AbortSignal;

  private constructor(
    http: HttpClient,
    url: string,
    size: number,
    headers: Record<string, string>,
    signal?: AbortSignal,
  ) {
    this.http = http;
    this.url = url;
    this.size = size;
    this.headers = headers;
    this.signal = signal;
  }

  static async open(
    http: HttpClient,
    url: string,
    opts: { headers?: Record<string, string>; size?: number; signal?: AbortSignal } = {},
  ): Promise<HttpRangeSource> {
    const headers = { ...(opts.headers ?? {}) };
    if (opts.size && opts.size > 0) {
      return new HttpRangeSource(http, url, opts.size, headers, opts.signal);
    }
    const probe = await http.do({
      method: "GET",
      url,
      headers: { ...headers, Range: "bytes=0-0" },
      signal: opts.signal,
    });
    if (probe.status !== 206 && probe.status !== 200) {
      throw new CoreError("network", "mp4.classicStream", `HTTP ${probe.status} probing Classic asset size`);
    }
    let total = 0;
    const contentRange = probe.headers.get("content-range")?.[0] ?? "";
    const contentLen = probe.headers.get("content-length")?.[0] ?? "";
    if (contentRange) {
      const m = /\/(\d+)$/.exec(contentRange);
      if (m) total = Number(m[1]);
    }
    if (!total && contentLen && probe.status === 200) {
      total = Number(contentLen);
    }
    if (!(total > 0)) {
      throw new CoreError("network", "mp4.classicStream", "unable to determine Classic asset total size");
    }
    return new HttpRangeSource(http, url, total, headers, opts.signal);
  }

  async readRange(offset: number, length: number): Promise<Uint8Array> {
    if (length === 0) return new Uint8Array(0);
    if (offset < 0 || offset + length > this.size) {
      throw new CoreError("unavailable", "mp4.classicStream", `HTTP range [${offset}, ${offset + length}) exceeds size ${this.size}`);
    }
    const end = offset + length - 1;
    const resp = await this.http.do({
      method: "GET",
      url: this.url,
      headers: { ...this.headers, Range: `bytes=${offset}-${end}` },
      signal: this.signal,
    });
    if (resp.status !== 206 && resp.status !== 200) {
      throw new CoreError("network", "mp4.classicStream", `HTTP ${resp.status} reading range bytes=${offset}-${end}`);
    }
    if (resp.status === 200 && resp.body.byteLength >= offset + length) {
      return resp.body.slice(offset, offset + length);
    }
    if (resp.body.byteLength < length) {
      throw new CoreError("network", "mp4.classicStream", `short HTTP range read (${resp.body.byteLength} < ${length})`);
    }
    return resp.body.subarray(0, length);
  }
}

export interface ClassicStreamSample {
  index: number;
  offset: number;
  size: number;
  duration: number;
  decodeTime: bigint;
  compositionOffset: number;
  isSync: boolean;
  encrypted: boolean;
  /** 1-based `stsd` sample_description_index from `stsc`. */
  descIndex: number;
}

export interface ClassicStreamTrack {
  trackId: number;
  handler: string;
  trackName: string;
  codec: string;
  timescale: number;
  duration: bigint;
  samples: ClassicStreamSample[];
  /** Raw trak box bytes inside the patched clean moov (with sinf -> free & plaintext codec). */
  cleanTrakBox: Uint8Array;
}

function decryptOneSample(data: Uint8Array, isVideo: boolean, key: Uint8Array, iv: Uint8Array): Uint8Array {
  const out = data.slice();
  if (!isVideo) {
    const nblk = Math.floor(out.byteLength / BLOCK) * BLOCK;
    if (nblk > 0) {
      out.set(aesCbcDecrypt(key, iv, out.subarray(0, nblk)), 0);
    }
    return out;
  }
  const chunks: Array<[number, number]> = [];
  let pos = CLASSIC_VIDEO_OFFSET;
  while (pos < out.byteLength) {
    const nblk = Math.floor(Math.min(CLASSIC_VIDEO_CHUNK, out.byteLength - pos) / BLOCK) * BLOCK;
    if (nblk > 0) chunks.push([pos, nblk]);
    pos += CLASSIC_VIDEO_STRIDE;
  }
  if (chunks.length === 0) return out;
  const ct = new Uint8Array(chunks.reduce((n, [, len]) => n + len, 0));
  let cOff = 0;
  for (const [p, n] of chunks) {
    ct.set(out.subarray(p, p + n), cOff);
    cOff += n;
  }
  const pt = aesCbcDecrypt(key, iv, ct);
  let cur = 0;
  for (const [p, n] of chunks) {
    out.set(pt.subarray(cur, cur + n), p);
    cur += n;
  }
  return out;
}

function normalizeMaterial(m?: ClassicKeyMaterial): { key: Uint8Array; iv: Uint8Array } | null {
  if (!m) return null;
  if (Array.isArray(m)) return { key: m[0], iv: m[1] };
  return { key: m.key, iv: m.iv };
}

function expandStts(buf: Uint8Array, stts: Box | null, sampleCount: number): number[] {
  const out = new Array<number>(sampleCount).fill(0);
  if (!stts || stts.end - stts.dataStart < 8) return out;
  const entryCount = u32be(buf, stts.dataStart + 4);
  let idx = 0;
  let off = stts.dataStart + 8;
  for (let i = 0; i < entryCount && off + 8 <= stts.end && idx < sampleCount; i++) {
    const cnt = u32be(buf, off);
    const delta = u32be(buf, off + 4);
    off += 8;
    for (let k = 0; k < cnt && idx < sampleCount; k++) out[idx++] = delta;
  }
  return out;
}

function expandCtts(buf: Uint8Array, ctts: Box | null, sampleCount: number): number[] {
  const out = new Array<number>(sampleCount).fill(0);
  if (!ctts || ctts.end - ctts.dataStart < 8) return out;
  const ver = buf[ctts.dataStart]!;
  const entryCount = u32be(buf, ctts.dataStart + 4);
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let idx = 0;
  let off = ctts.dataStart + 8;
  for (let i = 0; i < entryCount && off + 8 <= ctts.end && idx < sampleCount; i++) {
    const cnt = u32be(buf, off);
    const cto = ver === 1 ? dv.getInt32(off + 4, false) : u32be(buf, off + 4);
    off += 8;
    for (let k = 0; k < cnt && idx < sampleCount; k++) out[idx++] = cto;
  }
  return out;
}

function parseStssSet(buf: Uint8Array, stss: Box | null): Set<number> | null {
  if (!stss || stss.end - stss.dataStart < 8) return null;
  const cnt = u32be(buf, stss.dataStart + 4);
  const set = new Set<number>();
  let off = stss.dataStart + 8;
  for (let i = 0; i < cnt && off + 4 <= stss.end; i++) {
    set.add(u32be(buf, off));
    off += 4;
  }
  return set;
}

function buildEmptyStbl(stsdBox: Uint8Array): Uint8Array {
  const empty4 = new Uint8Array(8);
  const emptyStsz = new Uint8Array(12);
  return writeBox(
    "stbl",
    concat(
      stsdBox,
      writeBox("stts", empty4),
      writeBox("stsc", empty4),
      writeBox("stsz", emptyStsz),
      writeBox("stco", empty4),
    ),
  );
}

function stripStblSamples(cleanTrak: Uint8Array): Uint8Array {
  const trak = findChild(cleanTrak, 0, cleanTrak.byteLength, "trak");
  if (!trak) return cleanTrak;
  const parts: Uint8Array[] = [];
  eachBox(cleanTrak, trak.dataStart, trak.end, (child) => {
    if (child.type !== "mdia") {
      parts.push(cleanTrak.slice(child.start, child.end));
      return;
    }
    const mdiaParts: Uint8Array[] = [];
    eachBox(cleanTrak, child.dataStart, child.end, (mc) => {
      if (mc.type !== "minf") {
        mdiaParts.push(cleanTrak.slice(mc.start, mc.end));
        return;
      }
      const minfParts: Uint8Array[] = [];
      eachBox(cleanTrak, mc.dataStart, mc.end, (mfc) => {
        if (mfc.type !== "stbl") {
          minfParts.push(cleanTrak.slice(mfc.start, mfc.end));
          return;
        }
        const stsd = findChild(cleanTrak, mfc.dataStart, mfc.end, "stsd");
        if (!stsd) throw new CoreError("unavailable", "mp4.classicStream", "Classic track missing stsd");
        minfParts.push(buildEmptyStbl(cleanTrak.slice(stsd.start, stsd.end)));
      });
      mdiaParts.push(writeBox("minf", concat(...minfParts)));
    });
    parts.push(writeBox("mdia", concat(...mdiaParts)));
  });
  return writeBox("trak", concat(...parts));
}

export class ClassicStreamReader {
  readonly source: ClassicRandomAccessSource;
  readonly tracks: readonly ClassicStreamTrack[];
  private readonly keysByTrack: Record<string, { key: Uint8Array; iv: Uint8Array }>;
  private readonly cleanMoov: Uint8Array;
  private readonly moovOffset: number;
  private readonly moovSize: number;

  constructor(
    source: ClassicRandomAccessSource,
    tracks: ClassicStreamTrack[],
    keysByTrack: Record<string, { key: Uint8Array; iv: Uint8Array }>,
    cleanMoov: Uint8Array,
    moovOffset: number,
    moovSize: number,
  ) {
    this.source = source;
    this.tracks = tracks;
    this.keysByTrack = keysByTrack;
    this.cleanMoov = cleanMoov;
    this.moovOffset = moovOffset;
    this.moovSize = moovSize;
  }

  trackByHandler(handler: string): ClassicStreamTrack | undefined {
    return this.tracks.find((t) => t.handler === handler);
  }

  /** Fetches and decrypts a single sample on demand (minimal Range read). */
  async readDecryptedSample(handler: string, sampleIndex: number): Promise<Uint8Array> {
    const track = this.trackByHandler(handler);
    if (!track) throw new CoreError("unavailable", "mp4.classicStream", `no Classic track with handler "${handler}"`);
    const sample = track.samples[sampleIndex];
    if (!sample) throw new CoreError("unavailable", "mp4.classicStream", `sample ${sampleIndex} out of range`);
    const raw = await this.source.readRange(sample.offset, sample.size);
    const km = this.keysByTrack[track.trackName];
    if (!sample.encrypted || !km) return raw;
    return decryptOneSample(raw, handler === "vide", km.key, km.iv);
  }

  /**
   * Builds a clean MSE-ready fMP4 init segment (`ftyp` + `moov` with `mvex/trex` and empty `stbl`)
   * for one track (or all tracks when `handler` is omitted).
   */
  buildInitSegment(handler?: string): Uint8Array {
    const selected = handler ? this.tracks.filter((t) => t.handler === handler) : [...this.tracks];
    if (selected.length === 0) {
      throw new CoreError("unavailable", "mp4.classicStream", `no tracks matching handler "${handler ?? "*"}"`);
    }
    const moovBox = findChild(this.cleanMoov, 0, this.cleanMoov.byteLength, "moov")!;
    const mvhd = findChild(this.cleanMoov, moovBox.dataStart, moovBox.end, "mvhd")!;
    const traks = selected.map((t) => stripStblSamples(t.cleanTrakBox));
    const trexBoxes = selected.map((t) => {
      const body = new Uint8Array(24);
      putU32be(body, 4, t.trackId);
      putU32be(body, 8, 1); // default_sample_description_index
      return writeBox("trex", body);
    });
    const mvex = writeBox("mvex", concat(...trexBoxes));
    const ftyp = writeBox("ftyp", concat(utf8("iso5"), new Uint8Array(4), utf8("iso5"), utf8("iso6"), utf8("mp41")));
    const moov = writeBox("moov", concat(this.cleanMoov.slice(mvhd.start, mvhd.end), ...traks, mvex));
    return concat(ftyp, moov);
  }

  /**
   * Fetches and decrypts `[startSample, endSample)` for `handler` in a single coalesced
   * Range read when contiguous, and emits an MSE-ready fMP4 `moof` + `mdat` fragment.
   */
  async readFmp4Segment(
    handler: string,
    startSample: number,
    endSample: number,
    sequenceNumber = 1,
  ): Promise<Uint8Array> {
    const track = this.trackByHandler(handler);
    if (!track) throw new CoreError("unavailable", "mp4.classicStream", `no Classic track with handler "${handler}"`);
    const lo = Math.max(0, Math.trunc(startSample));
    const hi = Math.min(track.samples.length, Math.trunc(endSample));
    if (lo >= hi) throw new CoreError("unavailable", "mp4.classicStream", `empty Classic sample range [${lo}, ${hi})`);

    const slice = track.samples.slice(lo, hi);
    const km = this.keysByTrack[track.trackName];
    const isVideo = handler === "vide";

    // Coalesce contiguous spans into minimal Range reads.
    const decryptedSamples: Uint8Array[] = new Array(slice.length);
    let i = 0;
    while (i < slice.length) {
      let j = i + 1;
      let spanEnd = slice[i]!.offset + slice[i]!.size;
      while (j < slice.length && slice[j]!.offset === spanEnd && spanEnd - slice[i]!.offset + slice[j]!.size <= 4 * 1024 * 1024) {
        spanEnd += slice[j]!.size;
        j++;
      }
      const spanStart = slice[i]!.offset;
      const rawSpan = await this.source.readRange(spanStart, spanEnd - spanStart);
      for (let k = i; k < j; k++) {
        const s = slice[k]!;
        const rel = s.offset - spanStart;
        const sampleBytes = rawSpan.subarray(rel, rel + s.size);
        decryptedSamples[k] = s.encrypted && km ? decryptOneSample(sampleBytes, isVideo, km.key, km.iv) : sampleBytes.slice();
      }
      i = j;
    }

    const mdatPayload = concat(...decryptedSamples);
    const mfhdBody = new Uint8Array(8);
    putU32be(mfhdBody, 4, sequenceNumber);

    // Group contiguous runs sharing the same sample_description_index into separate traf boxes
    // so multi-stsd Classic files preserve exact decoder config transitions.
    interface DescRun {
      descIndex: number;
      samples: ClassicStreamSample[];
      payloadOffset: number;
    }
    const runs: DescRun[] = [];
    let payloadCursor = 0;
    for (const s of slice) {
      const last = runs[runs.length - 1];
      if (last && last.descIndex === s.descIndex) {
        last.samples.push(s);
      } else {
        runs.push({ descIndex: s.descIndex, samples: [s], payloadOffset: payloadCursor });
      }
      payloadCursor += s.size;
    }

    const buildMoof = (baseDataOffset: number): Uint8Array => {
      const trafBoxes: Uint8Array[] = [];
      for (const run of runs) {
        const hasCto = run.samples.some((s) => s.compositionOffset !== 0);
        const trunFlags = 0x000001 | 0x000100 | 0x000200 | 0x000400 | (hasCto ? 0x000800 : 0);
        const entrySize = hasCto ? 16 : 12;
        // tfhd flags: default-base-is-moof (0x020000) | sample-description-index-present (0x000002)
        const tfhdBody = new Uint8Array(12);
        putU32be(tfhdBody, 0, 0x020002);
        putU32be(tfhdBody, 4, track.trackId);
        putU32be(tfhdBody, 8, run.descIndex);

        const tfdtBody = new Uint8Array(12);
        tfdtBody[0] = 1; // v1 64-bit
        putU64be(tfdtBody, 4, run.samples[0]!.decodeTime);

        const trunBody = new Uint8Array(12 + run.samples.length * entrySize);
        const trunDv = new DataView(trunBody.buffer);
        putU32be(trunBody, 0, (hasCto ? 0x01000000 : 0) | trunFlags);
        putU32be(trunBody, 4, run.samples.length);
        trunDv.setInt32(8, baseDataOffset + run.payloadOffset, false);
        let q = 12;
        for (const s of run.samples) {
          putU32be(trunBody, q, s.duration);
          putU32be(trunBody, q + 4, s.size);
          putU32be(trunBody, q + 8, s.isSync ? 0x02000000 : 0x01010000);
          q += 12;
          if (hasCto) {
            trunDv.setInt32(q, s.compositionOffset, false);
            q += 4;
          }
        }
        trafBoxes.push(
          writeBox("traf", concat(writeBox("tfhd", tfhdBody), writeBox("tfdt", tfdtBody), writeBox("trun", trunBody))),
        );
      }
      return writeBox("moof", concat(writeBox("mfhd", mfhdBody), ...trafBoxes));
    };
    const probeMoof = buildMoof(0);
    const mdatHeaderSize = mdatPayload.byteLength + 8 > 0xffffffff ? 16 : 8;
    const moof = buildMoof(probeMoof.byteLength + mdatHeaderSize);
    return concat(moof, writeBox("mdat", mdatPayload));
  }

  /**
   * Streams the entire Classic MP4 decrypted in-place (preserving exact byte offsets)
   * without buffering the whole file in RAM (mirrors Go `classic.DecryptStream`).
   */
  async *streamDecryptedMp4(chunkSize = 512 * 1024): AsyncGenerator<Uint8Array> {
    // Collect all encrypted samples sorted by file offset.
    interface EncSpan {
      offset: number;
      size: number;
      isVideo: boolean;
      key: Uint8Array;
      iv: Uint8Array;
    }
    const spans: EncSpan[] = [];
    for (const t of this.tracks) {
      const km = this.keysByTrack[t.trackName];
      if (!km) continue;
      for (const s of t.samples) {
        if (!s.encrypted || s.size === 0) continue;
        spans.push({ offset: s.offset, size: s.size, isVideo: t.handler === "vide", key: km.key, iv: km.iv });
      }
    }
    spans.sort((a, b) => a.offset - b.offset);

    let cursor = 0;
    let spanIdx = 0;
    const total = this.source.size;

    const emitPlainRange = async function* (
      src: ClassicRandomAccessSource,
      from: number,
      to: number,
      moovOff: number,
      moovLen: number,
      cleanMoov: Uint8Array,
    ): AsyncGenerator<Uint8Array> {
      let pos = from;
      while (pos < to) {
        if (pos === moovOff && pos + moovLen <= to) {
          yield cleanMoov;
          pos += moovLen;
          continue;
        }
        let nextStop = to;
        if (pos < moovOff && moovOff < nextStop) nextStop = moovOff;
        const len = Math.min(chunkSize, nextStop - pos);
        yield await src.readRange(pos, len);
        pos += len;
      }
    };

    while (cursor < total) {
      if (spanIdx < spans.length) {
        const sp = spans[spanIdx]!;
        if (sp.offset > cursor) {
          yield* emitPlainRange(this.source, cursor, sp.offset, this.moovOffset, this.moovSize, this.cleanMoov);
          cursor = sp.offset;
        }
        const raw = await this.source.readRange(sp.offset, sp.size);
        yield decryptOneSample(raw, sp.isVideo, sp.key, sp.iv);
        cursor = sp.offset + sp.size;
        spanIdx++;
      } else {
        yield* emitPlainRange(this.source, cursor, total, this.moovOffset, this.moovSize, this.cleanMoov);
        cursor = total;
      }
    }
  }
}

/**
 * Opens a Classic MP4/M4V over any random-access source by scanning only top-level
 * box headers and fetching `moov` (zero full-file download).
 */
export async function openClassicMp4Stream(
  source: ClassicRandomAccessSource,
  keysByTrack: Record<string, ClassicKeyMaterial>,
): Promise<ClassicStreamReader> {
  // Locate moov box via minimal top-level header reads (supports faststart and tail moov).
  let offset = 0;
  let moovOffset = -1;
  let moovSize = 0;
  while (offset + 8 <= source.size) {
    const hdr = await source.readRange(offset, Math.min(16, source.size - offset));
    let size = u32be(hdr, 0);
    const type = String.fromCharCode(hdr[4]!, hdr[5]!, hdr[6]!, hdr[7]!);
    let hdrLen = 8;
    if (size === 1) {
      if (hdr.byteLength < 16) throw new CoreError("unavailable", "mp4.classicStream", "truncated 64-bit box header");
      size = Number(u64be(hdr, 8));
      hdrLen = 16;
    } else if (size === 0) {
      size = source.size - offset;
    }
    if (size < hdrLen || offset + size > source.size) {
      throw new CoreError("unavailable", "mp4.classicStream", `invalid box ${type} size ${size} at ${offset}`);
    }
    if (type === "moov") {
      moovOffset = offset;
      moovSize = size;
      break;
    }
    offset += size;
  }
  if (moovOffset < 0 || moovSize <= 8) {
    throw new CoreError("unavailable", "mp4.classicStream", "Classic MP4 missing moov box");
  }

  const rawMoov = await source.readRange(moovOffset, moovSize);
  const normKeys: Record<string, { key: Uint8Array; iv: Uint8Array }> = {};
  for (const [k, v] of Object.entries(keysByTrack)) {
    const n = normalizeMaterial(v);
    if (n) normKeys[k] = n;
  }

  const cleanMoov = copyBytes(rawMoov);
  const decryptedHandlers = new Set<string>();
  for (const [handler, trackName] of Object.entries(HANDLER_TO_TRACK_NAME)) {
    if (normKeys[trackName]) decryptedHandlers.add(handler);
  }
  if (decryptedHandlers.size > 0) {
    patchClassicCodecBoxes(cleanMoov, { handlers: decryptedHandlers, onlyEncrypted: true });
  }

  const moovBox = findChild(rawMoov, 0, rawMoov.byteLength, "moov")!;
  const cleanMoovBox = findChild(cleanMoov, 0, cleanMoov.byteLength, "moov")!;
  const cleanTraks: Uint8Array[] = [];
  eachBox(cleanMoov, cleanMoovBox.dataStart, cleanMoovBox.end, (b) => {
    if (b.type === "trak") cleanTraks.push(cleanMoov.slice(b.start, b.end));
  });

  const tracks: ClassicStreamTrack[] = [];
  let trakIndex = 0;
  for (const trak of iterRawBoxes(rawMoov, moovBox.dataStart, moovBox.end)) {
    if (trak.type !== "trak") continue;
    const cleanTrakBox = cleanTraks[trakIndex++]!;
    const tkhd = findChild(rawMoov, trak.payload, trak.end, "tkhd");
    const mdia = findChild(rawMoov, trak.payload, trak.end, "mdia");
    if (!tkhd || !mdia) continue;
    const tkhdVer = rawMoov[tkhd.dataStart]!;
    const trackId = u32be(rawMoov, tkhd.dataStart + (tkhdVer === 1 ? 20 : 12));
    const mdhd = findChild(rawMoov, mdia.dataStart, mdia.end, "mdhd");
    const hdlr = findChild(rawMoov, mdia.dataStart, mdia.end, "hdlr");
    const minf = findChild(rawMoov, mdia.dataStart, mdia.end, "minf");
    if (!mdhd || !hdlr || !minf) continue;
    const mdhdVer = rawMoov[mdhd.dataStart]!;
    const timescale = u32be(rawMoov, mdhd.dataStart + (mdhdVer === 1 ? 20 : 12)) || 1000;
    const duration =
      mdhdVer === 1 ? u64be(rawMoov, mdhd.dataStart + 24) : BigInt(u32be(rawMoov, mdhd.dataStart + 16));
    const handler = String.fromCharCode(
      rawMoov[hdlr.dataStart + 8]!,
      rawMoov[hdlr.dataStart + 9]!,
      rawMoov[hdlr.dataStart + 10]!,
      rawMoov[hdlr.dataStart + 11]!,
    );
    const stbl = findChild(rawMoov, minf.dataStart, minf.end, "stbl");
    if (!stbl) continue;
    const stsd = findChild(rawMoov, stbl.dataStart, stbl.end, "stsd");
    const stsz = findChild(rawMoov, stbl.dataStart, stbl.end, "stsz");
    const stsc = findChild(rawMoov, stbl.dataStart, stbl.end, "stsc");
    const stco = findChild(rawMoov, stbl.dataStart, stbl.end, "stco");
    const co64 = findChild(rawMoov, stbl.dataStart, stbl.end, "co64");
    const stts = findChild(rawMoov, stbl.dataStart, stbl.end, "stts");
    const ctts = findChild(rawMoov, stbl.dataStart, stbl.end, "ctts");
    const stss = findChild(rawMoov, stbl.dataStart, stbl.end, "stss");
    if (!stsd || !stsz || !stsc || (!stco && !co64)) continue;

    // Inspect encrypted sample entry indices from raw stsd, and plaintext codec from cleanTrakBox.
    const encryptedEntryIndices = new Set<number>();
    let entryIdx = 0;
    eachBox(rawMoov, stsd.dataStart + 8, stsd.end, (e) => {
      entryIdx++;
      if (["drms", "drmi", "p608", "enca", "encv", "encs"].includes(e.type)) {
        encryptedEntryIndices.add(entryIdx);
      }
    });
    let codec = "";
    const cleanMdia = findChild(cleanTrakBox, 8, cleanTrakBox.byteLength, "mdia");
    const cleanMinf = cleanMdia ? findChild(cleanTrakBox, cleanMdia.dataStart, cleanMdia.end, "minf") : null;
    const cleanStbl = cleanMinf ? findChild(cleanTrakBox, cleanMinf.dataStart, cleanMinf.end, "stbl") : null;
    const cleanStsd = cleanStbl ? findChild(cleanTrakBox, cleanStbl.dataStart, cleanStbl.end, "stsd") : null;
    if (cleanStsd) {
      eachBox(cleanTrakBox, cleanStsd.dataStart + 8, cleanStsd.end, (e) => {
        if (!codec) codec = e.type;
      });
    }

    const fixedSize = u32be(rawMoov, stsz.dataStart + 4);
    const sampleCount = u32be(rawMoov, stsz.dataStart + 8);
    const sizes = new Array<number>(sampleCount);
    if (fixedSize !== 0) {
      sizes.fill(fixedSize);
    } else {
      for (let i = 0; i < sampleCount; i++) sizes[i] = u32be(rawMoov, stsz.dataStart + 12 + i * 4);
    }

    const chunks: number[] = [];
    if (stco) {
      const cnt = u32be(rawMoov, stco.dataStart + 4);
      for (let i = 0; i < cnt; i++) chunks.push(u32be(rawMoov, stco.dataStart + 8 + i * 4));
    } else if (co64) {
      const cnt = u32be(rawMoov, co64.dataStart + 4);
      for (let i = 0; i < cnt; i++) chunks.push(Number(u64be(rawMoov, co64.dataStart + 8 + i * 8)));
    }

    const stscCnt = u32be(rawMoov, stsc.dataStart + 4);
    const stscEntries: Array<[number, number, number]> = [];
    for (let i = 0; i < stscCnt; i++) {
      const p = stsc.dataStart + 8 + i * 12;
      stscEntries.push([u32be(rawMoov, p), u32be(rawMoov, p + 4), u32be(rawMoov, p + 8)]);
    }

    const durations = expandStts(rawMoov, stts, sampleCount);
    const ctos = expandCtts(rawMoov, ctts, sampleCount);
    const syncSet = parseStssSet(rawMoov, stss);

    const samples: ClassicStreamSample[] = [];
    let sIdx = 0;
    let entIdx = 0;
    let dts = 0n;
    for (let cIdx = 0; cIdx < chunks.length && sIdx < sampleCount; cIdx++) {
      const chunkNum = cIdx + 1;
      while (entIdx + 1 < stscEntries.length && chunkNum >= stscEntries[entIdx + 1]![0]) entIdx++;
      const spc = stscEntries[entIdx]![1];
      const descIdx = stscEntries[entIdx]![2] || 1;
      let pos = chunks[cIdx]!;
      for (let k = 0; k < spc && sIdx < sampleCount; k++) {
        const sz = sizes[sIdx]!;
        const dur = durations[sIdx]!;
        samples.push({
          index: sIdx,
          offset: pos,
          size: sz,
          duration: dur,
          decodeTime: dts,
          compositionOffset: ctos[sIdx]!,
          isSync: syncSet ? syncSet.has(sIdx + 1) : true,
          encrypted: encryptedEntryIndices.has(descIdx),
          descIndex: descIdx,
        });
        pos += sz;
        dts += BigInt(dur);
        sIdx++;
      }
    }

    tracks.push({
      trackId,
      handler,
      trackName: HANDLER_TO_TRACK_NAME[handler] ?? handler,
      codec: codec || (handler === "vide" ? "avc1" : "mp4a"),
      timescale,
      duration,
      samples,
      cleanTrakBox,
    });
  }

  return new ClassicStreamReader(source, tracks, normKeys, cleanMoov, moovOffset, moovSize);
}
