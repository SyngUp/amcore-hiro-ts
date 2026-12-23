// Streaming fMP4 init transformer and FairPlay cbcs fragment decryptor.
// Supports three consumption modes:
//   - "samples": yields decrypted raw audio samples + durations (zero remux overhead for player)
//   - "passthrough" / "refragment": yields clean decrypted fMP4 fragments (stripped senc/saiz/saio)
// Includes first-fragment plausibility verification with automatic key-refresh callback,
// plus tfdt timestamp rebasing for continuous live radio CMAF streams.

import { Aes128CbcDecrypter } from "../crypto/aes.js";
import { concat, putU16be, putU32be, putU64be, u16be, u32be, u64be } from "../util/bytes.js";
import { Mp4BoxChunker, eachBox, findChild, sampleEntryChildStart, writeBox, type Box } from "./box.js";
import type { PlausibilityCheckFn } from "./plausible.js";

/** Apple's standard AAC encoder priming delay in samples (matches amcore-hiro-go/mp4). */
export const AAC_PRIMING_SAMPLES = 2112;

export interface InitDefaults {
  trackId: number;
  timescale: number;
  codec: string;
  defaultSampleDescIndex: number;
  defaultSampleDuration: number;
  defaultSampleSize: number;
  defaultSampleFlags: number;
}

export interface TransformInitOptions {
  /** When > 0, patches mdhd, mvhd, and tkhd durations (supports both v0 and v1 boxes). */
  durationSeconds?: number;
  /** When > 0, inserts or replaces an edts/elst box skipping leading priming samples (e.g. 2112 for AAC). */
  primingSamples?: number;
}

const SIMPLE_CONTAINERS = new Set(["moov", "trak", "mdia", "minf", "stbl", "edts", "dinf", "mvex", "udta", "wave"]);
const REMOVE_EVERYWHERE = new Set(["pssh"]);
const ENCRYPTED_SAMPLE_ENTRIES = new Set(["enca", "encv", "encs", "enct", "drms", "drmi"]);
const SAMPLE_ENTRY_FALLBACK_ALIAS: Record<string, string> = {
  enca: "alac",
  encv: "avc1",
  encs: "mp4a",
  enct: "tx3g",
  drms: "mp4a",
  drmi: "avc1",
};
const td = new TextDecoder();

export interface TencInfo {
  version: number;
  isProtected: boolean;
  ivSize: number;
  kid: Uint8Array;
  cryptByteBlock: number;
  skipByteBlock: number;
  constantIv: Uint8Array;
}

export interface SubsampleRange {
  clearBytes: number;
  encryptedBytes: number;
}

export interface SencEntry {
  iv: Uint8Array;
  subsamples: SubsampleRange[];
}

function decodeTencPayload(buf: Uint8Array, dataStart: number, end: number): TencInfo {
  if (end - dataStart < 24) throw new Error("mp4: tenc box too short");
  const version = buf[dataStart]!;
  const pattern = version > 0 ? buf[dataStart + 5]! : 0;
  const isProtected = buf[dataStart + 6]! !== 0;
  const ivSize = buf[dataStart + 7]!;
  const kid = buf.slice(dataStart + 8, dataStart + 24);
  let constantIv = new Uint8Array(0);
  if (isProtected && ivSize === 0 && end - dataStart > 24) {
    const constLen = buf[dataStart + 24]!;
    if (end - dataStart < 25 + constLen) throw new Error("mp4: tenc constant IV truncated");
    constantIv = buf.slice(dataStart + 25, dataStart + 25 + constLen);
  }
  return {
    version,
    isProtected,
    ivSize,
    kid,
    cryptByteBlock: (pattern >>> 4) & 0x0f,
    skipByteBlock: pattern & 0x0f,
    constantIv,
  };
}

/**
 * Parses 1-based `sample_description_index -> TencInfo` from an init segment's `stsd` box.
 * Supports both audio (`enca`) and video (`encv`) sample entries.
 */
export function parseTencEntries(init: Uint8Array): Map<number, TencInfo> {
  const out = new Map<number, TencInfo>();
  const moov = findChild(init, 0, init.byteLength, "moov");
  if (!moov) return out;
  const trak = findChild(init, moov.dataStart, moov.end, "trak");
  if (!trak) return out;
  const mdia = findChild(init, trak.dataStart, trak.end, "mdia");
  if (!mdia) return out;
  const minf = findChild(init, mdia.dataStart, mdia.end, "minf");
  if (!minf) return out;
  const stbl = findChild(init, minf.dataStart, minf.end, "stbl");
  if (!stbl) return out;
  const stsd = findChild(init, stbl.dataStart, stbl.end, "stsd");
  if (!stsd || stsd.end - stsd.dataStart < 8) return out;

  let index = 0;
  eachBox(init, stsd.dataStart + 8, stsd.end, (entry) => {
    index++;
    const childStart = sampleEntryChildStart(init, entry.type, entry.dataStart, entry.end);
    if (childStart >= entry.end) return;
    eachBox(init, childStart, entry.end, (sinf) => {
      if (sinf.type !== "sinf") return;
      const schi = findChild(init, sinf.dataStart, sinf.end, "schi");
      if (!schi) return;
      const tenc = findChild(init, schi.dataStart, schi.end, "tenc");
      if (!tenc) return;
      out.set(index, decodeTencPayload(init, tenc.dataStart, tenc.end));
    });
  });
  return out;
}

const PIFF_SENC_UUID = new Uint8Array([
  0xa2, 0x39, 0x4f, 0x52, 0x5a, 0x9b, 0x4f, 0x14,
  0xa2, 0x44, 0x6c, 0x42, 0x7c, 0x64, 0x8d, 0xf4,
]);

function isPiffSencUuid(buf: Uint8Array, b: Box): boolean {
  if (b.type !== "uuid" || b.end - b.dataStart < 24) return false;
  for (let i = 0; i < 16; i++) {
    if (buf[b.dataStart + i] !== PIFF_SENC_UUID[i]) return false;
  }
  return true;
}

/** Parses per-sample IVs and subsample encryption ranges from a standard or PIFF UUID `senc` box. */
export function parseSenc(buf: Uint8Array, senc: Box, ivSize = 16): SencEntry[] {
  const p = isPiffSencUuid(buf, senc) ? senc.dataStart + 16 : senc.dataStart;
  if (senc.end - p < 8) return [];
  const flags = u32be(buf, p) & 0xffffff;
  const count = u32be(buf, p + 4);
  let q = p + 8;
  const entries: SencEntry[] = [];
  for (let i = 0; i < count; i++) {
    let iv = new Uint8Array(0);
    if (ivSize > 0) {
      if (q + ivSize > senc.end) break;
      iv = buf.slice(q, q + ivSize);
      q += ivSize;
    }
    const subsamples: SubsampleRange[] = [];
    if (flags & 0x000002) {
      if (q + 2 > senc.end) break;
      const subCount = u16be(buf, q);
      q += 2;
      for (let s = 0; s < subCount; s++) {
        if (q + 6 > senc.end) break;
        const clearBytes = u16be(buf, q);
        const encryptedBytes = u32be(buf, q + 2);
        q += 6;
        subsamples.push({ clearBytes, encryptedBytes });
      }
    }
    entries.push({ iv, subsamples });
  }
  return entries;
}

function normalizeIv16(iv: Uint8Array): Uint8Array {
  if (iv.byteLength === 16) return iv;
  if (iv.byteLength === 8) {
    const full = new Uint8Array(16);
    full.set(iv, 0);
    return full;
  }
  throw new Error(`mp4: CBCS sample IV must be 8 or 16 bytes, got ${iv.byteLength}`);
}

/**
 * Decrypts one CBCS-encrypted sample in-place or into a new buffer, supporting:
 * - Full-sample CBC (audio fast path)
 * - Pattern-mode CBCS (`cryptBlocks:skipBlocks`, e.g. 1:9 video CBCS)
 * - Compact decrypt-scatter for multi-subsample unpatterned CBCS (`cryptBlocks=0, skipBlocks=0`,
 *   Hiro b116b0d) so 16-byte CBC blocks spanning subsample boundaries stay continuous.
 */
export function decryptSubsamples(
  sample: Uint8Array,
  iv: Uint8Array,
  keyOrDecrypter: Uint8Array | Aes128CbcDecrypter,
  subsamples: readonly SubsampleRange[] = [],
  cryptBlocks = 0,
  skipBlocks = 0,
): Uint8Array {
  const fullIv = normalizeIv16(iv);
  const dec =
    keyOrDecrypter instanceof Aes128CbcDecrypter
      ? keyOrDecrypter
      : new Aes128CbcDecrypter(keyOrDecrypter);

  // Fast path: full-sample unpatterned CBCS.
  if (subsamples.length === 0 && cryptBlocks === 0 && skipBlocks === 0) {
    const out = sample.slice();
    const aligned = out.byteLength & ~15;
    if (aligned > 0) dec.decryptBlocks(fullIv, out.subarray(0, aligned), out.subarray(0, aligned), aligned);
    return out;
  }

  const effectiveSubs: readonly SubsampleRange[] =
    subsamples.length > 0 ? subsamples : [{ clearBytes: 0, encryptedBytes: sample.byteLength }];

  // Compact decrypt-scatter for multi-subsample unpatterned CBCS (Hiro b116b0d).
  if (cryptBlocks === 0 && skipBlocks === 0 && effectiveSubs.length > 1) {
    let totalEnc = 0;
    const positions: Array<{ start: number; size: number }> = [];
    let cursor = 0;
    for (const sub of effectiveSubs) {
      cursor += sub.clearBytes;
      const start = cursor;
      cursor += sub.encryptedBytes;
      if (cursor > sample.byteLength) {
        throw new Error(`mp4: subsample range exceeds sample (${cursor} > ${sample.byteLength})`);
      }
      positions.push({ start, size: sub.encryptedBytes });
      totalEnc += sub.encryptedBytes;
    }
    const encrypted = new Uint8Array(totalEnc);
    let encOff = 0;
    for (const pos of positions) {
      encrypted.set(sample.subarray(pos.start, pos.start + pos.size), encOff);
      encOff += pos.size;
    }
    const aligned = totalEnc & ~15;
    if (aligned > 0) {
      dec.decryptBlocks(fullIv, encrypted.subarray(0, aligned), encrypted.subarray(0, aligned), aligned);
    }
    const out = sample.slice();
    let scatterOff = 0;
    for (const pos of positions) {
      out.set(encrypted.subarray(scatterOff, scatterOff + pos.size), pos.start);
      scatterOff += pos.size;
    }
    return out;
  }

  // Standard single-subsample or patterned CBCS (e.g. 1:9 video CBCS).
  const out = sample.slice();
  let cursor = 0;
  for (const sub of effectiveSubs) {
    cursor += sub.clearBytes;
    const encStart = cursor;
    cursor += sub.encryptedBytes;
    if (cursor > sample.byteLength) {
      throw new Error(`mp4: subsample range exceeds sample (${cursor} > ${sample.byteLength})`);
    }
    if (sub.encryptedBytes < 16) continue;
    if (cryptBlocks === 0 || skipBlocks === 0) {
      const aligned = sub.encryptedBytes & ~15;
      if (aligned > 0) {
        const view = out.subarray(encStart, encStart + aligned);
        dec.decryptBlocks(fullIv, view, view, aligned);
      }
    } else {
      // ISO/IEC 23001-7 CBCS pattern encryption: IV resets at every subsample,
      // decrypt `cryptBlocks` 16-byte blocks then skip `skipBlocks` 16-byte blocks.
      // CBC chaining continues across encrypted stripes within the subsample.
      const cryptBytes = cryptBlocks * 16;
      const skipBytes = skipBlocks * 16;
      let chainIv: Uint8Array = fullIv;
      let pos = encStart;
      const encEnd = encStart + sub.encryptedBytes;
      while (pos + 16 <= encEnd) {
        const stripe = Math.min(cryptBytes, (encEnd - pos) & ~15);
        if (stripe <= 0) break;
        const nextIv = out.slice(pos + stripe - 16, pos + stripe);
        const view = out.subarray(pos, pos + stripe);
        dec.decryptBlocks(chainIv, view, view, stripe);
        chainIv = nextIv;
        pos += stripe + skipBytes;
      }
    }
  }
  return out;
}

function extractFrma(buf: Uint8Array, sinf: Box, fallbackCodec: string): string {
  let codec = "";
  eachBox(buf, sinf.dataStart, sinf.end, (b) => {
    if (b.type === "frma" && b.end - b.dataStart >= 4) {
      codec = td.decode(buf.subarray(b.dataStart, b.dataStart + 4));
    }
  });
  return codec || fallbackCodec;
}

function transformChildren(buf: Uint8Array, start: number, end: number): Uint8Array {
  const parts: Uint8Array[] = [];
  eachBox(buf, start, end, (b) => {
    const x = transformBox(buf, b);
    if (x) parts.push(x);
  });
  return concat(...parts);
}

function transformEncryptedSampleEntry(buf: Uint8Array, b: Box): Uint8Array {
  const childStart = sampleEntryChildStart(buf, b.type, b.dataStart, b.end);
  const fallbackCodec = SAMPLE_ENTRY_FALLBACK_ALIAS[b.type] ?? "alac";
  let codec = fallbackCodec;
  const children: Uint8Array[] = [];
  if (childStart < b.end) {
    eachBox(buf, childStart, b.end, (ch) => {
      if (ch.type === "sinf") {
        codec = extractFrma(buf, ch, fallbackCodec);
        return;
      }
      if (REMOVE_EVERYWHERE.has(ch.type)) return;
      if (SIMPLE_CONTAINERS.has(ch.type)) {
        children.push(writeBox(ch.type, transformChildren(buf, ch.dataStart, ch.end)));
      } else {
        children.push(buf.slice(ch.start, ch.end));
      }
    });
  }
  return writeBox(codec, concat(buf.slice(b.dataStart, childStart), ...children));
}

function transformStsd(buf: Uint8Array, b: Box): Uint8Array {
  const prefix = buf.slice(b.dataStart, b.dataStart + 8);
  const entries: Box[] = [];
  eachBox(buf, b.dataStart + 8, b.end, (entry) => entries.push(entry));
  putU32be(prefix, 4, entries.length ? 1 : 0);
  const parts: Uint8Array[] = [prefix];
  const entry = entries[0];
  if (entry) {
    parts.push(
      ENCRYPTED_SAMPLE_ENTRIES.has(entry.type)
        ? transformEncryptedSampleEntry(buf, entry)
        : buf.slice(entry.start, entry.end),
    );
  }
  return writeBox("stsd", concat(...parts));
}

function transformBox(buf: Uint8Array, b: Box): Uint8Array | null {
  if (REMOVE_EVERYWHERE.has(b.type)) return null;
  if (b.type === "sgpd" || b.type === "sbgp") {
    if (b.end - b.dataStart >= 8) {
      const grp = td.decode(buf.subarray(b.dataStart + 4, b.dataStart + 8));
      if (grp === "seig" || grp === "seam") return null;
    }
  }
  if (b.type === "stsd") return transformStsd(buf, b);
  if (b.type === "trex") {
    const out = buf.slice(b.start, b.end);
    if (out.length >= b.header + 12) putU32be(out, b.header + 8, 1);
    return out;
  }
  if (SIMPLE_CONTAINERS.has(b.type)) {
    return writeBox(b.type, transformChildren(buf, b.dataStart, b.end));
  }
  return buf.slice(b.start, b.end);
}

/**
 * Inspects an init segment prior to stripping/collapsing and returns its track ID,
 * timescale, plaintext codec (resolved via sinf/frma if encrypted), and pre-collapse
 * trex defaults (including `defaultSampleDescIndex`).
 */
export function inspectInitDefaults(init: Uint8Array): InitDefaults {
  const out: InitDefaults = {
    trackId: 1,
    timescale: 0,
    codec: "",
    defaultSampleDescIndex: 1,
    defaultSampleDuration: 0,
    defaultSampleSize: 0,
    defaultSampleFlags: 0,
  };
  const moov = findChild(init, 0, init.byteLength, "moov");
  if (!moov) return out;
  const trak = findChild(init, moov.dataStart, moov.end, "trak");
  if (trak) {
    const tkhd = findChild(init, trak.dataStart, trak.end, "tkhd");
    if (tkhd && tkhd.end - tkhd.dataStart >= 16) {
      const ver = init[tkhd.dataStart]!;
      const off = tkhd.dataStart + (ver === 1 ? 20 : 12);
      if (off + 4 <= tkhd.end) out.trackId = u32be(init, off) || 1;
    }
    const mdia = findChild(init, trak.dataStart, trak.end, "mdia");
    if (mdia) {
      const mdhd = findChild(init, mdia.dataStart, mdia.end, "mdhd");
      if (mdhd && mdhd.end - mdhd.dataStart >= 16) {
        const ver = init[mdhd.dataStart]!;
        const off = mdhd.dataStart + (ver === 1 ? 20 : 12);
        if (off + 4 <= mdhd.end) out.timescale = u32be(init, off);
      }
      const minf = findChild(init, mdia.dataStart, mdia.end, "minf");
      const stbl = minf ? findChild(init, minf.dataStart, minf.end, "stbl") : null;
      const stsd = stbl ? findChild(init, stbl.dataStart, stbl.end, "stsd") : null;
      if (stsd && stsd.end - stsd.dataStart >= 8) {
        let firstEntry: Box | null = null;
        eachBox(init, stsd.dataStart + 8, stsd.end, (e) => {
          if (!firstEntry) firstEntry = e;
        });
        if (firstEntry) {
          const fe = firstEntry as Box;
          if (ENCRYPTED_SAMPLE_ENTRIES.has(fe.type)) {
            const childStart = sampleEntryChildStart(init, fe.type, fe.dataStart, fe.end);
            const sinf = childStart < fe.end ? findChild(init, childStart, fe.end, "sinf") : null;
            out.codec = sinf
              ? extractFrma(init, sinf, SAMPLE_ENTRY_FALLBACK_ALIAS[fe.type] ?? "alac")
              : SAMPLE_ENTRY_FALLBACK_ALIAS[fe.type] ?? "alac";
          } else {
            out.codec = fe.type;
          }
        }
      }
    }
  }
  const mvex = findChild(init, moov.dataStart, moov.end, "mvex");
  if (mvex) {
    let matchedTrex: Box | null = null;
    let firstTrex: Box | null = null;
    eachBox(init, mvex.dataStart, mvex.end, (c) => {
      if (c.type !== "trex" || c.end - c.dataStart < 24) return;
      if (!firstTrex) firstTrex = c;
      if (u32be(init, c.dataStart + 4) === out.trackId) matchedTrex = c;
    });
    const trex = (matchedTrex ?? firstTrex) as Box | null;
    if (trex) {
      const sdi = u32be(init, trex.dataStart + 8);
      if (sdi > 0) out.defaultSampleDescIndex = sdi;
      out.defaultSampleDuration = u32be(init, trex.dataStart + 12);
      out.defaultSampleSize = u32be(init, trex.dataStart + 16);
      out.defaultSampleFlags = u32be(init, trex.dataStart + 20);
    }
  }
  return out;
}

function patchDurations(out: Uint8Array, seconds: number): void {
  if (!(seconds > 0)) return;
  let movieTimescale = 0;
  const walk = (start: number, end: number): void => {
    eachBox(out, start, end, (b) => {
      if (b.type === "mvhd" && b.end - b.dataStart >= 20) {
        const ver = out[b.dataStart]!;
        if (ver === 1 && b.end - b.dataStart >= 32) {
          movieTimescale = u32be(out, b.dataStart + 20);
          putU64be(out, b.dataStart + 24, BigInt(Math.round(seconds * movieTimescale)));
        } else if (ver === 0) {
          movieTimescale = u32be(out, b.dataStart + 12);
          putU32be(out, b.dataStart + 16, Math.round(seconds * movieTimescale));
        }
      } else if (b.type === "mdhd" && b.end - b.dataStart >= 20) {
        const ver = out[b.dataStart]!;
        if (ver === 1 && b.end - b.dataStart >= 32) {
          const ts = u32be(out, b.dataStart + 20);
          putU64be(out, b.dataStart + 24, BigInt(Math.round(seconds * ts)));
        } else if (ver === 0) {
          const ts = u32be(out, b.dataStart + 12);
          putU32be(out, b.dataStart + 16, Math.round(seconds * ts));
        }
      } else if (b.type === "tkhd" && movieTimescale && b.end - b.dataStart >= 24) {
        const ver = out[b.dataStart]!;
        if (ver === 1 && b.end - b.dataStart >= 36) {
          putU64be(out, b.dataStart + 28, BigInt(Math.round(seconds * movieTimescale)));
        } else if (ver === 0) {
          putU32be(out, b.dataStart + 20, Math.round(seconds * movieTimescale));
        }
      } else if (SIMPLE_CONTAINERS.has(b.type)) {
        walk(b.dataStart, b.end);
      }
    });
  };
  walk(0, out.length);
}

function encodeSkipPrimingEdts(segmentDuration: bigint, mediaTime: bigint): Uint8Array {
  const use64 = segmentDuration > 0xffffffffn || mediaTime > 0x7fffffffn || mediaTime < -0x80000000n;
  const body = new Uint8Array(8 + (use64 ? 20 : 12));
  const dv = new DataView(body.buffer);
  putU32be(body, 0, (use64 ? 1 : 0) << 24);
  putU32be(body, 4, 1);
  if (use64) {
    putU64be(body, 8, segmentDuration);
    dv.setBigInt64(16, mediaTime, false);
    putU16be(body, 24, 1);
    putU16be(body, 26, 0);
  } else {
    putU32be(body, 8, Number(segmentDuration));
    dv.setInt32(12, Number(mediaTime), false);
    putU16be(body, 16, 1);
    putU16be(body, 18, 0);
  }
  return writeBox("edts", writeBox("elst", body));
}

/**
 * Inserts (or replaces) an `edts/elst` box on the first track skipping `prime`
 * leading media-timescale samples (matches `amcore-hiro-go/mp4.SkipPriming`).
 */
export function skipInitPriming(init: Uint8Array, primingSamples: number): Uint8Array {
  if (!(primingSamples > 0)) return init;
  const moov = findChild(init, 0, init.byteLength, "moov");
  if (!moov) return init;
  const mvhd = findChild(init, moov.dataStart, moov.end, "mvhd");
  const trak = findChild(init, moov.dataStart, moov.end, "trak");
  if (!trak) return init;

  let movieTimescale = 0n;
  if (mvhd && mvhd.end - mvhd.dataStart >= 20) {
    const ver = init[mvhd.dataStart]!;
    movieTimescale = BigInt(u32be(init, mvhd.dataStart + (ver === 1 ? 20 : 12)));
  }

  let mdhdTimescale = 0n;
  let mdhdDuration = 0n;
  const mdia = findChild(init, trak.dataStart, trak.end, "mdia");
  const mdhd = mdia ? findChild(init, mdia.dataStart, mdia.end, "mdhd") : null;
  if (mdhd && mdhd.end - mdhd.dataStart >= 20) {
    const ver = init[mdhd.dataStart]!;
    if (ver === 1 && mdhd.end - mdhd.dataStart >= 32) {
      mdhdTimescale = BigInt(u32be(init, mdhd.dataStart + 20));
      mdhdDuration = u64be(init, mdhd.dataStart + 24);
    } else if (ver === 0) {
      mdhdTimescale = BigInt(u32be(init, mdhd.dataStart + 12));
      mdhdDuration = BigInt(u32be(init, mdhd.dataStart + 16));
    }
  }

  const prime = BigInt(Math.trunc(primingSamples));
  let segDur = 0n;
  if (movieTimescale > 0n && mdhdDuration > prime) {
    const den = mdhdTimescale > 0n ? mdhdTimescale : 1n;
    segDur = ((mdhdDuration - prime) * movieTimescale) / den;
  }
  const edts = encodeSkipPrimingEdts(segDur, prime);

  const trakChildren: Uint8Array[] = [];
  let inserted = false;
  eachBox(init, trak.dataStart, trak.end, (c) => {
    if (c.type === "edts") return;
    trakChildren.push(init.slice(c.start, c.end));
    if (c.type === "tkhd") {
      trakChildren.push(edts);
      inserted = true;
    }
  });
  if (!inserted) trakChildren.unshift(edts);
  const newTrak = writeBox("trak", concat(...trakChildren));

  const moovChildren: Uint8Array[] = [];
  let replacedTrak = false;
  eachBox(init, moov.dataStart, moov.end, (c) => {
    if (c.type === "trak" && !replacedTrak) {
      moovChildren.push(newTrak);
      replacedTrak = true;
    } else {
      moovChildren.push(init.slice(c.start, c.end));
    }
  });
  const newMoov = writeBox("moov", concat(...moovChildren));

  const topParts: Uint8Array[] = [];
  eachBox(init, 0, init.byteLength, (b) => {
    if (b.start === moov.start) topParts.push(newMoov);
    else topParts.push(init.slice(b.start, b.end));
  });
  return concat(...topParts);
}

/** Strips sinf/pssh/seig/seam from an init segment and restores plaintext codec sample entry. */
export function transformInitSegment(
  init: Uint8Array,
  durationOrOpts: number | TransformInitOptions = 0,
): Uint8Array {
  const opts: TransformInitOptions =
    typeof durationOrOpts === "number" ? { durationSeconds: durationOrOpts } : durationOrOpts;
  const parts: Uint8Array[] = [];
  eachBox(init, 0, init.length, (b) => {
    const x = transformBox(init, b);
    if (x) parts.push(x);
  });
  let out = concat(...parts);
  if (opts.durationSeconds && opts.durationSeconds > 0) {
    patchDurations(out, opts.durationSeconds);
  }
  if (opts.primingSamples && opts.primingSamples > 0) {
    out = skipInitPriming(out, opts.primingSamples);
  }
  return out;
}

export interface KeyIV {
  key: Uint8Array;
  iv: Uint8Array;
}

export interface FragmentKeyset {
  byDescIndex: Map<number, KeyIV>;
  fallback: KeyIV;
  defaultDescIndex?: number;
  /** Optional parsed tenc entries from raw init segment (required for video 1:9 pattern / subsample CBCS). */
  tencByDescIndex?: Map<number, TencInfo>;
}

export interface DecryptedSample {
  data: Uint8Array;
  duration: number;
  compositionOffset: number;
  /** Effective 1-based sample_description_index that produced this sample. */
  descIndex?: number;
}

export interface DecryptedFragmentResult {
  /** Clean decrypted fMP4 bytes (styp? + moof + mdat), always populated for passthrough/refragment. */
  fragmentBytes?: Uint8Array;
  /** Individual decrypted audio frames in order (populated when extractSamples is true). */
  samples: DecryptedSample[];
  /** Effective 1-based sample_description_index values observed in this fragment's trafs. */
  descIndices?: number[];
  baseDecodeTime: bigint;
  totalDuration: bigint;
}

const decryptors = new WeakMap<KeyIV, Aes128CbcDecrypter>();
function decryptorFor(k: KeyIV): Aes128CbcDecrypter {
  let d = decryptors.get(k);
  if (!d) {
    d = new Aes128CbcDecrypter(k.key);
    decryptors.set(k, d);
  }
  return d;
}

interface ParsedTrun {
  hasDataOffset: boolean;
  dataOffset: number;
  sizes: number[];
  durations: number[];
  ctos: number[];
}

interface ParsedTraf {
  descIndex: number;
  hasBaseDataOffset: boolean;
  baseDataOffset: bigint;
  defaultSampleDuration: number;
  defaultSampleSize: number;
  baseDecodeTime: bigint;
  truns: ParsedTrun[];
  sencBox?: Box;
}

function parseTfhd(
  buf: Uint8Array,
  b: Box,
): {
  descIndex: number;
  hasBaseDataOffset: boolean;
  baseDataOffset: bigint;
  defaultDuration: number;
  defaultSize: number;
} {
  const p = b.dataStart;
  const flags = u32be(buf, p) & 0xffffff;
  let q = p + 8;
  let hasBaseDataOffset = false;
  let baseDataOffset = 0n;
  let descIndex = 0;
  let defaultDuration = 0;
  let defaultSize = 0;
  if (flags & 0x000001) {
    hasBaseDataOffset = true;
    baseDataOffset = u64be(buf, q);
    q += 8;
  }
  if (flags & 0x000002) {
    descIndex = u32be(buf, q);
    q += 4;
  }
  if (flags & 0x000008) {
    defaultDuration = u32be(buf, q);
    q += 4;
  }
  if (flags & 0x000010) {
    defaultSize = u32be(buf, q);
    q += 4;
  }
  return { descIndex, hasBaseDataOffset, baseDataOffset, defaultDuration, defaultSize };
}

function parseTfdt(buf: Uint8Array, b: Box): bigint {
  const version = buf[b.dataStart]!;
  return version === 1 ? u64be(buf, b.dataStart + 4) : BigInt(u32be(buf, b.dataStart + 4));
}

function parseTrunSamples(
  buf: Uint8Array,
  b: Box,
  defaultDuration: number,
  defaultSize: number,
): ParsedTrun {
  const p = b.dataStart;
  const flags = u32be(buf, p) & 0xffffff;
  const count = u32be(buf, p + 4);
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let q = p + 8;
  let hasDataOffset = false;
  let dataOffset = 0;
  if (flags & 0x000001) {
    hasDataOffset = true;
    dataOffset = dv.getInt32(q, false);
    q += 4;
  }
  if (flags & 0x000004) q += 4;
  const sizes: number[] = [];
  const durations: number[] = [];
  const ctos: number[] = [];
  for (let i = 0; i < count; i++) {
    let dur = defaultDuration;
    let sz = defaultSize;
    let cto = 0;
    if (flags & 0x000100) {
      dur = u32be(buf, q);
      q += 4;
    }
    if (flags & 0x000200) {
      sz = u32be(buf, q);
      q += 4;
    }
    if (flags & 0x000400) q += 4;
    if (flags & 0x000800) {
      cto = dv.getInt32(q, false);
      q += 4;
    }
    sizes.push(sz);
    durations.push(dur);
    ctos.push(cto);
  }
  return { hasDataOffset, dataOffset, sizes, durations, ctos };
}

/** Rewrites the tfdt baseMediaDecodeTime inside a moof box in-place (for live radio rebasing). */
export function rebaseFragmentTfdt(moofBytes: Uint8Array, newBaseDecodeTime: bigint): Uint8Array {
  const out = moofBytes.slice();
  const moof = findChild(out, 0, out.byteLength, "moof");
  if (!moof) return out;
  eachBox(out, moof.dataStart, moof.end, (child) => {
    if (child.type !== "traf") return;
    const tfdt = findChild(out, child.dataStart, child.end, "tfdt");
    if (!tfdt) return;
    const version = out[tfdt.dataStart]!;
    if (version === 1 && tfdt.end - tfdt.dataStart >= 12) {
      putU64be(out, tfdt.dataStart + 4, newBaseDecodeTime);
    } else if (version === 0 && tfdt.end - tfdt.dataStart >= 8) {
      putU32be(out, tfdt.dataStart + 4, Number(newBaseDecodeTime & 0xffffffffn));
    }
  });
  return out;
}

export interface DecryptFragmentOptions {
  /** Also extract individual decrypted samples into `result.samples`. Default true. */
  extractSamples?: boolean;
  /** Emit clean fMP4 bytes in `result.fragmentBytes`. Default true. */
  emitFragmentBytes?: boolean;
  /** Optional trex fallback default sample duration when tfhd/trun omit it. */
  trexDefaultDuration?: number;
  /** Optional trex fallback default sample size when tfhd/trun omit it. */
  trexDefaultSize?: number;
  /** Optional rebased tfdt decode timestamp (used for live radio continuous CMAF streams). */
  rebaseTfdt?: bigint;
}

function patchMoofForEmittedMdat(
  moof: Uint8Array,
  origMoofStart: number,
  outMoofStart: number,
  origMdatStart: number,
  origMdatDataStart: number,
  origMdatEnd: number,
  outMdatStart: number,
  outMdatDataStart: number,
): void {
  const moofDv = new DataView(moof.buffer, moof.byteOffset, moof.byteLength);
  const moofHeaderLen = u32be(moof, 0) === 1 ? 16 : 8;
  const origMdatDataStartBig = BigInt(origMdatDataStart);
  const origMdatEndBig = BigInt(origMdatEnd);
  const origMoofStartBig = BigInt(origMoofStart);
  const origMdatStartBig = BigInt(origMdatStart);
  const outMoofStartBig = BigInt(outMoofStart);
  const outMdatStartBig = BigInt(outMdatStart);
  const outMdatDataStartBig = BigInt(outMdatDataStart);

  eachBox(moof, moofHeaderLen, moof.length, (child) => {
    if (child.type !== "traf") return;
    let hasBase = false;
    let origBase = origMoofStartBig;
    let newBase = outMoofStartBig;
    const trunBoxes: Box[] = [];

    eachBox(moof, child.dataStart, child.end, (tb) => {
      if (tb.type === "tfhd") {
        const flags = u32be(moof, tb.dataStart) & 0xffffff;
        let q = tb.dataStart + 8;
        if (flags & 1) {
          hasBase = true;
          origBase = u64be(moof, q);
          if (origBase >= origMdatDataStartBig && origBase <= origMdatEndBig) {
            newBase = outMdatDataStartBig + (origBase - origMdatDataStartBig);
            putU64be(moof, q, newBase);
          } else if (origBase === origMoofStartBig) {
            newBase = outMoofStartBig;
            putU64be(moof, q, newBase);
          } else if (origBase === origMdatStartBig) {
            newBase = outMdatStartBig;
            putU64be(moof, q, newBase);
          } else if (origBase > origMoofStartBig && origBase < origMdatStartBig) {
            newBase = outMoofStartBig + (origBase - origMoofStartBig);
            putU64be(moof, q, newBase);
          } else {
            newBase = origBase;
          }
          q += 8;
        }
        if (flags & 2) {
          putU32be(moof, q, 1);
        }
      } else if (tb.type === "trun") {
        trunBoxes.push(tb);
      }
    });

    for (const tb of trunBoxes) {
      const flags = u32be(moof, tb.dataStart) & 0xffffff;
      if (!(flags & 1)) continue;
      const pos = tb.dataStart + 8;
      const oldOff = moofDv.getInt32(pos, false);
      const origAbs = (hasBase ? origBase : origMoofStartBig) + BigInt(oldOff);
      if (origAbs >= origMdatDataStartBig && origAbs <= origMdatEndBig) {
        const newAbs = outMdatDataStartBig + (origAbs - origMdatDataStartBig);
        moofDv.setInt32(pos, Number(newAbs - newBase), false);
      } else if (hasBase) {
        const fallbackAbs = origMoofStartBig + BigInt(oldOff);
        if (fallbackAbs >= origMdatDataStartBig && fallbackAbs <= origMdatEndBig) {
          const newAbs = outMdatDataStartBig + (fallbackAbs - origMdatDataStartBig);
          moofDv.setInt32(pos, Number(newAbs - outMoofStartBig), false);
        }
      }
    }
  });
}

function groupSamplesByDesc(samples: readonly DecryptedSample[], fallbackDesc: number): Map<number, Uint8Array[]> {
  const byDesc = new Map<number, Uint8Array[]>();
  for (const s of samples) {
    const d = s.descIndex ?? fallbackDesc;
    let bucket = byDesc.get(d);
    if (!bucket) {
      bucket = [];
      byDesc.set(d, bucket);
    }
    bucket.push(s.data);
  }
  return byDesc;
}

/**
 * Decrypts one fMP4 fragment (moof+mdat, optionally preceded by styp).
 * FairPlay cbcs resets the CKC IV for every sample.
 */
export function decryptFragmentDetailed(
  fragment: Uint8Array,
  keys: FragmentKeyset,
  opts: DecryptFragmentOptions = {},
): DecryptedFragmentResult {
  const extractSamples = opts.extractSamples ?? true;
  const emitBytes = opts.emitFragmentBytes ?? true;

  const boxes: Box[] = [];
  eachBox(fragment, 0, fragment.length, (b) => boxes.push(b));
  const outBoxes: Uint8Array[] = [];
  let outOffset = 0;
  const samples: DecryptedSample[] = [];
  const descIndices: number[] = [];
  let pendingTrafList: ParsedTraf[] | null = null;
  let pendingMoofStart = 0;
  let pendingMoofOutStart = 0;
  let pendingMoofBytes: Uint8Array | null = null;
  let baseDecodeTime = 0n;
  let totalDuration = 0n;

  for (const b of boxes) {
    if (b.type === "moof") {
      const trafs: ParsedTraf[] = [];
      const moofChildren: Uint8Array[] = [];
      eachBox(fragment, b.dataStart, b.end, (child) => {
        if (child.type === "pssh") return;
        if (child.type !== "traf") {
          if (emitBytes) moofChildren.push(fragment.slice(child.start, child.end));
          return;
        }
        let descIndex = 0;
        let hasBaseDataOffset = false;
        let baseDataOffset = 0n;
        let defaultDur = opts.trexDefaultDuration ?? 0;
        let defaultSz = opts.trexDefaultSize ?? 0;
        let tfdtVal = 0n;
        let sencBox: Box | undefined;
        const truns: ParsedTrun[] = [];
        const trafParts: Uint8Array[] = [];

        eachBox(fragment, child.dataStart, child.end, (tb) => {
          if (tb.type === "senc" || isPiffSencUuid(fragment, tb)) {
            if (!sencBox || tb.type === "senc") sencBox = tb;
            return;
          }
          if (tb.type === "saiz" || tb.type === "saio") return;
          if (tb.type === "tfhd") {
            const x = parseTfhd(fragment, tb);
            descIndex = x.descIndex;
            hasBaseDataOffset = x.hasBaseDataOffset;
            baseDataOffset = x.baseDataOffset;
            if (x.defaultDuration) defaultDur = x.defaultDuration;
            if (x.defaultSize) defaultSz = x.defaultSize;
          } else if (tb.type === "tfdt") {
            tfdtVal = parseTfdt(fragment, tb);
          } else if (tb.type === "trun") {
            truns.push(parseTrunSamples(fragment, tb, defaultDur, defaultSz));
          }
          if (emitBytes) trafParts.push(fragment.slice(tb.start, tb.end));
        });
        if (trafs.length === 0) baseDecodeTime = tfdtVal;
        const effectiveDesc = descIndex || keys.defaultDescIndex || 1;
        if (!descIndices.includes(effectiveDesc)) descIndices.push(effectiveDesc);
        trafs.push({
          descIndex,
          hasBaseDataOffset,
          baseDataOffset,
          defaultSampleDuration: defaultDur,
          defaultSampleSize: defaultSz,
          baseDecodeTime: tfdtVal,
          truns,
          sencBox,
        });
        if (emitBytes) moofChildren.push(writeBox("traf", concat(...trafParts)));
      });

      if (emitBytes) {
        let moof = writeBox("moof", concat(...moofChildren));
        if (opts.rebaseTfdt !== undefined) {
          moof = rebaseFragmentTfdt(moof, opts.rebaseTfdt);
          baseDecodeTime = opts.rebaseTfdt;
        }
        pendingMoofOutStart = outOffset;
        pendingMoofBytes = moof;
        outBoxes.push(moof);
        outOffset += moof.byteLength;
      }
      pendingTrafList = trafs;
      pendingMoofStart = b.start;
      continue;
    }

    if (b.type === "mdat") {
      if (!pendingTrafList) throw new Error("mp4: mdat without preceding moof");
      const payload = fragment.slice(b.dataStart, b.end);
      let pos = 0;
      for (const traf of pendingTrafList) {
        const effectiveDesc = traf.descIndex || keys.defaultDescIndex || 1;
        const km = keys.byDescIndex.get(effectiveDesc) ?? keys.fallback;
        // Preserve per-stsd tenc IV parameters so multi-entry stsd fragments with desc > 1
        // do not inherit stsd[1]'s constant IV or per-sample IV size (Go #55).
        const tenc =
          keys.tencByDescIndex?.get(effectiveDesc) ??
          (effectiveDesc === 1 && keys.tencByDescIndex?.size === 1
            ? keys.tencByDescIndex.values().next().value
            : undefined);
        const ivSize = tenc ? tenc.ivSize : 16;
        const defaultIv = km.iv.byteLength > 0 ? km.iv : tenc?.constantIv && tenc.constantIv.byteLength > 0 ? tenc.constantIv : new Uint8Array(16);
        const cryptBlocks = tenc?.cryptByteBlock ?? 0;
        const skipBlocks = tenc?.skipByteBlock ?? 0;
        const sencEntries = traf.sencBox ? parseSenc(fragment, traf.sencBox, ivSize) : [];
        const dec = decryptorFor(km);
        const needsSubsamplePath = sencEntries.length > 0 || cryptBlocks > 0 || skipBlocks > 0;

        if (traf.hasBaseDataOffset) {
          const relBase = traf.baseDataOffset - BigInt(b.dataStart);
          if (relBase >= 0n && relBase <= BigInt(payload.length)) {
            pos = Number(relBase);
          }
        }

        let sampleIdx = 0;
        for (const trun of traf.truns) {
          if (trun.hasDataOffset) {
            let resolved = -1;
            if (traf.hasBaseDataOffset) {
              const absPos = traf.baseDataOffset + BigInt(trun.dataOffset);
              const rel = absPos - BigInt(b.dataStart);
              if (rel >= 0n && rel <= BigInt(payload.length)) {
                resolved = Number(rel);
              }
            }
            if (resolved < 0) {
              const relMoof = pendingMoofStart + trun.dataOffset - b.dataStart;
              if (relMoof >= 0 && relMoof <= payload.length) {
                resolved = relMoof;
              }
            }
            if (resolved >= 0) pos = resolved;
          }

          for (let i = 0; i < trun.sizes.length; i++) {
            const sz = trun.sizes[i]!;
            const dur = trun.durations[i] ?? traf.defaultSampleDuration;
            const cto = trun.ctos[i] ?? 0;
            if (pos + sz > payload.length) {
              throw new Error(`mp4: sample overruns mdat (${pos}+${sz}>${payload.length})`);
            }
            if (needsSubsamplePath) {
              const se = sencEntries[sampleIdx];
              const sampleIv = se && se.iv.byteLength > 0 ? se.iv : defaultIv;
              const subs = se?.subsamples ?? [];
              const decrypted = decryptSubsamples(
                payload.subarray(pos, pos + sz),
                sampleIv,
                dec,
                subs,
                cryptBlocks,
                skipBlocks,
              );
              payload.set(decrypted, pos);
            } else {
              const aligned = sz & ~15;
              if (aligned > 0) {
                const sub = payload.subarray(pos, pos + aligned);
                dec.decryptBlocks(defaultIv, sub, sub, aligned);
              }
            }
            if (extractSamples) {
              samples.push({
                data: payload.subarray(pos, pos + sz),
                duration: dur,
                compositionOffset: cto,
                descIndex: effectiveDesc,
              });
            }
            totalDuration += BigInt(dur);
            pos += sz;
            sampleIdx++;
          }
        }
      }
      if (emitBytes) {
        const outMdatStart = outOffset;
        const outMdat = writeBox("mdat", payload);
        const outMdatHeaderLen = outMdat.byteLength - payload.byteLength;
        const outMdatDataStart = outMdatStart + outMdatHeaderLen;
        if (pendingMoofBytes) {
          patchMoofForEmittedMdat(
            pendingMoofBytes,
            pendingMoofStart,
            pendingMoofOutStart,
            b.start,
            b.dataStart,
            b.end,
            outMdatStart,
            outMdatDataStart,
          );
        }
        outBoxes.push(outMdat);
        outOffset += outMdat.byteLength;
      }
      pendingTrafList = null;
      pendingMoofBytes = null;
      continue;
    }

    if (emitBytes) {
      const raw = fragment.slice(b.start, b.end);
      outBoxes.push(raw);
      outOffset += raw.byteLength;
    }
  }

  return {
    fragmentBytes: emitBytes ? concat(...outBoxes) : undefined,
    samples,
    descIndices,
    baseDecodeTime,
    totalDuration,
  };
}

/** Convenience wrapper returning clean decrypted fMP4 bytes. */
export function decryptFragment(fragment: Uint8Array, keys: FragmentKeyset): Uint8Array {
  return decryptFragmentDetailed(fragment, keys, { extractSamples: false, emitFragmentBytes: true })
    .fragmentBytes!;
}

export interface DecryptStreamOptions {
  mode: "samples" | "passthrough" | "refragment";
  keys: FragmentKeyset;
  plausibilityCheck?: PlausibilityCheckFn | null;
  /** Called once per unchecked sample_description_index if a fragment fails plausibility check; return refreshed keyset to retry. */
  onBadKey?: () => Promise<FragmentKeyset | null>;
  trexDefaultDuration?: number;
  trexDefaultSize?: number;
}

/**
 * Single-pass streaming fMP4 decryptor over any ReadableStream<Uint8Array>.
 * Buffers at most one (moof+mdat) fragment at a time (constant low RAM even for 300MB Hi-Res ALAC).
 */
export async function* decryptFragmentsStream(
  source: ReadableStream<Uint8Array>,
  opts: DecryptStreamOptions,
): AsyncGenerator<DecryptedFragmentResult> {
  const chunker = new Mp4BoxChunker();
  const reader = source.getReader();
  let keys = opts.keys;
  const checkedDescs = new Set<number>();
  let pendingPrefix: Uint8Array[] = [];
  let pendingMoof: Uint8Array | null = null;

  const extractSamples = opts.mode === "samples" || Boolean(opts.plausibilityCheck);
  const emitFragmentBytes = opts.mode !== "samples";

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      for (const box of chunker.push(value)) {
        if (box.type === "ftyp" || box.type === "moov" || box.type === "sidx" || box.type === "free") {
          continue;
        }
        if (box.type === "styp") {
          pendingPrefix.push(box.raw);
          continue;
        }
        if (box.type === "moof") {
          pendingMoof = box.raw;
          continue;
        }
        if (box.type === "mdat" && pendingMoof) {
          const fragRaw = concat(...pendingPrefix, pendingMoof, box.raw);
          pendingPrefix = [];
          pendingMoof = null;

          let res = decryptFragmentDetailed(fragRaw, keys, {
            extractSamples,
            emitFragmentBytes,
            trexDefaultDuration: opts.trexDefaultDuration,
            trexDefaultSize: opts.trexDefaultSize,
          });

          const defaultDesc = keys.defaultDescIndex || 1;
          if (opts.plausibilityCheck && res.samples.length > 0) {
            const byDesc = groupSamplesByDesc(res.samples, defaultDesc);
            const uncheckedDescs = [...byDesc.keys()].filter((d) => !checkedDescs.has(d));
            if (uncheckedDescs.length > 0) {
              const allPlausible = (groups: Map<number, Uint8Array[]>, targets: number[]) =>
                targets.every((d) => {
                  const arr = groups.get(d);
                  return !arr || arr.length === 0 || opts.plausibilityCheck!(arr);
                });
              if (!allPlausible(byDesc, uncheckedDescs)) {
                let recovered = false;
                if (opts.onBadKey) {
                  const refreshed = await opts.onBadKey();
                  if (refreshed) {
                    keys = refreshed;
                    res = decryptFragmentDetailed(fragRaw, keys, {
                      extractSamples,
                      emitFragmentBytes,
                      trexDefaultDuration: opts.trexDefaultDuration,
                      trexDefaultSize: opts.trexDefaultSize,
                    });
                    const retryByDesc = groupSamplesByDesc(res.samples, keys.defaultDescIndex || 1);
                    const retryUnchecked = [...retryByDesc.keys()].filter((d) => !checkedDescs.has(d));
                    recovered = allPlausible(retryByDesc, retryUnchecked);
                    if (recovered) {
                      for (const d of retryUnchecked) checkedDescs.add(d);
                    }
                  }
                }
                if (!recovered) {
                  throw new Error("mp4: decrypted audio samples failed plausibility check");
                }
              } else {
                for (const d of uncheckedDescs) checkedDescs.add(d);
              }
            }
          }
          yield res;
        }
      }
    }
  } finally {
    reader.releaseLock();
  }
}
