// Streaming fMP4 init transformer and FairPlay cbcs fragment decryptor.
// Supports three consumption modes:
//   - "samples": yields decrypted raw audio samples + durations (zero remux overhead for player)
//   - "passthrough" / "refragment": yields clean decrypted fMP4 fragments (stripped senc/saiz/saio)
// Includes first-fragment plausibility verification with automatic key-refresh callback,
// plus tfdt timestamp rebasing for continuous live radio CMAF streams.

import { Aes128CbcDecrypter } from "../crypto/aes.js";
import { concat, putU32be, putU64be, u32be, u64be } from "../util/bytes.js";
import { Mp4BoxChunker, eachBox, findChild, writeBox, type Box } from "./box.js";
import type { PlausibilityCheckFn } from "./plausible.js";

const SIMPLE_CONTAINERS = new Set(["moov", "trak", "mdia", "minf", "stbl", "edts", "dinf", "mvex", "udta", "wave"]);
const REMOVE_EVERYWHERE = new Set(["pssh"]);
const td = new TextDecoder();

function extractFrma(buf: Uint8Array, sinf: Box): string {
  let codec = "";
  eachBox(buf, sinf.dataStart, sinf.end, (b) => {
    if (b.type === "frma" && b.end - b.dataStart >= 4) {
      codec = td.decode(buf.subarray(b.dataStart, b.dataStart + 4));
    }
  });
  return codec || "alac";
}

function transformChildren(buf: Uint8Array, start: number, end: number): Uint8Array {
  const parts: Uint8Array[] = [];
  eachBox(buf, start, end, (b) => {
    const x = transformBox(buf, b);
    if (x) parts.push(x);
  });
  return concat(...parts);
}

function transformAudioEntry(buf: Uint8Array, b: Box): Uint8Array {
  const childStart = b.start + 36;
  let codec = "alac";
  const children: Uint8Array[] = [];
  if (childStart < b.end) {
    eachBox(buf, childStart, b.end, (ch) => {
      if (ch.type === "sinf") {
        codec = extractFrma(buf, ch);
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
    parts.push(entry.type === "enca" ? transformAudioEntry(buf, entry) : buf.slice(entry.start, entry.end));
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

function patchDurations(out: Uint8Array, seconds: number): void {
  if (!(seconds > 0)) return;
  let movieTimescale = 0;
  const walk = (start: number, end: number): void => {
    eachBox(out, start, end, (b) => {
      if (b.type === "mvhd" && out[b.dataStart] === 0) {
        movieTimescale = u32be(out, b.dataStart + 12);
        putU32be(out, b.dataStart + 16, Math.round(seconds * movieTimescale));
      } else if (b.type === "mdhd" && out[b.dataStart] === 0) {
        const ts = u32be(out, b.dataStart + 12);
        putU32be(out, b.dataStart + 16, Math.round(seconds * ts));
      } else if (b.type === "tkhd" && out[b.dataStart] === 0 && movieTimescale) {
        putU32be(out, b.dataStart + 20, Math.round(seconds * movieTimescale));
      } else if (SIMPLE_CONTAINERS.has(b.type)) {
        walk(b.dataStart, b.end);
      }
    });
  };
  walk(0, out.length);
}

/** Strips sinf/pssh/seig/seam from an init segment and restores plaintext codec sample entry. */
export function transformInitSegment(init: Uint8Array, durationSeconds = 0): Uint8Array {
  const parts: Uint8Array[] = [];
  eachBox(init, 0, init.length, (b) => {
    const x = transformBox(init, b);
    if (x) parts.push(x);
  });
  const out = concat(...parts);
  patchDurations(out, durationSeconds);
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
}

export interface DecryptedSample {
  data: Uint8Array;
  duration: number;
  compositionOffset: number;
}

export interface DecryptedFragmentResult {
  /** Clean decrypted fMP4 bytes (styp? + moof + mdat), always populated for passthrough/refragment. */
  fragmentBytes?: Uint8Array;
  /** Individual decrypted audio frames in order (populated when extractSamples is true). */
  samples: DecryptedSample[];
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

interface ParsedTraf {
  descIndex: number;
  defaultSampleDuration: number;
  defaultSampleSize: number;
  baseDecodeTime: bigint;
  sampleSizes: number[];
  sampleDurations: number[];
  sampleCtos: number[];
}

function parseTfhd(buf: Uint8Array, b: Box): { descIndex: number; defaultDuration: number; defaultSize: number } {
  const p = b.dataStart;
  const flags = u32be(buf, p) & 0xffffff;
  let q = p + 8;
  let descIndex = 0;
  let defaultDuration = 0;
  let defaultSize = 0;
  if (flags & 0x000001) q += 8;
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
  return { descIndex, defaultDuration, defaultSize };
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
): { sizes: number[]; durations: number[]; ctos: number[] } {
  const p = b.dataStart;
  const flags = u32be(buf, p) & 0xffffff;
  const count = u32be(buf, p + 4);
  let q = p + 8;
  if (flags & 0x000001) q += 4;
  if (flags & 0x000004) q += 4;
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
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
  return { sizes, durations, ctos };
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
  const samples: DecryptedSample[] = [];
  let pendingTrafList: ParsedTraf[] | null = null;
  let baseDecodeTime = 0n;
  let totalDuration = 0n;

  for (const b of boxes) {
    if (b.type === "moof") {
      const trafs: ParsedTraf[] = [];
      const moofChildren: Uint8Array[] = [];
      eachBox(fragment, b.dataStart, b.end, (child) => {
        if (child.type !== "traf") {
          if (emitBytes) moofChildren.push(fragment.slice(child.start, child.end));
          return;
        }
        let descIndex = 0;
        let defaultDur = opts.trexDefaultDuration ?? 0;
        let defaultSz = opts.trexDefaultSize ?? 0;
        let tfdtVal = 0n;
        const sizes: number[] = [];
        const durations: number[] = [];
        const ctos: number[] = [];
        const trafParts: Uint8Array[] = [];

        eachBox(fragment, child.dataStart, child.end, (tb) => {
          if (tb.type === "senc" || tb.type === "saiz" || tb.type === "saio") return;
          if (tb.type === "tfhd") {
            const x = parseTfhd(fragment, tb);
            descIndex = x.descIndex;
            if (x.defaultDuration) defaultDur = x.defaultDuration;
            if (x.defaultSize) defaultSz = x.defaultSize;
          } else if (tb.type === "tfdt") {
            tfdtVal = parseTfdt(fragment, tb);
          } else if (tb.type === "trun") {
            const tr = parseTrunSamples(fragment, tb, defaultDur, defaultSz);
            sizes.push(...tr.sizes);
            durations.push(...tr.durations);
            ctos.push(...tr.ctos);
          }
          if (emitBytes) trafParts.push(fragment.slice(tb.start, tb.end));
        });
        if (trafs.length === 0) baseDecodeTime = tfdtVal;
        trafs.push({
          descIndex,
          defaultSampleDuration: defaultDur,
          defaultSampleSize: defaultSz,
          baseDecodeTime: tfdtVal,
          sampleSizes: sizes,
          sampleDurations: durations,
          sampleCtos: ctos,
        });
        if (emitBytes) moofChildren.push(writeBox("traf", concat(...trafParts)));
      });

      if (emitBytes) {
        let moof = writeBox("moof", concat(...moofChildren));
        if (opts.rebaseTfdt !== undefined) {
          moof = rebaseFragmentTfdt(moof, opts.rebaseTfdt);
          baseDecodeTime = opts.rebaseTfdt;
        }
        const localPositions: number[] = [];
        eachBox(moof, 8, moof.length, (child) => {
          if (child.type !== "traf") return;
          eachBox(moof, child.dataStart, child.end, (tb) => {
            if (tb.type === "tfhd") {
              const flags = u32be(moof, tb.dataStart) & 0xffffff;
              if (flags & 2) {
                let pos = tb.dataStart + 8;
                if (flags & 1) pos += 8;
                putU32be(moof, pos, 1);
              }
            }
            if (tb.type === "trun") {
              const flags = u32be(moof, tb.dataStart) & 0xffffff;
              if (flags & 1) localPositions.push(tb.dataStart + 8);
            }
          });
        });
        const finalDataOffset = moof.length + 8;
        for (const pos of localPositions) putU32be(moof, pos, finalDataOffset);
        outBoxes.push(moof);
      }
      pendingTrafList = trafs;
      continue;
    }

    if (b.type === "mdat") {
      if (!pendingTrafList) throw new Error("mp4: mdat without preceding moof");
      const payload = fragment.slice(b.dataStart, b.end);
      let pos = 0;
      for (const traf of pendingTrafList) {
        const effectiveDesc = traf.descIndex || keys.defaultDescIndex || 1;
        const km = keys.byDescIndex.get(effectiveDesc) ?? keys.fallback;
        const dec = decryptorFor(km);
        for (let i = 0; i < traf.sampleSizes.length; i++) {
          const sz = traf.sampleSizes[i]!;
          const dur = traf.sampleDurations[i] ?? traf.defaultSampleDuration;
          const cto = traf.sampleCtos[i] ?? 0;
          if (pos + sz > payload.length) {
            throw new Error(`mp4: sample overruns mdat (${pos}+${sz}>${payload.length})`);
          }
          const aligned = sz & ~15;
          if (aligned > 0) {
            const sub = payload.subarray(pos, pos + aligned);
            dec.decryptBlocks(km.iv, sub, sub, aligned);
          }
          if (extractSamples) {
            samples.push({
              data: payload.subarray(pos, pos + sz),
              duration: dur,
              compositionOffset: cto,
            });
          }
          totalDuration += BigInt(dur);
          pos += sz;
        }
      }
      if (emitBytes) outBoxes.push(writeBox("mdat", payload));
      pendingTrafList = null;
      continue;
    }

    if (emitBytes) outBoxes.push(fragment.slice(b.start, b.end));
  }

  return {
    fragmentBytes: emitBytes ? concat(...outBoxes) : undefined,
    samples,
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
  /** Called once if the first decrypted fragment fails plausibility check; return refreshed keyset to retry. */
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
  let checkedPlausibility = false;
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

          if (!checkedPlausibility && opts.plausibilityCheck && res.samples.length > 0) {
            checkedPlausibility = true;
            const rawSamples = res.samples.map((s) => s.data);
            if (!opts.plausibilityCheck(rawSamples)) {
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
                }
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
