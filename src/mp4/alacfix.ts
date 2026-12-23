// Pure-TS ALAC magic cookie parser, bitstream terminator inspector/repairer,
// and AMDL/Hiro-compatible AlacBroken diagnostic tag formatter
// (aligned with amcore-hiro-go/mp4/alacfix.go + alac_element.go and Hiro/hiro/alac_repair.py).

import { fromUtf8, u32be, u64be } from "../util/bytes.js";
import { findChild, sampleEntryChildStart } from "./box.js";

export interface AlacParams {
  maxSamplesPerFrame: number;
  sampleSize: number;
  riceHistoryMult: number;
  riceInitialHistory: number;
  riceLimit: number;
  channels: number;
  sampleRate: number;
}

export interface AlacPacketInspection {
  bodyEndBit: number;
  isEscape: boolean;
  hasEndTag: boolean;
  trailingPadBits: number;
  cleanPadding: boolean;
}

export type AlacFrameVerdict = "noEnd" | "hidden" | "oversize";

export interface AlacDamagedFrame {
  /** 1-based packet index in the ALAC stream (subtract 1 for 0-based external tag formats). */
  index: number;
  verdict: AlacFrameVerdict;
}

export interface AlacPackageInfo {
  /** ISO-8601 UTC creation timestamp from moov/mvhd (empty if absent/zero). */
  packagedAt: string;
  /** Packager identifier from moov/udta/swre (empty if absent). */
  packager: string;
}

export interface AlacRepairReport {
  totalPackets: number;
  escapeFrames: number;
  damagedEscapeFrames: number;
  invisibleDamagedFrames: number;
  oversizeFrames: number;
  patchedPackets: number;
  concealedEscapeFrames: number;
  /** 1-based packet indices of damaged escape frames (or patched non-escape frames). */
  damagedFrameIndices: number[];
  /** 1-based packet index and per-frame verdict for each damaged or patched frame. */
  damagedFrames: AlacDamagedFrame[];
  samplesPerFrame: number;
  bitDepth: number;
  sampleRate: number;
  packagedAt: string;
  packager: string;
  /** Honest fidelity flag: false whenever any upstream escape-frame damage was detected. */
  bitPerfect: boolean;
}

/** iTunes freeform key shared across Hiro, AMDL, and am-hook (`----:com.apple.iTunes:AlacBroken`). */
export const MP4_ALAC_BROKEN_KEY = "AlacBroken";

/** Cross-tool cap on listed damaged frames in the `AlacBroken` diagnostic tag. */
export const MAX_ALAC_BROKEN_FRAMES = 32;

const MAC_EPOCH_OFFSET_SEC = 2082844800n;

export function isAlacPacketValid(st: AlacPacketInspection): boolean {
  return st.bodyEndBit >= 0;
}

export function isAlacDamagedEscape(st: AlacPacketInspection): boolean {
  return st.bodyEndBit >= 0 && st.isEscape && (!st.hasEndTag || !st.cleanPadding);
}

export function isAlacInvisibleDamagedEscape(st: AlacPacketInspection): boolean {
  return isAlacDamagedEscape(st) && st.hasEndTag;
}

export function alacNeedsRepair(st: AlacPacketInspection): boolean {
  if (st.bodyEndBit < 0 || st.trailingPadBits < 0) return false;
  if (!st.hasEndTag) return st.trailingPadBits <= 7;
  return st.isEscape && !st.cleanPadding && st.trailingPadBits <= 8;
}

export function isAlacCleanTerminator(st: AlacPacketInspection): boolean {
  if (st.bodyEndBit < 0 || !st.hasEndTag || st.trailingPadBits < 0 || st.trailingPadBits > 8) {
    return false;
  }
  return st.isEscape ? st.cleanPadding : true;
}

export function alacRawPcmBytes(params: AlacParams): number {
  if (!params.maxSamplesPerFrame || !params.channels || !params.sampleSize) return 0;
  return Math.floor((params.maxSamplesPerFrame * params.channels * params.sampleSize) / 8);
}

export function alacPacketVerdict(
  packet: Uint8Array,
  st: AlacPacketInspection,
  params: AlacParams,
): AlacFrameVerdict {
  if (isAlacDamagedEscape(st)) {
    return isAlacInvisibleDamagedEscape(st) ? "hidden" : "noEnd";
  }
  const pcm = alacRawPcmBytes(params);
  if (pcm > 0 && packet.byteLength > pcm) return "oversize";
  return "noEnd";
}

export function createEmptyAlacRepairReport(
  samplesPerFrame = 0,
  bitDepth = 0,
  sampleRate = 0,
  pkg?: Partial<AlacPackageInfo>,
): AlacRepairReport {
  return {
    totalPackets: 0,
    escapeFrames: 0,
    damagedEscapeFrames: 0,
    invisibleDamagedFrames: 0,
    oversizeFrames: 0,
    patchedPackets: 0,
    concealedEscapeFrames: 0,
    damagedFrameIndices: [],
    damagedFrames: [],
    samplesPerFrame,
    bitDepth,
    sampleRate,
    packagedAt: pkg?.packagedAt ?? "",
    packager: pkg?.packager ?? "",
    bitPerfect: true,
  };
}

/** Extracts `packagedAt` (mvhd creation_time) and `packager` (moov/udta/swre) from an MP4/init buffer. */
export function extractAlacPackageInfo(mp4OrInit: Uint8Array): AlacPackageInfo {
  const out: AlacPackageInfo = { packagedAt: "", packager: "" };
  const moov = findChild(mp4OrInit, 0, mp4OrInit.byteLength, "moov");
  if (!moov) return out;
  const mvhd = findChild(mp4OrInit, moov.dataStart, moov.end, "mvhd");
  if (mvhd && mvhd.end - mvhd.dataStart >= 12) {
    const version = mp4OrInit[mvhd.dataStart]!;
    const macSec =
      version === 1 && mvhd.end - mvhd.dataStart >= 12
        ? u64be(mp4OrInit, mvhd.dataStart + 4)
        : BigInt(u32be(mp4OrInit, mvhd.dataStart + 4));
    if (macSec > MAC_EPOCH_OFFSET_SEC) {
      const unixMs = Number((macSec - MAC_EPOCH_OFFSET_SEC) * 1000n);
      if (Number.isFinite(unixMs)) {
        const d = new Date(unixMs);
        if (!Number.isNaN(d.getTime())) {
          out.packagedAt = d.toISOString().replace(/\.\d{3}Z$/, "Z");
        }
      }
    }
  }
  const udta = findChild(mp4OrInit, moov.dataStart, moov.end, "udta");
  if (udta) {
    const swre = findChild(mp4OrInit, udta.dataStart, udta.end, "swre");
    if (swre && swre.end > swre.dataStart) {
      out.packager = fromUtf8(mp4OrInit.subarray(swre.dataStart, swre.end)).replace(/\0+$/g, "").trim();
    }
  }
  return out;
}

export interface FormatAlacBrokenTagOptions {
  endTagRepaired?: boolean;
  concealed?: boolean;
  checkedAt?: Date | null;
  by?: string;
}

function sanitizeAlacTagValue(value: string): string {
  return (value || "")
    .trim()
    .replace(/[;=\r\n]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Formats an AMDL/Hiro/am-hook-compatible `AlacBroken` diagnostic tag string.
 * Returns `""` for clean tracks (no damaged or patched frames).
 * Frame indices in `bad=` are 0-based with frame-start timestamps in seconds to 3 decimals.
 */
export function formatAlacBrokenTag(
  report: AlacRepairReport | null | undefined,
  opts: FormatAlacBrokenTagOptions = {},
): string {
  if (!report) return "";
  const damagedFrames = report.damagedFrames ?? [];
  const totalAffected = Math.max(
    report.damagedEscapeFrames,
    damagedFrames.length,
    report.damagedFrameIndices.length,
    report.patchedPackets,
  );
  if (totalAffected === 0) return "";

  const endTagRepaired = opts.endTagRepaired ?? report.patchedPackets > 0;
  const concealed = opts.concealed ?? report.concealedEscapeFrames > 0;

  let hidden = 0;
  let oversize = 0;
  const entries: Array<{ frame0: number; verdict: AlacFrameVerdict }> = [];
  if (damagedFrames.length > 0) {
    for (const f of damagedFrames) {
      if (f.verdict === "hidden") hidden++;
      else if (f.verdict === "oversize") oversize++;
      entries.push({ frame0: f.index - 1, verdict: f.verdict });
    }
  } else {
    hidden = report.invisibleDamagedFrames;
    oversize = report.oversizeFrames;
    for (const idx1 of report.damagedFrameIndices) {
      entries.push({ frame0: idx1 - 1, verdict: "noEnd" });
    }
  }
  const noEnd = Math.max(0, totalAffected - hidden - oversize);

  const spf = report.samplesPerFrame > 0 ? report.samplesPerFrame : 4096;
  const sampleRate = report.sampleRate;
  const bitDepth = report.bitDepth;

  const badParts: string[] = [];
  for (const entry of entries.slice(0, MAX_ALAC_BROKEN_FRAMES)) {
    if (entry.frame0 < 0) continue;
    if (sampleRate > 0) {
      const sec = ((entry.frame0 * spf) / sampleRate).toFixed(3);
      badParts.push(`#${entry.frame0}@${sec}:${entry.verdict}`);
    } else {
      badParts.push(`#${entry.frame0}:${entry.verdict}`);
    }
  }
  let bad = badParts.join(",");
  if (bad && totalAffected > badParts.length) {
    bad += ",\u2026";
  }

  const fields: string[] = [];
  const add = (key: string, val: string) => {
    if (val) fields.push(`${key}=${val}`);
  };
  add("result", "damaged");
  add("noEnd", String(noEnd));
  add("hidden", String(hidden));
  add("oversize", String(oversize));
  if (report.totalPackets > 0) add("frames", String(report.totalPackets));
  if (report.escapeFrames > 0) add("escapes", String(report.escapeFrames));
  if (bitDepth > 0 && sampleRate > 0) add("format", `${bitDepth}/${sampleRate}`);
  add("bad", bad);
  add("packaged", (report.packagedAt || "").trim());
  add("packager", sanitizeAlacTagValue(report.packager));
  add("endTagRepair", endTagRepaired ? "on" : "off");
  if (concealed) add("conceal", "on");
  if (opts.checkedAt) {
    add("checked", opts.checkedAt.toISOString().replace(/\.\d{3}Z$/, "Z"));
  }
  add("by", sanitizeAlacTagValue(opts.by ?? "amcore-hiro-ts"));
  return fields.join("; ");
}

export function parseAlacCookie(cookie: Uint8Array): AlacParams {
  if (cookie.byteLength < 24) throw new Error("mp4: ALAC config atom too short");
  // Standard fullbox-prefixed 28-byte alac cookie (4B version/flags + 24B config)
  const off = cookie.byteLength >= 28 && u32be(cookie, 0) === 0 ? 4 : 0;
  const maxSamplesPerFrame = u32be(cookie, off);
  const sampleSize = cookie[off + 5]!;
  const riceHistoryMult = cookie[off + 6]!;
  const riceInitialHistory = cookie[off + 7]!;
  const riceLimit = cookie[off + 8]!;
  const channels = cookie[off + 9]!;
  const sampleRate = cookie.byteLength >= off + 24 ? u32be(cookie, off + 20) : 44100;
  if (!maxSamplesPerFrame || !sampleSize || !channels) {
    throw new Error("mp4: invalid ALAC config atom");
  }
  return {
    maxSamplesPerFrame,
    sampleSize,
    riceHistoryMult,
    riceInitialHistory,
    riceLimit,
    channels,
    sampleRate,
  };
}

export function extractAlacParamsFromInit(init: Uint8Array): AlacParams | null {
  const moov = findChild(init, 0, init.byteLength, "moov");
  if (!moov) return null;
  const trak = findChild(init, moov.dataStart, moov.end, "trak");
  if (!trak) return null;
  const mdia = findChild(init, trak.dataStart, trak.end, "mdia");
  if (!mdia) return null;
  const minf = findChild(init, mdia.dataStart, mdia.end, "minf");
  if (!minf) return null;
  const stbl = findChild(init, minf.dataStart, minf.end, "stbl");
  if (!stbl) return null;
  const stsd = findChild(init, stbl.dataStart, stbl.end, "stsd");
  if (!stsd || stsd.end - stsd.dataStart < 16) return null;
  const entry = findChild(init, stsd.dataStart + 8, stsd.end, "alac");
  if (!entry) return null;
  const childStart = sampleEntryChildStart(init, entry.type, entry.dataStart, entry.end);
  if (childStart >= entry.end) return null;
  const direct = findChild(init, childStart, entry.end, "alac");
  if (direct) return parseAlacCookie(init.subarray(direct.dataStart, direct.end));
  const wave = findChild(init, childStart, entry.end, "wave");
  if (wave) {
    const inner = findChild(init, wave.dataStart, wave.end, "alac");
    if (inner) return parseAlacCookie(init.subarray(inner.dataStart, inner.end));
  }
  return null;
}

class BitReader {
  readonly buf: Uint8Array;
  legacyRice: boolean | undefined;
  pos = 0;

  constructor(buf: Uint8Array) {
    this.buf = buf;
  }

  get left(): number {
    return this.buf.byteLength * 8 - this.pos;
  }

  read(n: number): number {
    if (n === 0) return 0;
    if (n < 0 || n > 32 || this.pos + n > this.buf.byteLength * 8) {
      throw new Error("alac: EOF");
    }
    let val = 0;
    let rem = n;
    while (rem > 0) {
      const byteIdx = this.pos >>> 3;
      const bitOff = this.pos & 7;
      const take = Math.min(rem, 8 - bitOff);
      const shift = 8 - bitOff - take;
      const mask = (1 << take) - 1;
      val = (val * (1 << take)) + ((this.buf[byteIdx]! >>> shift) & mask);
      this.pos += take;
      rem -= take;
    }
    return val >>> 0;
  }

  skip(n: number): void {
    if (n < 0 || this.pos + n > this.buf.byteLength * 8) throw new Error("alac: EOF");
    this.pos += n;
  }

  countLeadingOnes(maxBits = 9): number {
    let ones = 0;
    while (ones < maxBits && this.pos < this.buf.byteLength * 8) {
      const bit = (this.buf[this.pos >>> 3]! >>> (7 - (this.pos & 7))) & 1;
      if (bit === 0) {
        this.pos++;
        return ones;
      }
      this.pos++;
      ones++;
    }
    if (ones === maxBits) return ones;
    throw new Error("alac: EOF");
  }
}

function alacLog2(x: number): number {
  return x <= 0 ? 0 : 31 - Math.clz32(x >>> 0);
}

function decodeAlacScalar(r: BitReader, k: number, bps: number): number {
  const ones = r.countLeadingOnes(9);
  if (ones > 8) {
    return r.read(bps);
  }
  let x = ones;
  if (k === 1) return x;
  if (k < 1 || k > 32) throw new Error("alac: invalid k");
  const suffix = r.read(k - 1);
  if (suffix === 0) {
    return ((x << k) - x) >>> 0;
  }
  const extra = r.read(1);
  const full = ((suffix << 1) | extra) >>> 0;
  return (((x << k) - x) + (full - 1)) >>> 0;
}

// Only this boundary distinguishes Apple's ag_dec.c from older FFmpeg.
// Decide once for the whole packet, even if only a prefix is requested.
// Forced scans already have a mode and cannot re-enter detection.
export function alacRiceHistory(
  r: { readonly buf: Uint8Array; legacyRice: boolean | undefined },
  params: AlacParams, history: number, coded: number, modifier: number, mult: number,
): number {
  if (coded > 0xffff) return 0xffff;
  if (coded === 0xffff && modifier !== 0) {
    r.legacyRice ??= !ricePacketCloses(r.buf, params, false) && ricePacketCloses(r.buf, params, true);
    if (r.legacyRice) return 0xffff;
  }
  return (history + (coded + modifier) * mult - ((history * mult) >>> 9)) >>> 0;
}

function ricePacketCloses(packet: Uint8Array, params: AlacParams, legacy: boolean): boolean {
  const { bodyEndBit } = findAlacBodyEnd(packet, params, legacy);
  const remaining = packet.length * 8 - bodyEndBit;
  if (bodyEndBit < 0 || remaining < 3 || remaining > 10) return false;
  const r = new BitReader(packet);
  r.pos = bodyEndBit;
  return r.read(3) === 7 && r.read(remaining - 3) === 0;
}

function skipAlacRice(r: BitReader, samples: number, bps: number, mult: number, params: AlacParams): void {
  let history = params.riceInitialHistory;
  let signModifier = 0;
  const limit = params.riceLimit;
  for (let i = 0; i < samples; i++) {
    let k = alacLog2((history >>> 9) + 3);
    if (k > limit) k = limit;
    const coded = decodeAlacScalar(r, k, bps);
    history = alacRiceHistory(r, params, history, coded, signModifier, mult);
    signModifier = 0;
    if (history < 128 && i + 1 < samples) {
      let k2 = 7 - alacLog2(history) + ((history + 16) >>> 6);
      if (k2 > limit) k2 = limit;
      let blockSize = decodeAlacScalar(r, k2, 16);
      if (blockSize > 0) {
        if (blockSize >= samples - i) {
          if (r.legacyRice) throw new Error("alac: invalid legacy zero run");
          blockSize = samples - i - 1;
        }
        i += blockSize;
      }
      if (blockSize <= 0xffff) signModifier = 1;
      history = 0;
    }
  }
}

function alacEndTagAt(packet: Uint8Array, bodyEndBit: number): boolean {
  const totalBits = packet.byteLength * 8;
  if (bodyEndBit < 0 || bodyEndBit + 3 > totalBits) return false;
  let tag = 0;
  for (let i = 0; i < 3; i++) {
    const bitPos = bodyEndBit + i;
    tag = (tag << 1) | ((packet[bitPos >>> 3]! >>> (7 - (bitPos & 7))) & 1);
  }
  return tag === 0b111;
}

function skipAlacDse(r: BitReader): void {
  r.skip(4); // element_instance_tag
  const byteAlign = r.read(1);
  let count = r.read(8);
  if (count === 255) count += r.read(8);
  if (byteAlign !== 0) {
    const rem = r.pos & 7;
    if (rem !== 0) r.skip(8 - rem);
  }
  r.skip(count * 8);
}

function skipAlacFil(r: BitReader): void {
  let count = r.read(4);
  if (count === 15) count += r.read(8) - 1;
  r.skip(count * 8);
}

function skipAuxiliary(r: BitReader): void {
  while (r.left >= 3) {
    const start = r.pos;
    const tag = r.read(3);
    if (tag === 4) {
      skipAlacDse(r);
    } else if (tag === 6) {
      skipAlacFil(r);
    } else {
      r.pos = start;
      return;
    }
  }
}

// Consumes auxiliary elements after all audio channels. Inside a <= 10-bit tail
// (3-bit ID_END + 0..7 pad bits), a 7-bit empty FIL(0) is only accepted when
// immediately closed by a valid 3-bit ID_END (0b111); otherwise those <= 10 bits
// belong to an overwritten END slot and stay intact for inspection/repair (Go #13).
function skipTrailingAuxiliary(r: BitReader): boolean {
  while (r.left >= 3) {
    if (r.left <= 10) {
      const start = r.pos;
      const tag = r.read(3);
      if (tag === 6) {
        try {
          skipAlacFil(r);
          if (alacEndTagAt(r.buf, r.pos)) return true;
        } catch {
          // fall through and restore
        }
      }
      r.pos = start;
      return true;
    }
    const start = r.pos;
    const tag = r.read(3);
    try {
      if (tag === 4) {
        skipAlacDse(r);
      } else if (tag === 6) {
        skipAlacFil(r);
      } else {
        r.pos = start;
        return true;
      }
    } catch {
      r.pos = start;
      return false;
    }
  }
  return true;
}

function findAlacBodyEnd(packet: Uint8Array, params: AlacParams, legacy?: boolean): { bodyEndBit: number; isEscape: boolean } {
  const r = new BitReader(packet);
  r.legacyRice = legacy;
  let channelsUsed = 0;
  let frameSamples = 0;
  let isEscape = false;
  try {
    while (channelsUsed < params.channels) {
      skipAuxiliary(r);
      if (r.left < 3) return { bodyEndBit: -1, isEscape: false };
      const elem = r.read(3);
      if (elem === 7) return { bodyEndBit: -1, isEscape: false };
      if (elem !== 0 && elem !== 1 && elem !== 3) return { bodyEndBit: -1, isEscape: false };
      const channels = elem === 1 ? 2 : 1;
      if (channelsUsed + channels > params.channels) return { bodyEndBit: -1, isEscape: false };

      // Instance tag (4), reserved (12), partial frame (1), shifted bytes (2), escape (1).
      const flags = r.read(20);
      const extraBits = ((flags >>> 1) & 3) << 3;
      if ((flags & 0xfff0) !== 0 || extraBits === 24) {
        return { bodyEndBit: -1, isEscape: false };
      }
      const hasSize = (flags & 8) !== 0;
      const notCompressed = (flags & 1) !== 0;
      const outputSamples = hasSize ? r.read(32) : params.maxSamplesPerFrame;
      if (!outputSamples || outputSamples > params.maxSamplesPerFrame) {
        return { bodyEndBit: -1, isEscape: false };
      }
      if (channelsUsed !== 0 && frameSamples !== outputSamples) {
        return { bodyEndBit: -1, isEscape: false };
      }
      frameSamples = outputSamples;

      if (notCompressed) {
        isEscape = true;
        r.skip(outputSamples * channels * params.sampleSize);
      } else {
        if (params.riceLimit === 0) return { bodyEndBit: -1, isEscape: false };
        const bps = params.sampleSize - extraBits + channels - 1;
        if (bps < 1 || bps > 32) return { bodyEndBit: -1, isEscape: false };
        const mix = r.read(16);
        const mixBits = (mix >>> 8) & 0xff;
        const mixRes = (mix << 24) >> 24;
        if (channels === 2 && mixRes !== 0 && mixBits > 31) {
          return { bodyEndBit: -1, isEscape: false };
        }
        const mults: number[] = [];
        for (let ch = 0; ch < channels; ch++) {
          r.skip(4); // predictionType
          const lpcQuant = r.read(4);
          const riceMod = r.read(3);
          const lpcOrder = r.read(5);
          // Orders 0 (direct) and 31 (delta) do not use lpcQuant (Go #6).
          if (lpcOrder !== 0 && lpcOrder !== 31 && (lpcQuant === 0 || lpcOrder >= params.maxSamplesPerFrame)) {
            return { bodyEndBit: -1, isEscape: false };
          }
          r.skip(lpcOrder * 16);
          mults.push((riceMod * params.riceHistoryMult) >>> 2);
        }
        if (extraBits) r.skip(outputSamples * channels * extraBits);
        for (let ch = 0; ch < channels; ch++) {
          skipAlacRice(r, outputSamples, bps, mults[ch]!, params);
        }
      }
      channelsUsed += channels;
    }

    const auxOk = skipTrailingAuxiliary(r);
    if (r.left > 10) {
      if (!auxOk || !alacEndTagAt(r.buf, r.pos)) {
        return { bodyEndBit: -1, isEscape: false };
      }
    }
    return { bodyEndBit: r.pos, isEscape };
  } catch {
    return { bodyEndBit: -1, isEscape: false };
  }
}

export function inspectAlacPacket(packet: Uint8Array, params: AlacParams): AlacPacketInspection {
  const { bodyEndBit, isEscape } = findAlacBodyEnd(packet, params);
  const totalBits = packet.byteLength * 8;
  if (bodyEndBit < 0 || bodyEndBit + 3 > totalBits) {
    return { bodyEndBit, isEscape, hasEndTag: false, trailingPadBits: -1, cleanPadding: false };
  }
  const hasEndTag = alacEndTagAt(packet, bodyEndBit);
  const trailingPadBits = totalBits - (bodyEndBit + 3);
  let cleanPadding = trailingPadBits >= 0 && trailingPadBits <= 8;
  if (cleanPadding) {
    for (let bitPos = bodyEndBit + 3; bitPos < totalBits; bitPos++) {
      if (((packet[bitPos >>> 3]! >>> (7 - (bitPos & 7))) & 1) !== 0) {
        cleanPadding = false;
        break;
      }
    }
  }
  return { bodyEndBit, isEscape, hasEndTag, trailingPadBits, cleanPadding };
}

export function patchAlacPacketTerminator(packet: Uint8Array, bodyEndBit: number): boolean {
  const totalBits = packet.byteLength * 8;
  if (bodyEndBit < 0 || bodyEndBit + 3 > totalBits) return false;
  for (let i = 0; i < 3; i++) {
    const bitPos = bodyEndBit + i;
    packet[bitPos >>> 3] = packet[bitPos >>> 3]! | (1 << (7 - (bitPos & 7)));
  }
  const padStart = bodyEndBit + 3;
  let byteIdx = padStart >>> 3;
  const bitInByte = padStart & 7;
  if (bitInByte !== 0) {
    packet[byteIdx] = packet[byteIdx]! & ((0xff << (8 - bitInByte)) & 0xff);
    byteIdx++;
  }
  for (let i = byteIdx; i < packet.byteLength; i++) packet[i] = 0;
  return true;
}

/**
 * Inspects and repairs a single ALAC sample in-place when its TYPE_END (0b111) is missing
 * or an escape frame has dirty trailing pad bits. Returns true if patched.
 */
export function repairAlacSampleInPlace(sample: Uint8Array, params: AlacParams): boolean {
  const st = inspectAlacPacket(sample, params);
  if (alacNeedsRepair(st)) {
    return patchAlacPacketTerminator(sample, st.bodyEndBit);
  }
  return false;
}
