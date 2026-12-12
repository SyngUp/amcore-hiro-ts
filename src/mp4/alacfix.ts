// Pure-TS ALAC magic cookie parser and bitstream terminator inspector/repairer
// (ported from amcore-hiro-go/mp4/alacfix.go).

import { u32be } from "../util/bytes.js";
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

export interface AlacRepairReport {
  totalPackets: number;
  escapeFrames: number;
  damagedEscapeFrames: number;
  invisibleDamagedFrames: number;
  patchedPackets: number;
  concealedEscapeFrames: number;
  /** 1-based packet indices of damaged escape frames (or patched non-escape frames). */
  damagedFrameIndices: number[];
  samplesPerFrame: number;
  /** Honest fidelity flag: false whenever any upstream escape-frame damage was detected. */
  bitPerfect: boolean;
}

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
  if (!st.hasEndTag) return true;
  return st.isEscape && !st.cleanPadding && st.trailingPadBits <= 8;
}

export function isAlacCleanTerminator(st: AlacPacketInspection): boolean {
  if (st.bodyEndBit < 0 || !st.hasEndTag || st.trailingPadBits < 0 || st.trailingPadBits > 8) {
    return false;
  }
  return st.isEscape ? st.cleanPadding : true;
}

export function createEmptyAlacRepairReport(samplesPerFrame = 0): AlacRepairReport {
  return {
    totalPackets: 0,
    escapeFrames: 0,
    damagedEscapeFrames: 0,
    invisibleDamagedFrames: 0,
    patchedPackets: 0,
    concealedEscapeFrames: 0,
    damagedFrameIndices: [],
    samplesPerFrame,
    bitPerfect: true,
  };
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

function findAlacBodyEnd(packet: Uint8Array, params: AlacParams, legacy?: boolean): { bodyEndBit: number; isEscape: boolean } {
  const r = new BitReader(packet);
  r.legacyRice = legacy;
  let channelsUsed = 0;
  let lastEnd = -1;
  let isEscape = false;
  try {
    while (r.left >= 3) {
      const elem = r.read(3);
      if (elem === 7) return { bodyEndBit: legacy === undefined ? r.pos - 3 : -1, isEscape };
      if (elem > 1 && elem !== 3) return { bodyEndBit: -1, isEscape: false };
      const channels = elem === 1 ? 2 : 1;
      r.skip(16);
      const hasSize = r.read(1);
      const extraBits = r.read(2) << 3;
      const bps = params.sampleSize - extraBits + channels - 1;
      if (bps < 1 || bps > 32) return { bodyEndBit: -1, isEscape: false };
      const notCompressed = r.read(1);
      const outputSamples = hasSize ? r.read(32) : params.maxSamplesPerFrame;
      if (!outputSamples || outputSamples > params.maxSamplesPerFrame) {
        return { bodyEndBit: -1, isEscape: false };
      }
      if (notCompressed) {
        isEscape = true;
        r.skip(outputSamples * channels * params.sampleSize);
      } else {
        r.skip(16); // interlacingShift + interlacingLeftweight
        const mults: number[] = [];
        for (let ch = 0; ch < channels; ch++) {
          r.skip(4); // predictionType
          const lpcQuant = r.read(4);
          const riceMod = r.read(3);
          const lpcOrder = r.read(5);
          if (lpcQuant === 0 || lpcOrder >= params.maxSamplesPerFrame) {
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
      lastEnd = r.pos;
      channelsUsed += channels;
      if (legacy !== undefined && channelsUsed > params.channels) return { bodyEndBit: -1, isEscape: false };
      if (channelsUsed >= params.channels) return { bodyEndBit: lastEnd, isEscape };
    }
  } catch {
    return { bodyEndBit: -1, isEscape: false };
  }
  return { bodyEndBit: lastEnd, isEscape };
}

export function inspectAlacPacket(packet: Uint8Array, params: AlacParams): AlacPacketInspection {
  const { bodyEndBit, isEscape } = findAlacBodyEnd(packet, params);
  const totalBits = packet.byteLength * 8;
  if (bodyEndBit < 0 || bodyEndBit + 3 > totalBits) {
    return { bodyEndBit, isEscape, hasEndTag: false, trailingPadBits: -1, cleanPadding: false };
  }
  let endTag = 0;
  for (let i = 0; i < 3; i++) {
    const bitPos = bodyEndBit + i;
    const bit = (packet[bitPos >>> 3]! >>> (7 - (bitPos & 7))) & 1;
    endTag = (endTag << 1) | bit;
  }
  const hasEndTag = endTag === 0b111;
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
  if (st.bodyEndBit < 0 || st.trailingPadBits < 0) return false;
  if (!st.hasEndTag || (st.isEscape && !st.cleanPadding && st.trailingPadBits <= 8)) {
    return patchAlacPacketTerminator(sample, st.bodyEndBit);
  }
  return false;
}
