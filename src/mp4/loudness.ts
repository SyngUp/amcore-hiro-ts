// ISO/IEC 14496-12 loudness metadata (moov/trak/udta/ludt -> tlou / alou)
// (1:1 port of amcore-hiro-go/mp4/loudness.go).

import { u16be } from "../util/bytes.js";
import { findChild } from "./box.js";

export const SOUND_CHECK_TARGET_LKFS = -16.0;
const PROGRAM_LOUDNESS = 1;

export interface Loudness {
  lkfs: number;
  peak: number;
  album?: Loudness;
}

export function soundCheckGain(loudness: Loudness | null | undefined, targetLkfs = SOUND_CHECK_TARGET_LKFS): number {
  if (!loudness || loudness.lkfs === 0) return 0;
  return targetLkfs - loudness.lkfs;
}

export function albumSoundCheckGain(loudness: Loudness | null | undefined, targetLkfs = SOUND_CHECK_TARGET_LKFS): number {
  return soundCheckGain(loudness?.album, targetLkfs);
}

export function parseLoudnessBox(payload: Uint8Array): { loudness: Loudness; ok: boolean } {
  if (payload.byteLength < 4) return { loudness: { lkfs: 0, peak: 0 }, ok: false };
  const version = payload[0]!;
  let off = 4;
  let sets = 1;
  if (version >= 1) {
    if (off + 1 > payload.byteLength) return { loudness: { lkfs: 0, peak: 0 }, ok: false };
    sets = payload[off++]! & 0x3f;
  }
  for (let s = 0; s < sets; s++) {
    let eq = 0;
    if (version >= 1) {
      if (off + 1 > payload.byteLength) return { loudness: { lkfs: 0, peak: 0 }, ok: false };
      eq = payload[off++]! & 0x3f;
    }
    if (off + 7 > payload.byteLength) return { loudness: { lkfs: 0, peak: 0 }, ok: false };
    const ids = u16be(payload, off);
    const downmix = (ids >>> 6) & 0x7f;
    const drc = ids & 0x3f;
    const peaks = (payload[off + 2]! << 16) | (payload[off + 3]! << 8) | payload[off + 4]!;
    const samplePeak = peaks >>> 12;
    const truePeak = peaks & 0xfff;
    const count = payload[off + 6]!;
    off += 7;
    if (off + 3 * count > payload.byteLength) return { loudness: { lkfs: 0, peak: 0 }, ok: false };

    let lkfs = 0;
    for (let i = 0; i < count; i++) {
      if (payload[off + 3 * i] === PROGRAM_LOUDNESS) {
        lkfs = -57.75 + 0.25 * payload[off + 3 * i + 1]!;
      }
    }
    off += 3 * count;
    if (eq !== 0 || downmix !== 0 || drc !== 0) continue;

    let peak = 0;
    if (truePeak !== 0) peak = Math.pow(10, (20 - truePeak / 32) / 20);
    else if (samplePeak !== 0) peak = Math.pow(10, (20 - samplePeak / 32) / 20);

    return { loudness: { lkfs, peak }, ok: lkfs !== 0 || peak !== 0 };
  }
  return { loudness: { lkfs: 0, peak: 0 }, ok: false };
}

/**
 * Extracts track loudness (tlou) and album loudness (alou) from an MP4 init segment (ftyp+moov).
 */
export function readLoudness(head: Uint8Array): { loudness: Loudness; ok: boolean } {
  const result: Loudness = { lkfs: 0, peak: 0, album: { lkfs: 0, peak: 0 } };
  let start = 0;
  let end = head.byteLength;
  for (const typ of ["moov", "trak", "udta", "ludt"]) {
    const child = findChild(head, start, end, typ);
    if (!child) return { loudness: result, ok: false };
    start = child.dataStart;
    end = child.end;
  }
  const alou = findChild(head, start, end, "alou");
  if (alou) {
    result.album = parseLoudnessBox(head.subarray(alou.dataStart, alou.end)).loudness;
  }
  const tlou = findChild(head, start, end, "tlou");
  if (!tlou) return { loudness: result, ok: false };
  const track = parseLoudnessBox(head.subarray(tlou.dataStart, tlou.end));
  result.lkfs = track.loudness.lkfs;
  result.peak = track.loudness.peak;
  return { loudness: result, ok: track.ok };
}
