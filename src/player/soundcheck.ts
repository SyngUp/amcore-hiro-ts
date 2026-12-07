// Sound Check loudness normalization (-16 LKFS) with true-peak headroom ceiling
// and perceptual volume curve (aligned with amcore-hiro-go/player).

import {
  SOUND_CHECK_TARGET_LKFS,
  albumSoundCheckGain,
  soundCheckGain,
  type Loudness,
} from "../mp4/loudness.js";

export type SoundCheckMode = "off" | "track" | "album";

export interface SoundCheckResult {
  gainDb: number;
  linearGain: number;
  peakLimited: boolean;
}

/**
 * Computes the Sound Check linear gain multiplier for a track, clamping against
 * linear true-peak headroom so `linearGain * peak <= maxPeak` (preventing digital clipping).
 */
export function computeSoundCheck(
  loudness: Loudness | null | undefined,
  mode: SoundCheckMode,
  opts: { targetLkfs?: number; maxPeak?: number } = {},
): SoundCheckResult {
  if (mode === "off" || !loudness) {
    return { gainDb: 0, linearGain: 1, peakLimited: false };
  }
  const target = opts.targetLkfs ?? SOUND_CHECK_TARGET_LKFS;
  const maxPeak = opts.maxPeak ?? 0.99;

  let gainDb = 0;
  let peak = loudness.peak;

  if (mode === "album" && loudness.album && loudness.album.lkfs !== 0) {
    gainDb = albumSoundCheckGain(loudness, target);
    peak = loudness.album.peak || loudness.peak;
  } else {
    gainDb = soundCheckGain(loudness, target);
  }

  if (gainDb === 0) {
    return { gainDb: 0, linearGain: 1, peakLimited: false };
  }

  let linearGain = Math.pow(10, gainDb / 20);
  let peakLimited = false;

  if (peak > 0 && linearGain * peak > maxPeak) {
    linearGain = maxPeak / peak;
    gainDb = 20 * Math.log10(linearGain);
    peakLimited = true;
  }

  return { gainDb, linearGain, peakLimited };
}

/**
 * Maps a UI slider volume in [0, 1] to a perceptually smooth linear gain multiplier
 * (cubic taper with exact 0 -> 0 and 1 -> 1 endpoints).
 */
export function volumeToLinearGain(volume: number): number {
  const v = Math.max(0, Math.min(1, Number.isFinite(volume) ? volume : 1));
  if (v === 0) return 0;
  if (v === 1) return 1;
  return v * v * v;
}

/**
 * Computes 24 logarithmically-spaced spectrum bands in [0, 1] from an AnalyserNode's
 * frequency bin magnitudes (`getByteFrequencyData`).
 */
export function computeLogSpectrum24(
  fftBytes: Uint8Array,
  sampleRate: number,
  minHz = 32,
  maxHz = 16000,
): Float32Array {
  const bands = new Float32Array(24);
  if (fftBytes.byteLength === 0 || sampleRate <= 0) return bands;
  const nyquist = sampleRate / 2;
  const hi = Math.min(maxHz, nyquist);
  const lo = Math.max(10, Math.min(minHz, hi * 0.5));
  const binHz = nyquist / fftBytes.byteLength;
  const ratio = Math.pow(hi / lo, 1 / 24);

  for (let b = 0; b < 24; b++) {
    const f0 = lo * Math.pow(ratio, b);
    const f1 = f0 * ratio;
    const i0 = Math.max(0, Math.min(fftBytes.byteLength - 1, Math.floor(f0 / binHz)));
    const i1 = Math.max(i0, Math.min(fftBytes.byteLength - 1, Math.ceil(f1 / binHz)));
    let sum = 0;
    let peak = 0;
    for (let i = i0; i <= i1; i++) {
      const v = fftBytes[i]! / 255;
      sum += v;
      if (v > peak) peak = v;
    }
    const avg = sum / (i1 - i0 + 1);
    bands[b] = avg * 0.4 + peak * 0.6;
  }
  return bands;
}
