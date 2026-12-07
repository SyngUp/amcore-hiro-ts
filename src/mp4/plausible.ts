// First-fragment key plausibility checks (1:1 port of amcore-hiro-go/mp4/plausible.go).
// Detects wrong/stale FairPlay keys before emitting audio so KeyStore can evict and refresh once.

export const DEFAULT_PLAUSIBLE_SAMPLE_COUNT = 8;
export const MIN_ENCRYPTED_SAMPLE_LEN = 16;

export function plausibleALAC(sample: Uint8Array): boolean {
  if (sample.byteLength < 3) return false;
  const b0 = sample[0]!;
  const b1 = sample[1]!;
  const b2 = sample[2]!;
  const element = b0 >>> 5;
  const instance = (b0 >>> 1) & 0x0f;
  const unused = ((b0 & 1) << 11) | (b1 << 3) | (b2 >>> 5);
  return (element === 0 || element === 1) && instance === 0 && unused === 0;
}

export function plausibleAAC(sample: Uint8Array): boolean {
  if (sample.byteLength < 1) return false;
  const b0 = sample[0]!;
  const element = b0 >>> 5;
  const instance = (b0 >>> 1) & 0x0f;
  return (element === 0 || element === 1) && instance === 0;
}

export type PlausibilityCheckFn = (samples: Uint8Array[]) => boolean;

export function plausibleSamples(predicate: (sample: Uint8Array) => boolean): PlausibilityCheckFn {
  return (samples: Uint8Array[]): boolean => {
    let checked = 0;
    for (const s of samples) {
      if (checked === DEFAULT_PLAUSIBLE_SAMPLE_COUNT) break;
      if (s.byteLength < MIN_ENCRYPTED_SAMPLE_LEN) continue;
      if (!predicate(s)) return false;
      checked++;
    }
    return true;
  };
}

export function plausibilityChecker(codec: string): PlausibilityCheckFn | null {
  switch (codec.trim().toLowerCase()) {
    case "alac":
      return plausibleSamples(plausibleALAC);
    case "aac":
    case "mp4a":
    case "aac-lc":
    case "aac-he":
    case "he-aac":
    case "he":
      return plausibleSamples(plausibleAAC);
    default:
      return null;
  }
}
