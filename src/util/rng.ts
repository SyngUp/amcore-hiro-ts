// Synchronous randomness source for protocol builders and deterministic golden parity tests.

export type RandomSource = (n: number) => Uint8Array;

export const cryptoRandom: RandomSource = (n) => {
  const out = new Uint8Array(n);
  for (let o = 0; o < n; o += 65536) {
    crypto.getRandomValues(out.subarray(o, Math.min(n, o + 65536)));
  }
  return out;
};

/**
 * Deterministic byte stream shared with Go golden generators:
 * byte i = (i * 31 + seed * 17 + 7) & 0xff.
 */
export function goldenStream(seed = 0): RandomSource {
  let i = 0;
  return (n) => {
    const out = new Uint8Array(n);
    for (let k = 0; k < n; k++, i++) out[k] = (i * 31 + seed * 17 + 7) & 0xff;
    return out;
  };
}
