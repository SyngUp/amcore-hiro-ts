// Apple's ag_dec.c clamps on the coded scalar, but updates the mean with
// the restored value. They straddle the threshold at 0xffff after a zero run.
export function alacRiceHistory(history: number, coded: number, modifier: number, mult: number): number {
  if (coded > 0xffff) return 0xffff;
  return (history + (coded + modifier) * mult - ((history * mult) >>> 9)) >>> 0;
}
