// Pure-TS port of Kotone movieid.py KDGenMovieId per-word-twist MT19937 PRNG.
import { cryptoRandom } from "../util/rng.js";

export const MT_N = 624;
export const MT_M = 397;
export const MT_MATRIX_A = 0x9908b0dfn;
export const MT_UPPER_MASK = 0x80000000n;
export const MT_LOWER_MASK = 0x7fffffffn;
export const MT_INIT_MULT = 0x6c078965n;
export const MOVIE_ID_XOR = 0x47;

export function mtInitState(seed: number | bigint): Uint32Array {
  const mt = new Uint32Array(MT_N);
  let s = Number(BigInt.asUintN(32, BigInt(seed)));
  mt[0] = s >>> 0;
  for (let i = 1; i < MT_N; i++) {
    const prev = mt[i - 1]!;
    const v = BigInt(MT_INIT_MULT) * BigInt((prev ^ (prev >>> 30)) >>> 0) + BigInt(i);
    mt[i] = Number(BigInt.asUintN(32, v));
  }
  return mt;
}

export function mtTwist(mt: Uint32Array): void {
  const M = 397;
  const N = 624;
  for (let kk = 0; kk < N - M; kk++) {
    const y = (mt[kk]! & 0x80000000) | (mt[kk + 1]! & 0x7fffffff);
    mt[kk] = (mt[kk + M]! ^ (y >>> 1) ^ ((y & 1) !== 0 ? 0x9908b0df : 0)) >>> 0;
  }
  for (let kk = N - M; kk < N - 1; kk++) {
    const y = (mt[kk]! & 0x80000000) | (mt[kk + 1]! & 0x7fffffff);
    mt[kk] = (mt[kk - (N - M)]! ^ (y >>> 1) ^ ((y & 1) !== 0 ? 0x9908b0df : 0)) >>> 0;
  }
  const y = (mt[N - 1]! & 0x80000000) | (mt[0]! & 0x7fffffff);
  mt[N - 1] = (mt[M - 1]! ^ (y >>> 1) ^ ((y & 1) !== 0 ? 0x9908b0df : 0)) >>> 0;
}

export function mtTemper(y: number): number {
  let v = y >>> 0;
  v ^= v >>> 11;
  v ^= (v << 7) & 0x9d2c5680;
  v ^= (v << 15) & 0xefc60000;
  v ^= v >>> 18;
  return v >>> 0;
}

export function mixEntropySeed(arc4Words: readonly number[], gtodPairs: readonly [number, number][]): number {
  if (arc4Words.length !== 3) {
    throw new Error(`Expected 3 arc4random 32-bit words, got ${arc4Words.length}`);
  }
  if (gtodPairs.length !== 2) {
    throw new Error(`Expected 2 gettimeofday (tv_sec, tv_usec) pairs, got ${gtodPairs.length}`);
  }
  let acc = 0x811c9dc5n;
  const mask = 0xffffffffn;
  const words: bigint[] = arc4Words.map((w) => BigInt(w >>> 0) & mask);
  for (const [sec, usec] of gtodPairs) {
    const s = BigInt(Math.trunc(sec));
    const u = BigInt(Math.trunc(usec));
    words.push(s & mask);
    words.push((s >> 32n) & mask);
    words.push(u & mask);
  }
  for (let idx = 0; idx < words.length; idx++) {
    acc ^= (words[idx]! + BigInt(idx) * 0x9e3779b9n) & mask;
    acc = (acc * MT_INIT_MULT + 1n) & mask;
  }
  return Number(BigInt.asUintN(32, acc));
}

export function collectSystemEntropy(
  rand: (n: number) => Uint8Array = cryptoRandom,
): { arc4Words: [number, number, number]; gtodPairs: [[number, number], [number, number]] } {
  const rb = rand(12);
  const view = new DataView(rb.buffer, rb.byteOffset, rb.byteLength);
  const r0 = view.getUint32(0, true);
  const r1 = view.getUint32(4, true);
  const r2 = view.getUint32(8, true);
  const nowNs = () => BigInt(Date.now()) * 1000000n + BigInt(Math.floor(performance.now() * 1000) % 1000000);
  const ns0 = nowNs();
  const ns1 = nowNs();
  const pair = (ns: bigint): [number, number] => [Number(ns / 1000000000n), Number((ns % 1000000000n) / 1000n)];
  return { arc4Words: [r0, r1, r2], gtodPairs: [pair(ns0), pair(ns1)] };
}

export function isValidMovieId(movieId: bigint | number): boolean {
  let v: bigint;
  try {
    v = BigInt(movieId);
  } catch {
    return false;
  }
  if (v < 0n || v > 0xffffffffffffffffn) return false;
  for (let i = 0; i < 8; i++) {
    if (Number((v >> BigInt(56 - 8 * i)) & 0xffn) === 0) return false;
  }
  return true;
}

export interface MovieIdTrace {
  movieId: bigint;
  movieIdHex: string;
  twists: number;
  words: number;
  rejectedZeroBytes: number;
  mtiAfter: number;
}

export interface MovieIdGeneratorOptions {
  seed?: number | bigint;
  arc4Words?: readonly number[];
  gtodPairs?: readonly [number, number][];
  mtState?: readonly number[] | Uint32Array;
  mti?: number;
  rand?: (n: number) => Uint8Array;
}

export class MovieIdGenerator {
  readonly mt: Uint32Array;
  mti: number;
  readonly initialSeed: number | null;

  constructor(opts: MovieIdGeneratorOptions = {}) {
    if (opts.mtState !== undefined) {
      if (opts.mtState.length !== MT_N) {
        throw new Error(`mt_state must have ${MT_N} uint32 words, got ${opts.mtState.length}`);
      }
      this.mt = Uint32Array.from(opts.mtState as ArrayLike<number>, (w) => w >>> 0);
      this.mti = opts.mti ?? 0;
      this.initialSeed = null;
    } else if (opts.seed !== undefined) {
      this.initialSeed = Number(BigInt.asUintN(32, BigInt(opts.seed)));
      this.mt = mtInitState(this.initialSeed);
      this.mti = opts.mti ?? 0;
    } else {
      let arc4 = opts.arc4Words;
      let gtod = opts.gtodPairs;
      if (!arc4 || !gtod) {
        const sys = collectSystemEntropy(opts.rand);
        if (!arc4) arc4 = sys.arc4Words;
        if (!gtod) gtod = sys.gtodPairs;
      }
      this.initialSeed = mixEntropySeed(arc4, gtod as [number, number][]);
      this.mt = mtInitState(this.initialSeed);
      this.mti = opts.mti ?? 0;
    }
  }

  nextMovieIdWithTrace(): MovieIdTrace {
    const out = new Uint8Array(8);
    let pos = 7;
    let twists = 0;
    let words = 0;
    let rejected = 0;
    while (pos >= 0) {
      mtTwist(this.mt);
      twists++;
      if (this.mti >= MT_N) this.mti = 0;
      const w = mtTemper(this.mt[this.mti]!);
      this.mti++;
      words++;
      for (const shift of [0, 8, 16, 24]) {
        const b = ((w >>> shift) & 0xff) ^ MOVIE_ID_XOR;
        if (b === 0) {
          rejected++;
          continue;
        }
        out[pos] = b;
        pos--;
        if (pos < 0) break;
      }
    }
    let movieId = 0n;
    for (const b of out) movieId = (movieId << 8n) | BigInt(b);
    const trace: MovieIdTrace = {
      movieId,
      movieIdHex: `0x${movieId.toString(16).padStart(16, "0")}`,
      twists,
      words,
      rejectedZeroBytes: rejected,
      mtiAfter: this.mti,
    };
    Object.defineProperties(trace, {
      movie_id: { get: () => trace.movieId, enumerable: false },
      movie_id_hex: { get: () => trace.movieIdHex, enumerable: false },
      rejected_zero_bytes: { get: () => trace.rejectedZeroBytes, enumerable: false },
      mti_after: { get: () => trace.mtiAfter, enumerable: false },
    });
    return trace;
  }

  nextMovieId(): bigint {
    return this.nextMovieIdWithTrace().movieId;
  }
}

export function generateMovieId(
  opts: {
    seed?: number | bigint;
    arc4Words?: readonly number[];
    gtodPairs?: readonly [number, number][];
    mtState?: readonly number[] | Uint32Array;
    mti?: number;
    rand?: (n: number) => Uint8Array;
  } = {},
): bigint {
  return new MovieIdGenerator(opts).nextMovieId();
}

export const movieId = {
  MT_N,
  MT_M,
  MT_MATRIX_A,
  MT_UPPER_MASK,
  MT_LOWER_MASK,
  MT_INIT_MULT,
  MOVIE_ID_XOR,
  mtInitState,
  mtTwist,
  mtTemper,
  mixEntropySeed,
  collectSystemEntropy,
  isValidMovieId,
  MovieIdGenerator,
  generateMovieId,
};
