// Pure-TS ALAC damaged escape-frame concealment using bilateral 2x2 VAR(16) with
// residual covariance (stereo) and two-sided/causal ridge AR(24) fallback (mono).
// Aligned with Hiro (hiro/alac_repair.py, acf7572) and amcore-hiro-go/mp4/alac_conceal.go.

import {
  alacNeedsRepair,
  alacPacketVerdict,
  alacRiceHistory,
  createEmptyAlacRepairReport,
  inspectAlacPacket,
  isAlacDamagedEscape,
  isAlacInvisibleDamagedEscape,
  patchAlacPacketTerminator,
  type AlacPackageInfo,
  type AlacParams,
  type AlacRepairReport,
} from "./alacfix.js";

const CONCEAL_AR_HALF_ORDER = 24;
const CONCEAL_AR_TRAIN_WIN = 512;
const CONCEAL_VAR_ORDER = 16;
const CONCEAL_VAR_HALF_WIN = 512;
const CONCEAL_MIN_ESCAPE_LEN = 64;

/** Known little-endian uint32 glibc heap chunk-size signatures seen in damaged escape tails. */
export const KNOWN_ALAC_CHUNK_SIZE_LE32 = new Set([0x4010, 0x6010, 0x8010, 0x8050]);

function signExtend(val: number, bits: number): number {
  const shift = 32 - bits;
  return (val << shift) >> shift;
}

function clampInt(v: number, lo: number, hi: number): number {
  return v < lo ? lo : v > hi ? hi : v;
}

class ExactBitReader {
  legacyRice: boolean | undefined;
  readonly buf: Uint8Array;
  readonly totalBits: number;
  pos = 0;

  constructor(buf: Uint8Array) {
    this.buf = buf;
    this.totalBits = buf.byteLength * 8;
  }

  read(n: number): number {
    if (n === 0) return 0;
    if (n < 0 || n > 32 || this.pos + n > this.totalBits) throw new Error("alac: EOF");
    let val = 0;
    let rem = n;
    while (rem > 0) {
      const byteIdx = this.pos >>> 3;
      const bitOff = this.pos & 7;
      const take = Math.min(rem, 8 - bitOff);
      const shift = 8 - bitOff - take;
      const mask = (1 << take) - 1;
      val = val * (1 << take) + ((this.buf[byteIdx]! >>> shift) & mask);
      this.pos += take;
      rem -= take;
    }
    return val >>> 0;
  }

  readSigned(bits: number): number {
    return signExtend(this.read(bits), bits);
  }

  skip(n: number): void {
    if (n < 0 || this.pos + n > this.totalBits) throw new Error("alac: EOF");
    this.pos += n;
  }

  countLeadingOnes(maxBits = 9): number {
    let ones = 0;
    while (ones < maxBits && this.pos < this.totalBits) {
      const bit = (this.buf[this.pos >>> 3]! >>> (7 - (this.pos & 7))) & 1;
      this.pos++;
      if (bit === 0) return ones;
      ones++;
    }
    if (ones === maxBits) return ones;
    throw new Error("alac: EOF");
  }
}

function writeBits(buf: Uint8Array, bitPos: number, val: number, nBits: number): void {
  for (let i = nBits - 1; i >= 0; i--) {
    const p = bitPos + (nBits - 1 - i);
    const byteIdx = p >>> 3;
    const shift = 7 - (p & 7);
    const bit = (val >>> i) & 1;
    if (bit) buf[byteIdx] = buf[byteIdx]! | (1 << shift);
    else buf[byteIdx] = buf[byteIdx]! & ~(1 << shift);
  }
}

function alacLog2(x: number): number {
  return x <= 0 ? 0 : 31 - Math.clz32(x >>> 0);
}

function decodeScalarExact(r: ExactBitReader, k: number, bps: number): number {
  const ones = r.countLeadingOnes(9);
  if (ones > 8) return r.read(bps);
  if (k === 1) return ones;
  if (k < 1 || k > 32) throw new Error("alac: invalid k");
  const suffix = r.read(k - 1);
  if (suffix === 0) return ((ones << k) - ones) >>> 0;
  const extra = r.read(1);
  const full = ((suffix << 1) | extra) >>> 0;
  return (((ones << k) - ones) + (full - 1)) >>> 0;
}

function decodeRicePrefix(
  r: ExactBitReader,
  totalSamples: number,
  keepSamples: number,
  bps: number,
  riceMult: number,
  params: AlacParams,
): Int32Array {
  const out = new Int32Array(keepSamples);
  let history = params.riceInitialHistory >>> 0;
  let signModifier = 0;
  const limit = params.riceLimit;
  if (limit < 1 || limit > 32) throw new Error(`alac: bad rice limit ${limit}`);

  for (let i = 0; i < totalSamples; i++) {
    let k = alacLog2((history >>> 9) + 3);
    if (k > limit) k = limit;
    const coded = decodeScalarExact(r, k, bps);
    history = alacRiceHistory(r, params, history, coded, signModifier, riceMult);
    const x = (coded + signModifier) >>> 0;
    signModifier = 0;

    if (i < keepSamples) {
      out[i] = (x & 1) !== 0 ? -((x + 1) >>> 1) : x >>> 1;
    }

    if (history < 128 && i + 1 < totalSamples) {
      const hLog = history !== 0 ? alacLog2(history) : 0;
      let k2 = 7 - hLog + ((history + 16) >>> 6);
      if (k2 > limit) k2 = limit;
      let blockSize = decodeScalarExact(r, k2, 16);
      if (blockSize > 0) {
        if (blockSize >= totalSamples - i) blockSize = totalSamples - i - 1;
        i += blockSize;
      }
      if (blockSize <= 0xffff) signModifier = 1;
      history = 0;
    }
  }
  return out;
}

function alacLpcPredict(errBuf: Int32Array, coefs: Int16Array, lpcQuant: number, bps: number): Int32Array {
  const n = errBuf.length;
  const out = new Int32Array(n);
  if (n === 0) return out;
  const order = coefs.length;
  out[0] = signExtend(errBuf[0]!, bps);
  if (order === 0) {
    for (let i = 1; i < n; i++) out[i] = signExtend(errBuf[i]!, bps);
    return out;
  }
  if (order === 31) {
    for (let i = 1; i < n; i++) out[i] = signExtend(out[i - 1]! + errBuf[i]!, bps);
    return out;
  }
  const c = new Int16Array(coefs);
  const lim = Math.min(order + 1, n);
  for (let i = 1; i < lim; i++) out[i] = signExtend(out[i - 1]! + errBuf[i]!, bps);

  const half = 1 << (lpcQuant - 1);
  for (let i = order + 1; i < n; i++) {
    const d = out[i - order - 1]!;
    let sum = half;
    for (let j = 0; j < order; j++) {
      sum += (out[i - 1 - j]! - d) * c[j]!;
    }
    const val = d + (sum >> lpcQuant) + errBuf[i]!;
    out[i] = signExtend(val, bps);

    let e = errBuf[i]!;
    if (e > 0) {
      for (let j = 0; j < order && e > 0; j++) {
        const dd = d - out[i - order + j]!;
        const sgn = dd > 0 ? 1 : dd < 0 ? -1 : 0;
        c[order - 1 - j] = c[order - 1 - j]! - sgn;
        if (sgn !== 0) e -= ((dd * sgn) >> lpcQuant) * (j + 1);
      }
    } else if (e < 0) {
      for (let j = 0; j < order && e < 0; j++) {
        const dd = d - out[i - order + j]!;
        const sgn = dd > 0 ? -1 : dd < 0 ? 1 : 0;
        c[order - 1 - j] = c[order - 1 - j]! - sgn;
        if (sgn !== 0) e -= ((dd * sgn) >> lpcQuant) * (j + 1);
      }
    }
  }
  return out;
}

function readAlacEscapePcm(
  packet: Uint8Array,
  params: AlacParams,
): { left: Int32Array; right: Int32Array | null; channels: number; bodyStartBit: number } | null {
  try {
    const r = new ExactBitReader(packet);
    const elem = r.read(3);
    if (elem !== 0 && elem !== 1) return null;
    const channels = elem === 1 ? 2 : 1;
    r.skip(16);
    const hasSize = r.read(1);
    const extraBytes = r.read(2);
    if (extraBytes !== 0) return null;
    const notCompressed = r.read(1);
    if (!notCompressed) return null;
    const totalSamples = hasSize ? r.read(32) : params.maxSamplesPerFrame;
    if (totalSamples < CONCEAL_MIN_ESCAPE_LEN || totalSamples > params.maxSamplesPerFrame) return null;
    const bodyStartBit = r.pos;
    const sampleBits = params.sampleSize;
    const left = new Int32Array(totalSamples);
    const right = channels === 2 ? new Int32Array(totalSamples) : null;
    for (let i = 0; i < totalSamples; i++) {
      left[i] = r.readSigned(sampleBits);
      if (right) right[i] = r.readSigned(sampleBits);
    }
    return { left, right, channels, bodyStartBit };
  } catch {
    return null;
  }
}

/**
 * Decodes the first `maxKeep` PCM samples of an ALAC packet (compressed or escape, mono or stereo).
 * Always consumes the 16-bit interlacing header unconditionally for compressed frames (Hiro acf7572).
 */
export function decodeAlacPacketPrefix(
  packet: Uint8Array,
  params: AlacParams,
  maxKeep: number,
): { left: Int32Array; right: Int32Array | null; channels: number } | null {
  try {
    const r = new ExactBitReader(packet);
    const elem = r.read(3);
    if (elem !== 0 && elem !== 1) return null;
    const channels = elem === 1 ? 2 : 1;
    r.skip(16);
    const hasSize = r.read(1);
    const extraBits = r.read(2) << 3;
    const notCompressed = r.read(1);
    const totalSamples = hasSize ? r.read(32) : params.maxSamplesPerFrame;
    if (!totalSamples || totalSamples > params.maxSamplesPerFrame) return null;
    const keep = Math.min(maxKeep, totalSamples);
    const sampleBits = params.sampleSize;

    if (notCompressed) {
      const left = new Int32Array(keep);
      const right = channels === 2 ? new Int32Array(keep) : null;
      for (let i = 0; i < keep; i++) {
        left[i] = r.readSigned(sampleBits);
        if (right) right[i] = r.readSigned(sampleBits);
      }
      return { left, right, channels };
    }

    // Both mono (SCE) and stereo (CPE) elements unconditionally carry mixBits + mixRes (Hiro acf7572).
    const mixBits = r.read(8);
    const mixRes = signExtend(r.read(8), 8);
    const bps = sampleBits - extraBits + (channels === 2 ? 1 : 0);
    if (bps < 1 || bps > 32) return null;

    const lpcQuant: number[] = [];
    const riceMult: number[] = [];
    const coefs: Int16Array[] = [];
    for (let ch = 0; ch < channels; ch++) {
      r.skip(4); // predictionType
      const q = r.read(4);
      const rm = r.read(3);
      const ord = r.read(5);
      if (ord !== 0 && ord !== 31 && (q === 0 || ord >= params.maxSamplesPerFrame)) return null;
      const c = new Int16Array(ord);
      for (let k = 0; k < ord; k++) c[k] = signExtend(r.read(16), 16);
      lpcQuant.push(q);
      riceMult.push((rm * params.riceHistoryMult) >>> 2);
      coefs.push(c);
    }

    let extraL: Uint32Array | null = null;
    let extraR: Uint32Array | null = null;
    if (extraBits > 0) {
      extraL = new Uint32Array(keep);
      if (channels === 2) extraR = new Uint32Array(keep);
      for (let i = 0; i < keep; i++) {
        extraL[i] = r.read(extraBits);
        if (extraR) extraR[i] = r.read(extraBits);
      }
      r.skip((totalSamples - keep) * channels * extraBits);
    }

    if (channels === 1) {
      const res0 = decodeRicePrefix(r, keep, keep, bps, riceMult[0]!, params);
      const c0 = alacLpcPredict(res0, coefs[0]!, lpcQuant[0]!, bps);
      const left = new Int32Array(keep);
      for (let i = 0; i < keep; i++) {
        let v = c0[i]!;
        if (extraBits > 0) v = (v << extraBits) | extraL![i]!;
        left[i] = signExtend(v, sampleBits);
      }
      return { left, right: null, channels: 1 };
    }

    const res0 = decodeRicePrefix(r, totalSamples, keep, bps, riceMult[0]!, params);
    const res1 = decodeRicePrefix(r, keep, keep, bps, riceMult[1]!, params);
    const c0 = alacLpcPredict(res0, coefs[0]!, lpcQuant[0]!, bps);
    const c1 = alacLpcPredict(res1, coefs[1]!, lpcQuant[1]!, bps);
    const left = new Int32Array(keep);
    const right = new Int32Array(keep);
    for (let i = 0; i < keep; i++) {
      let lv: number;
      let rv: number;
      if (mixRes !== 0) {
        rv = c0[i]! - ((c1[i]! * mixRes) >> mixBits);
        lv = rv + c1[i]!;
      } else {
        lv = c0[i]!;
        rv = c1[i]!;
      }
      if (extraBits > 0) {
        lv = (lv << extraBits) | extraL![i]!;
        rv = (rv << extraBits) | extraR![i]!;
      }
      left[i] = signExtend(lv, sampleBits);
      right[i] = signExtend(rv, sampleBits);
    }
    return { left, right, channels: 2 };
  } catch {
    return null;
  }
}

function intactBounds(refVal: number, intactHigh: number, sampleBits: number): [number, number] {
  const minV = -(1 << (sampleBits - 1));
  const maxV = (1 << (sampleBits - 1)) - 1;
  if (intactHigh <= 0) return [minV, maxV];
  if (intactHigh >= sampleBits) return [refVal, refVal];
  const mask = ((1 << sampleBits) - 1) >>> 0;
  const lost = sampleBits - intactHigh;
  const loMask = ((1 << lost) - 1) >>> 0;
  const hiMask = (mask ^ loMask) >>> 0;
  const fixedHi = (refVal >>> 0) & hiMask;
  const loS = signExtend(fixedHi, sampleBits);
  const hiS = loS + loMask;
  return [loS, hiS];
}

function solveRidgeNormal(
  xtx: Float64Array,
  rhsList: Float64Array[],
  dim: number,
  reg = 1e-6,
): Float64Array[] | null {
  let trace = 0;
  for (let i = 0; i < dim; i++) {
    for (let j = 0; j < i; j++) xtx[i * dim + j] = xtx[j * dim + i]!;
    trace += xtx[i * dim + i]!;
  }
  const diagAvg = Math.max(1.0, trace / dim);
  const ridge = reg * diagAvg;
  for (let i = 0; i < dim; i++) xtx[i * dim + i] = xtx[i * dim + i]! + ridge;

  const numRhs = rhsList.length;
  const stride = dim + numRhs;
  const aug = new Float64Array(dim * stride);
  for (let i = 0; i < dim; i++) {
    aug.set(xtx.subarray(i * dim, (i + 1) * dim), i * stride);
    for (let k = 0; k < numRhs; k++) aug[i * stride + dim + k] = rhsList[k]![i]!;
  }

  for (let col = 0; col < dim; col++) {
    let piv = col;
    let maxVal = Math.abs(aug[col * stride + col]!);
    for (let r = col + 1; r < dim; r++) {
      const v = Math.abs(aug[r * stride + col]!);
      if (v > maxVal) {
        maxVal = v;
        piv = r;
      }
    }
    if (maxVal < 1e-12 || Number.isNaN(maxVal)) return null;
    if (piv !== col) {
      for (let j = col; j < stride; j++) {
        const tmp = aug[col * stride + j]!;
        aug[col * stride + j] = aug[piv * stride + j]!;
        aug[piv * stride + j] = tmp;
      }
    }
    const inv = 1.0 / aug[col * stride + col]!;
    const cRow = col * stride;
    for (let j = col; j < stride; j++) aug[cRow + j] = aug[cRow + j]! * inv;
    for (let r = 0; r < dim; r++) {
      if (r === col) continue;
      const rRow = r * stride;
      const f = aug[rRow + col]!;
      if (f === 0) continue;
      for (let j = col; j < stride; j++) aug[rRow + j] = aug[rRow + j]! - f * aug[cRow + j]!;
    }
  }

  return rhsList.map((_, k) => {
    const w = new Float64Array(dim);
    for (let i = 0; i < dim; i++) w[i] = aug[i * stride + dim + k]!;
    return w;
  });
}

function evalVar2Quad(
  h00: number,
  h01: number,
  h11: number,
  g0: number,
  g1: number,
  xl: number,
  xr: number,
): number {
  return h00 * xl * xl + 2.0 * h01 * xl * xr + h11 * xr * xr + 2.0 * g0 * xl + 2.0 * g1 * xr;
}

function solveBilateralVar2Constrained(
  left: Int32Array,
  right: Int32Array,
  center: number,
  loL: number,
  hiL: number,
  loR: number,
  hiR: number,
): { l: number; r: number } | null {
  const nTotal = left.length;
  if (right.length !== nTotal || center < 0 || center >= nTotal) return null;

  const collectClean = (p: number): number[] => {
    const lo = Math.max(p, center - CONCEAL_VAR_HALF_WIN);
    const hi = Math.min(nTotal - 1, center + CONCEAL_VAR_HALF_WIN);
    const out: number[] = [];
    for (let n = lo; n <= hi; n++) {
      if (n >= center && n <= center + p) continue;
      out.push(n);
    }
    return out;
  };

  let p = CONCEAL_VAR_ORDER;
  let cleanN = collectClean(p);
  while (p > 2 && cleanN.length < 4 * p) {
    p = Math.floor(p / 2);
    cleanN = collectClean(p);
  }
  const d = 2 * p;
  if (cleanN.length < d + 4) return null;

  const xtx = new Float64Array(d * d);
  const xtyL = new Float64Array(d);
  const xtyR = new Float64Array(d);
  const row = new Float64Array(d);

  for (const n of cleanN) {
    for (let k = 0; k < p; k++) {
      const idx = n - 1 - k;
      row[2 * k] = left[idx]!;
      row[2 * k + 1] = right[idx]!;
    }
    const yl = left[n]!;
    const yr = right[n]!;
    for (let i = 0; i < d; i++) {
      const ri = row[i]!;
      xtyL[i] = xtyL[i]! + ri * yl;
      xtyR[i] = xtyR[i]! + ri * yr;
      const rOff = i * d;
      for (let j = i; j < d; j++) xtx[rOff + j] = xtx[rOff + j]! + ri * row[j]!;
    }
  }

  const solved = solveRidgeNormal(xtx, [xtyL, xtyR], d, 1e-6);
  if (!solved) return null;
  const [wL, wR] = solved as [Float64Array, Float64Array];

  // Estimate 2x2 residual covariance Sigma (zero-lag L/R coupling).
  let sLL = 0;
  let sLR = 0;
  let sRR = 0;
  for (const n of cleanN) {
    let pL = 0;
    let pR = 0;
    for (let k = 0; k < p; k++) {
      const idx = n - 1 - k;
      const lk = left[idx]!;
      const rk = right[idx]!;
      pL += wL[2 * k]! * lk + wL[2 * k + 1]! * rk;
      pR += wR[2 * k]! * lk + wR[2 * k + 1]! * rk;
    }
    const eL = left[n]! - pL;
    const eR = right[n]! - pR;
    sLL += eL * eL;
    sLR += eL * eR;
    sRR += eR * eR;
  }
  const dof = Math.max(1, cleanN.length - d);
  sLL /= dof;
  sLR /= dof;
  sRR /= dof;
  const eps = 1e-6 * Math.max(1.0, sLL + sRR);
  sLL += eps;
  sRR += eps;
  const detS = sLL * sRR - sLR * sLR;
  let inv00 = 1.0;
  let inv01 = 0.0;
  let inv11 = 1.0;
  if (detS > 1e-18 && Number.isFinite(detS)) {
    inv00 = sRR / detS;
    inv01 = -sLR / detS;
    inv11 = sLL / detS;
  }

  let h00 = 0;
  let h01 = 0;
  let h11 = 0;
  let g0 = 0;
  let g1 = 0;
  let usedEq = 0;
  for (let j = 0; j <= p; j++) {
    if (center + j >= nTotal || center + j - p < 0) continue;
    usedEq++;
    let rL = j > 0 ? left[center + j]! : 0;
    let rR = j > 0 ? right[center + j]! : 0;
    for (let k = 0; k < p; k++) {
      const idx = center + j - 1 - k;
      if (idx === center) continue;
      const lk = left[idx]!;
      const rk = right[idx]!;
      rL -= wL[2 * k]! * lk + wL[2 * k + 1]! * rk;
      rR -= wR[2 * k]! * lk + wR[2 * k + 1]! * rk;
    }
    const c00 = j === 0 ? 1.0 : -wL[2 * (j - 1)]!;
    const c01 = j === 0 ? 0.0 : -wL[2 * (j - 1) + 1]!;
    const c10 = j === 0 ? 0.0 : -wR[2 * (j - 1)]!;
    const c11 = j === 0 ? 1.0 : -wR[2 * (j - 1) + 1]!;
    const t00 = c00 * inv00 + c10 * inv01;
    const t01 = c00 * inv01 + c10 * inv11;
    const t10 = c01 * inv00 + c11 * inv01;
    const t11 = c01 * inv01 + c11 * inv11;
    h00 += t00 * c00 + t01 * c10;
    h01 += t00 * c01 + t01 * c11;
    h11 += t10 * c01 + t11 * c11;
    g0 += t00 * rL + t01 * rR;
    g1 += t10 * rL + t11 * rR;
  }

  if (
    usedEq === 0 ||
    !(h00 > 0) ||
    !(h11 > 0) ||
    !(h00 * h11 - h01 * h01 > 0) ||
    !Number.isFinite(h00) ||
    !Number.isFinite(h01) ||
    !Number.isFinite(h11) ||
    !Number.isFinite(g0) ||
    !Number.isFinite(g1)
  ) {
    return null;
  }

  const bestRForL = (xl: number): [number, number] => {
    const rOpt = -(h01 * xl + g1) / h11;
    let c1: number;
    let c2: number;
    if (!Number.isFinite(rOpt)) {
      c1 = loR;
      c2 = hiR;
    } else if (rOpt <= loR) {
      c1 = loR;
      c2 = loR;
    } else if (rOpt >= hiR) {
      c1 = hiR;
      c2 = hiR;
    } else {
      c1 = clampInt(Math.floor(rOpt), loR, hiR);
      c2 = clampInt(Math.ceil(rOpt), loR, hiR);
    }
    const q1 = evalVar2Quad(h00, h01, h11, g0, g1, xl, c1);
    if (c2 === c1) return [c1, q1];
    const q2 = evalVar2Quad(h00, h01, h11, g0, g1, xl, c2);
    return q2 < q1 ? [c2, q2] : [c1, q1];
  };

  // Exact enumeration for constrained L (1 step for 24-bit stereo, 128 steps for 16-bit stereo).
  if (hiL - loL <= 4096) {
    let bestCost = Infinity;
    let bestL = loL;
    let bestR = loR;
    for (let xl = loL; xl <= hiL; xl++) {
      const [xr, cost] = bestRForL(xl);
      if (cost < bestCost) {
        bestCost = cost;
        bestL = xl;
        bestR = xr;
      }
    }
    return Number.isFinite(bestCost) ? { l: bestL, r: bestR } : null;
  }

  const detH = h00 * h11 - h01 * h01;
  if (!(detH > 1e-18) || !Number.isFinite(detH)) return null;
  const cands: number[] = [loL, hiL];
  const pushFloat = (v: number) => {
    if (!Number.isFinite(v)) return;
    if (v <= loL) cands.push(loL);
    else if (v >= hiL) cands.push(hiL);
    else cands.push(clampInt(Math.floor(v), loL, hiL), clampInt(Math.ceil(v), loL, hiL));
  };
  pushFloat((-h11 * g0 + h01 * g1) / detH);
  pushFloat(-(h01 * loR + g0) / h00);
  pushFloat(-(h01 * hiR + g0) / h00);

  let bestCost = Infinity;
  let bestL = loL;
  let bestR = loR;
  for (const xl of cands) {
    const [xr, cost] = bestRForL(xl);
    if (cost < bestCost) {
      bestCost = cost;
      bestL = xl;
      bestR = xr;
    }
  }
  return Number.isFinite(bestCost) ? { l: bestL, r: bestR } : null;
}

function predictSingleChannel(sig: Int32Array, cIdx: number, rightAvail: number): number {
  const nTotal = sig.length;
  if (rightAvail >= 2) {
    let half = Math.min(CONCEAL_AR_HALF_ORDER, rightAvail, Math.floor((cIdx - 4) / 4));
    if (half >= 2) {
      const dim = 2 * half;
      const lo = Math.max(half, cIdx - CONCEAL_AR_TRAIN_WIN);
      const hi = Math.min(nTotal - 1 - half, cIdx + CONCEAL_AR_TRAIN_WIN);
      const xtx = new Float64Array(dim * dim);
      const xty = new Float64Array(dim);
      const row = new Float64Array(dim);
      let count = 0;
      for (let n = lo; n <= hi; n++) {
        if (Math.abs(n - cIdx) <= half) continue;
        for (let k = 0; k < half; k++) {
          row[k] = sig[n - 1 - k]!;
          row[half + k] = sig[n + 1 + k]!;
        }
        const y = sig[n]!;
        for (let i = 0; i < dim; i++) {
          const ri = row[i]!;
          xty[i] = xty[i]! + ri * y;
          for (let j = i; j < dim; j++) xtx[i * dim + j] = xtx[i * dim + j]! + ri * row[j]!;
        }
        count++;
      }
      if (count >= dim + 4) {
        const res = solveRidgeNormal(xtx, [xty], dim, 1e-6);
        if (res) {
          const w = res[0]!;
          let pred = 0;
          for (let k = 0; k < half; k++) {
            pred += w[k]! * sig[cIdx - 1 - k]! + w[half + k]! * sig[cIdx + 1 + k]!;
          }
          if (Number.isFinite(pred)) return pred;
        }
      }
    }
    return 0.5 * (sig[cIdx - 1]! + sig[cIdx + 1]!);
  }

  const order = Math.min(CONCEAL_AR_HALF_ORDER, Math.floor((cIdx - 4) / 2));
  if (order >= 2) {
    const lo = Math.max(order, cIdx - CONCEAL_AR_TRAIN_WIN);
    const xtx = new Float64Array(order * order);
    const xty = new Float64Array(order);
    const row = new Float64Array(order);
    let count = 0;
    for (let n = lo; n < cIdx; n++) {
      for (let k = 0; k < order; k++) row[k] = sig[n - 1 - k]!;
      const y = sig[n]!;
      for (let i = 0; i < order; i++) {
        const ri = row[i]!;
        xty[i] = xty[i]! + ri * y;
        for (let j = i; j < order; j++) xtx[i * order + j] = xtx[i * order + j]! + ri * row[j]!;
      }
      count++;
    }
    if (count >= order + 4) {
      const res = solveRidgeNormal(xtx, [xty], order, 1e-6);
      if (res) {
        const w = res[0]!;
        let pred = 0;
        for (let k = 0; k < order; k++) pred += w[k]! * sig[cIdx - 1 - k]!;
        if (Number.isFinite(pred)) return pred;
      }
    }
  }
  return sig[cIdx - 1]!;
}

/**
 * Performs perceptually lossless (lossy, NOT bit-perfect) single-sample error concealment
 * in-place on an upstream-damaged Apple Music ALAC uncompressed escape frame whose trailing
 * CBCS clear tail was overwritten with heap metadata.
 *
 * Returns true if the packet was a damaged escape frame and was concealed + terminated cleanly.
 */
export function concealAlacEscapePacket(
  packet: Uint8Array,
  nextPacket: Uint8Array | null,
  params: AlacParams,
): boolean {
  const st = inspectAlacPacket(packet, params);
  if (!isAlacDamagedEscape(st) || st.trailingPadBits < 0 || st.trailingPadBits > 8) {
    return false;
  }
  const sampleBits = params.sampleSize;
  if (sampleBits !== 16 && sampleBits !== 24) return false;

  const esc = readAlacEscapePcm(packet, params);
  if (!esc || esc.left.length < CONCEAL_MIN_ESCAPE_LEN) return false;
  const { left: escL, right: escR, channels, bodyStartBit } = esc;
  if (bodyStartBit + escL.length * channels * sampleBits !== st.bodyEndBit) return false;

  // Verify only the final sample frame intersects the trailing CBCS clear tail.
  const clearTailStartBit = Math.floor(packet.byteLength / 16) * 16 * 8;
  const lastSampleStartBit = st.bodyEndBit - channels * sampleBits;
  if (clearTailStartBit < lastSampleStartBit || clearTailStartBit >= st.bodyEndBit) {
    return false;
  }

  const intactHighL = clampInt(clearTailStartBit - lastSampleStartBit, 0, sampleBits);
  const intactHighR =
    channels === 2 ? clampInt(clearTailStartBit - (st.bodyEndBit - sampleBits), 0, sampleBits) : 0;
  if (intactHighL >= sampleBits && (channels === 1 || intactHighR >= sampleBits)) {
    return false;
  }

  // Optionally decode intact prefix samples of nextPacket for bilateral context.
  let nextL: Int32Array | null = null;
  let nextR: Int32Array | null = null;
  if (nextPacket && nextPacket.byteLength > 0) {
    let nextKeep = channels === 2 ? CONCEAL_VAR_HALF_WIN + CONCEAL_VAR_ORDER + 4 : CONCEAL_AR_HALF_ORDER;
    const nst = inspectAlacPacket(nextPacket, params);
    if (isAlacDamagedEscape(nst)) {
      const nextClearStartBit = Math.floor(nextPacket.byteLength / 16) * 16 * 8;
      const nextHeaderBits = nextPacket.byteLength >= 3 && ((nextPacket[2]! >>> 4) & 1) !== 0 ? 55 : 23;
      const intactNext = Math.floor((nextClearStartBit - nextHeaderBits) / (channels * sampleBits));
      if (intactNext < nextKeep) nextKeep = intactNext;
    }
    if (nextKeep > 0) {
      const decoded = decodeAlacPacketPrefix(nextPacket, params, nextKeep);
      if (decoded && decoded.channels === channels && decoded.left.length > 0) {
        nextL = decoded.left;
        nextR = decoded.right;
      }
    }
  }

  const tailLen = Math.min(escL.length, CONCEAL_AR_TRAIN_WIN + 2 * CONCEAL_AR_HALF_ORDER + 4);
  const start = escL.length - tailLen;
  const rightLen = nextL ? nextL.length : 0;
  const bufL = new Int32Array(tailLen + rightLen);
  bufL.set(escL.subarray(start), 0);
  if (nextL) bufL.set(nextL, tailLen);
  const cIdx = tailLen - 1;

  const [loL, hiL] = intactBounds(bufL[cIdx]!, intactHighL, sampleBits);
  let newL = bufL[cIdx]!;
  let newR = 0;

  if (channels === 2 && escR) {
    const bufR = new Int32Array(tailLen + rightLen);
    bufR.set(escR.subarray(start), 0);
    if (nextR) bufR.set(nextR, tailLen);
    const [loR, hiR] = intactBounds(bufR[cIdx]!, intactHighR, sampleBits);
    const varSol = solveBilateralVar2Constrained(bufL, bufR, cIdx, loL, hiL, loR, hiR);
    if (varSol) {
      newL = varSol.l;
      newR = varSol.r;
    } else {
      newL = clampInt(Math.round(predictSingleChannel(bufL, cIdx, rightLen)), loL, hiL);
      newR = clampInt(Math.round(predictSingleChannel(bufR, cIdx, rightLen)), loR, hiR);
    }
    const mask = ((1 << sampleBits) - 1) >>> 0;
    writeBits(packet, lastSampleStartBit, (newL >>> 0) & mask, sampleBits);
    writeBits(packet, lastSampleStartBit + sampleBits, (newR >>> 0) & mask, sampleBits);
  } else {
    newL = clampInt(Math.round(predictSingleChannel(bufL, cIdx, rightLen)), loL, hiL);
    const mask = ((1 << sampleBits) - 1) >>> 0;
    writeBits(packet, lastSampleStartBit, (newL >>> 0) & mask, sampleBits);
  }

  return patchAlacPacketTerminator(packet, st.bodyEndBit);
}

/**
 * Inspects and repairs an ordered sequence of ALAC samples in-place, optionally
 * concealing damaged escape frames using bilateral VAR(16) / AR(24) with next-packet
 * lookahead, and returns an honest fidelity report (`bitPerfect: false` if any
 * upstream escape-frame corruption was detected).
 */
export function repairAlacPacketsInPlace(
  packets: Uint8Array[],
  params: AlacParams,
  opts: { concealEscape?: boolean; packageInfo?: Partial<AlacPackageInfo> } = {},
): AlacRepairReport {
  const concealEscape = opts.concealEscape ?? true;
  const report = createEmptyAlacRepairReport(
    params.maxSamplesPerFrame,
    params.sampleSize,
    params.sampleRate,
    opts.packageInfo,
  );
  report.totalPackets = packets.length;

  for (let i = 0; i < packets.length; i++) {
    const pkt = packets[i]!;
    const st = inspectAlacPacket(pkt, params);
    if (st.bodyEndBit < 0) continue;
    if (st.isEscape) report.escapeFrames++;

    const verdict = alacPacketVerdict(pkt, st, params);
    const damaged = isAlacDamagedEscape(st);
    let patched = false;

    if (damaged) {
      report.damagedEscapeFrames++;
      report.bitPerfect = false;
      if (isAlacInvisibleDamagedEscape(st)) report.invisibleDamagedFrames++;
      if (concealEscape) {
        const nextPkt = i + 1 < packets.length ? packets[i + 1]! : null;
        if (concealAlacEscapePacket(pkt, nextPkt, params)) {
          report.concealedEscapeFrames++;
          report.patchedPackets++;
          patched = true;
        }
      }
    }

    if (!patched && alacNeedsRepair(st)) {
      if (patchAlacPacketTerminator(pkt, st.bodyEndBit)) {
        report.patchedPackets++;
        patched = true;
      }
    }

    if (damaged || patched) {
      if (verdict === "oversize") report.oversizeFrames++;
      report.damagedFrameIndices.push(i + 1);
      report.damagedFrames.push({ index: i + 1, verdict });
    }
  }
  return report;
}
