// Pure-TypeScript bit-exact Apple Lossless (ALAC) decoder (zero Wasm, zero deps).
// Supports 16-bit/44.1kHz through 24-bit/192kHz mono & stereo, uncompressed escape frames,
// adaptive Golomb-Rice entropy decoding with zero-run blocks, dynamic LPC orders 0..31,
// extraBits (24-bit high-res), and stereo mid-side decorrelation.

import { parseAlacCookie, type AlacParams } from "../mp4/alacfix.js";

export interface DecodedAlacInt32 {
  /** Planar signed 32-bit PCM samples, exact in [-2^(sampleSize-1), 2^(sampleSize-1)-1]. */
  channels: Int32Array[];
  samples: number;
  sampleRate: number;
  bitDepth: number;
}

export interface DecodedAlacFloat32 {
  /** Planar IEEE-754 Float32 PCM samples normalized by 2^(sampleSize-1) (bit-exact for <=24-bit). */
  channels: Float32Array[];
  samples: number;
  sampleRate: number;
  bitDepth: number;
}

class AlacBitReader {
  private readonly buf: Uint8Array;
  pos = 0;

  constructor(buf: Uint8Array) {
    this.buf = buf;
  }

  get bitsLeft(): number {
    return this.buf.byteLength * 8 - this.pos;
  }

  read(n: number): number {
    if (n === 0) return 0;
    if (n < 0 || n > 32 || this.pos + n > this.buf.byteLength * 8) {
      throw new Error("alac: unexpected EOF");
    }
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

  skip(n: number): void {
    if (n < 0 || this.pos + n > this.buf.byteLength * 8) {
      throw new Error("alac: unexpected EOF");
    }
    this.pos += n;
  }

  countLeadingOnes(maxBits = 9): number {
    let ones = 0;
    const total = this.buf.byteLength * 8;
    while (ones < maxBits && this.pos < total) {
      const bit = (this.buf[this.pos >>> 3]! >>> (7 - (this.pos & 7))) & 1;
      this.pos++;
      if (bit === 0) return ones;
      ones++;
    }
    if (ones === maxBits) return ones;
    throw new Error("alac: unexpected EOF");
  }
}

function alacLog2(x: number): number {
  return x <= 0 ? 0 : 31 - Math.clz32(x >>> 0);
}

function signExtend(val: number, bits: number): number {
  if (bits >= 32) return val | 0;
  const shift = 32 - bits;
  return (val << shift) >> shift;
}

function decodeScalar(r: AlacBitReader, k: number, bps: number): number {
  const ones = r.countLeadingOnes(9);
  if (ones > 8) {
    return r.read(bps);
  }
  if (k === 1) return ones;
  if (k < 1 || k > 32) throw new Error(`alac: invalid rice k=${k}`);
  const suffix = r.read(k - 1);
  if (suffix === 0) {
    return ((ones << k) - ones) >>> 0;
  }
  const extra = r.read(1);
  const full = ((suffix << 1) | extra) >>> 0;
  return (((ones << k) - ones) + (full - 1)) >>> 0;
}

function riceDecompress(
  r: AlacBitReader,
  out: Int32Array,
  nbSamples: number,
  bps: number,
  historyMult: number,
  params: AlacParams,
): void {
  let history = params.riceInitialHistory;
  let signModifier = 0;
  const kModifier = params.riceLimit;

  for (let i = 0; i < nbSamples; i++) {
    let k = alacLog2((history >>> 9) + 3);
    if (k > kModifier) k = kModifier;

    let x = decodeScalar(r, k, bps);
    x = (x + signModifier) >>> 0;
    signModifier = 0;

    // Unsigned zigzag to signed 32-bit integer
    out[i] = ((x >>> 1) ^ -(x & 1)) | 0;

    if (x > 0xffff) {
      history = 0xffff;
    } else {
      history = (history + x * historyMult - ((history * historyMult) >>> 9)) | 0;
    }

    if (history < 128 && i + 1 < nbSamples) {
      let k2 = 7 - alacLog2(history) + ((history + 16) >>> 6);
      if (k2 > kModifier) k2 = kModifier;
      let blockSize = decodeScalar(r, k2, 16);
      if (blockSize > 0) {
        if (blockSize >= nbSamples - i) {
          blockSize = nbSamples - i - 1;
        }
        out.fill(0, i + 1, i + 1 + blockSize);
        i += blockSize;
      }
      if (blockSize <= 0xffff) {
        signModifier = 1;
      }
      history = 0;
    }
  }
}

function lpcPrediction(
  errorBuf: Int32Array,
  outBuf: Int32Array,
  nbSamples: number,
  bps: number,
  coefs: Int16Array,
  lpcOrder: number,
  lpcQuant: number,
): void {
  if (nbSamples <= 0) return;

  if (lpcOrder === 0) {
    outBuf.set(errorBuf.subarray(0, nbSamples));
    return;
  }

  outBuf[0] = signExtend(errorBuf[0]!, bps);

  // Special order 31: simple 1st-order delta predictor
  if (lpcOrder === 31) {
    for (let i = 1; i < nbSamples; i++) {
      outBuf[i] = signExtend((outBuf[i - 1]! + errorBuf[i]!) | 0, bps);
    }
    return;
  }

  // Warm-up samples 1 .. lpcOrder
  const warmup = Math.min(lpcOrder, nbSamples - 1);
  for (let i = 1; i <= warmup; i++) {
    outBuf[i] = signExtend((outBuf[i - 1]! + errorBuf[i]!) | 0, bps);
  }

  const round = 1 << (lpcQuant - 1);

  for (let i = lpcOrder + 1; i < nbSamples; i++) {
    const d = outBuf[i - lpcOrder - 1]!;
    let sum = round;
    for (let j = 0; j < lpcOrder; j++) {
      sum = (sum + Math.imul(outBuf[i - 1 - j]! - d, coefs[j]!)) | 0;
    }
    const err = errorBuf[i]!;
    outBuf[i] = signExtend((d + (sum >> lpcQuant) + err) | 0, bps);

    let errRem = err;
    if (errRem > 0) {
      for (let j = lpcOrder - 1; j >= 0 && errRem > 0; j--) {
        const val = d - outBuf[i - 1 - j]!;
        const sign = val > 0 ? 1 : val < 0 ? -1 : 0;
        coefs[j] = (coefs[j]! - sign) | 0;
        const scaled = (val * sign) >> lpcQuant;
        errRem -= scaled * (lpcOrder - j);
      }
    } else if (errRem < 0) {
      for (let j = lpcOrder - 1; j >= 0 && errRem < 0; j--) {
        const val = d - outBuf[i - 1 - j]!;
        const sign = val > 0 ? -1 : val < 0 ? 1 : 0;
        coefs[j] = (coefs[j]! - sign) | 0;
        // Exact match to Apple dp_dec.c / FFmpeg alac.c: val * sign is negative when val != 0,
        // so arithmetic right shift rounds toward -Infinity (<= -1).
        const scaled = (val * sign) >> lpcQuant;
        errRem -= scaled * (lpcOrder - j);
      }
    }
  }
}

function decorrelateStereo(
  ch0: Int32Array,
  ch1: Int32Array,
  nbSamples: number,
  shift: number,
  leftweight: number,
): void {
  if (leftweight === 0) return;
  for (let i = 0; i < nbSamples; i++) {
    const a = ch0[i]!;
    const b = ch1[i]!;
    const right = (a - (Math.imul(b, leftweight) >> shift)) | 0;
    const left = (right + b) | 0;
    ch0[i] = left;
    ch1[i] = right;
  }
}

/**
 * Pure-TypeScript Apple Lossless (ALAC) frame decoder.
 * Reusable across frames; pre-allocates scratch buffers based on `maxSamplesPerFrame`.
 */
export class PureTsAlacDecoder {
  readonly params: AlacParams;
  private readonly errorScratch: Int32Array[];
  private readonly extraScratch: Int32Array[];
  private readonly coefScratch: Int16Array[];

  constructor(paramsOrCookie: AlacParams | Uint8Array) {
    this.params = paramsOrCookie instanceof Uint8Array ? parseAlacCookie(paramsOrCookie) : { ...paramsOrCookie };
    const maxS = this.params.maxSamplesPerFrame;
    this.errorScratch = [new Int32Array(maxS), new Int32Array(maxS)];
    this.extraScratch = [new Int32Array(maxS), new Int32Array(maxS)];
    this.coefScratch = [new Int16Array(32), new Int16Array(32)];
  }

  /**
   * Decodes one ALAC MP4 sample into exact planar Int32 PCM buffers.
   */
  decodeToInt32(packet: Uint8Array): DecodedAlacInt32 {
    const r = new AlacBitReader(packet);
    const p = this.params;
    const channelsOut: Int32Array[] = [];
    let frameSamples = 0;

    while (r.bitsLeft >= 3) {
      const tag = r.read(3);
      if (tag === 7) break; // ID_END

      if (tag === 4) {
        // ID_DSE: data stream element (skip)
        r.skip(4);
        const align = r.read(1);
        let count = r.read(8);
        if (count === 255) count += r.read(8);
        if (align) r.skip((8 - (r.pos & 7)) & 7);
        r.skip(count * 8);
        continue;
      }

      if (tag === 6) {
        // ID_FIL: fill element (skip)
        let count = r.read(4);
        if (count === 15) count += r.read(8) - 1;
        r.skip(count * 8);
        continue;
      }

      if (tag !== 0 && tag !== 1 && tag !== 3) {
        throw new Error(`alac: unsupported syntax element tag ${tag}`);
      }

      const elemChannels = tag === 1 ? 2 : 1;
      r.skip(4); // elementInstanceTag
      r.skip(12); // unused
      const hasSize = r.read(1);
      const extraBits = r.read(2) << 3;
      const isNotCompressed = r.read(1);
      const nbSamples = hasSize ? r.read(32) : p.maxSamplesPerFrame;
      if (nbSamples <= 0 || nbSamples > p.maxSamplesPerFrame) {
        throw new Error(`alac: invalid sample count ${nbSamples} (max ${p.maxSamplesPerFrame})`);
      }
      if (frameSamples === 0) frameSamples = nbSamples;

      const outCh: Int32Array[] = Array.from({ length: elemChannels }, () => new Int32Array(nbSamples));

      if (isNotCompressed) {
        for (let i = 0; i < nbSamples; i++) {
          for (let ch = 0; ch < elemChannels; ch++) {
            outCh[ch]![i] = signExtend(r.read(p.sampleSize), p.sampleSize);
          }
        }
      } else {
        const interlacingShift = r.read(8);
        const interlacingLeftweight = r.read(8);
        const chanBits = Math.min(32, p.sampleSize - extraBits + (elemChannels - 1));
        if (chanBits < 1) throw new Error(`alac: invalid chanBits ${chanBits}`);

        const predTypes = new Uint8Array(elemChannels);
        const lpcQuants = new Uint8Array(elemChannels);
        const riceMults = new Uint16Array(elemChannels);
        const lpcOrders = new Uint8Array(elemChannels);

        for (let ch = 0; ch < elemChannels; ch++) {
          predTypes[ch] = r.read(4);
          lpcQuants[ch] = r.read(4);
          const riceMod = r.read(3);
          const order = r.read(5);
          lpcOrders[ch] = order;
          riceMults[ch] = (riceMod * p.riceHistoryMult) >>> 2;
          const coefs = this.coefScratch[ch]!;
          for (let j = 0; j < order; j++) {
            coefs[j] = signExtend(r.read(16), 16);
          }
        }

        if (extraBits > 0) {
          for (let i = 0; i < nbSamples; i++) {
            for (let ch = 0; ch < elemChannels; ch++) {
              this.extraScratch[ch]![i] = r.read(extraBits);
            }
          }
        }

        for (let ch = 0; ch < elemChannels; ch++) {
          const errBuf = this.errorScratch[ch]!;
          riceDecompress(r, errBuf, nbSamples, chanBits, riceMults[ch]!, p);

          if (predTypes[ch] === 15) {
            // Prediction type 15: first-order delta followed by standard LPC
            lpcPrediction(errBuf, errBuf, nbSamples, chanBits, this.coefScratch[ch]!, 31, 0);
            lpcPrediction(errBuf, outCh[ch]!, nbSamples, chanBits, this.coefScratch[ch]!, lpcOrders[ch]!, lpcQuants[ch]!);
          } else {
            lpcPrediction(errBuf, outCh[ch]!, nbSamples, chanBits, this.coefScratch[ch]!, lpcOrders[ch]!, lpcQuants[ch]!);
          }
        }

        if (elemChannels === 2 && interlacingLeftweight !== 0) {
          decorrelateStereo(outCh[0]!, outCh[1]!, nbSamples, interlacingShift, interlacingLeftweight);
        }

        if (extraBits > 0) {
          for (let ch = 0; ch < elemChannels; ch++) {
            const dst = outCh[ch]!;
            const ext = this.extraScratch[ch]!;
            for (let i = 0; i < nbSamples; i++) {
              dst[i] = signExtend(((dst[i]! << extraBits) | ext[i]!) | 0, p.sampleSize);
            }
          }
        } else {
          for (let ch = 0; ch < elemChannels; ch++) {
            const dst = outCh[ch]!;
            for (let i = 0; i < nbSamples; i++) {
              dst[i] = signExtend(dst[i]!, p.sampleSize);
            }
          }
        }
      }

      for (const buf of outCh) channelsOut.push(buf);
      if (channelsOut.length >= p.channels) break;
    }

    return {
      channels: channelsOut,
      samples: frameSamples,
      sampleRate: p.sampleRate,
      bitDepth: p.sampleSize,
    };
  }

  /**
   * Decodes one ALAC MP4 sample into planar IEEE-754 Float32 PCM buffers in [-1.0, 1.0).
   * For <=24-bit audio, Float32 represents every integer level bit-exact with zero precision loss.
   */
  decodeToFloat32(packet: Uint8Array): DecodedAlacFloat32 {
    const intRes = this.decodeToInt32(packet);
    const scale = 1 / Math.pow(2, intRes.bitDepth - 1);
    const floatChannels = intRes.channels.map((ch) => {
      const out = new Float32Array(intRes.samples);
      for (let i = 0; i < intRes.samples; i++) {
        out[i] = ch[i]! * scale;
      }
      return out;
    });
    return {
      channels: floatChannels,
      samples: intRes.samples,
      sampleRate: intRes.sampleRate,
      bitDepth: intRes.bitDepth,
    };
  }
}
