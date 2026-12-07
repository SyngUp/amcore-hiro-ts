// Dual-mode planar Float32 PCM ring buffer for feeding AudioWorkletProcessor:
//   1. Lock-free SharedArrayBuffer SPSC ring (`SabPcmRingBuffer`) when `crossOriginIsolated` is true
//   2. Standard heap ring buffer (`HeapPcmRingBuffer`) for MessagePort transferable fallback without COOP/COEP

export interface PcmRingBuffer {
  readonly channels: number;
  readonly capacityFrames: number;
  readonly availableRead: number;
  readonly availableWrite: number;
  push(planar: Float32Array[], offset?: number, count?: number): number;
  pop(destPlanar: Float32Array[], count: number): number;
  clear(): void;
}

const HEADER_INT32_LEN = 4; // [writeIdx, readIdx, channels, capacityFrames]

/**
 * Lock-free Single-Producer Single-Consumer planar Float32 ring buffer backed by SharedArrayBuffer.
 * Both main thread (writer) and AudioWorklet thread (reader) can construct a view over the same SAB.
 */
export class SabPcmRingBuffer implements PcmRingBuffer {
  readonly buffer: SharedArrayBuffer;
  readonly channels: number;
  readonly capacityFrames: number;
  private readonly ctrl: Int32Array;
  private readonly planes: Float32Array[];

  constructor(bufferOrOptions: SharedArrayBuffer | { channels: number; capacityFrames: number }) {
    if (typeof SharedArrayBuffer === "undefined") {
      throw new Error("SharedArrayBuffer is not available (requires crossOriginIsolated)");
    }
    if (bufferOrOptions instanceof SharedArrayBuffer) {
      this.buffer = bufferOrOptions;
      this.ctrl = new Int32Array(this.buffer, 0, HEADER_INT32_LEN);
      this.channels = Atomics.load(this.ctrl, 2);
      this.capacityFrames = Atomics.load(this.ctrl, 3);
    } else {
      this.channels = Math.max(1, bufferOrOptions.channels);
      this.capacityFrames = Math.max(256, bufferOrOptions.capacityFrames);
      const byteLen = HEADER_INT32_LEN * 4 + this.channels * this.capacityFrames * 4;
      this.buffer = new SharedArrayBuffer(byteLen);
      this.ctrl = new Int32Array(this.buffer, 0, HEADER_INT32_LEN);
      Atomics.store(this.ctrl, 0, 0);
      Atomics.store(this.ctrl, 1, 0);
      Atomics.store(this.ctrl, 2, this.channels);
      Atomics.store(this.ctrl, 3, this.capacityFrames);
    }
    this.planes = [];
    const dataStart = HEADER_INT32_LEN * 4;
    const planeBytes = this.capacityFrames * 4;
    for (let ch = 0; ch < this.channels; ch++) {
      this.planes.push(new Float32Array(this.buffer, dataStart + ch * planeBytes, this.capacityFrames));
    }
  }

  get availableRead(): number {
    const w = Atomics.load(this.ctrl, 0);
    const r = Atomics.load(this.ctrl, 1);
    return w >= r ? w - r : this.capacityFrames - r + w;
  }

  get availableWrite(): number {
    // Keep 1 frame sentinel empty to distinguish full vs empty.
    return this.capacityFrames - 1 - this.availableRead;
  }

  push(planar: Float32Array[], offset = 0, count?: number): number {
    const srcLen = count ?? (planar[0]?.length ?? 0) - offset;
    const toWrite = Math.min(srcLen, this.availableWrite);
    if (toWrite <= 0) return 0;

    const w = Atomics.load(this.ctrl, 0);
    const first = Math.min(toWrite, this.capacityFrames - w);
    const second = toWrite - first;

    for (let ch = 0; ch < this.channels; ch++) {
      const src = planar[Math.min(ch, planar.length - 1)]!;
      const dst = this.planes[ch]!;
      dst.set(src.subarray(offset, offset + first), w);
      if (second > 0) {
        dst.set(src.subarray(offset + first, offset + first + second), 0);
      }
    }

    Atomics.store(this.ctrl, 0, (w + toWrite) % this.capacityFrames);
    return toWrite;
  }

  pop(destPlanar: Float32Array[], count: number): number {
    const toRead = Math.min(count, this.availableRead);
    if (toRead <= 0) return 0;

    const r = Atomics.load(this.ctrl, 1);
    const first = Math.min(toRead, this.capacityFrames - r);
    const second = toRead - first;

    for (let ch = 0; ch < destPlanar.length; ch++) {
      const src = this.planes[Math.min(ch, this.channels - 1)]!;
      const dst = destPlanar[ch]!;
      dst.set(src.subarray(r, r + first), 0);
      if (second > 0) {
        dst.set(src.subarray(0, second), first);
      }
    }

    Atomics.store(this.ctrl, 1, (r + toRead) % this.capacityFrames);
    return toRead;
  }

  clear(): void {
    const w = Atomics.load(this.ctrl, 0);
    Atomics.store(this.ctrl, 1, w);
  }
}

/**
 * Standard non-SAB planar Float32 ring buffer (used inside MessagePort fallback mode & unit tests).
 */
export class HeapPcmRingBuffer implements PcmRingBuffer {
  readonly channels: number;
  readonly capacityFrames: number;
  private readonly planes: Float32Array[];
  private writeIdx = 0;
  private readIdx = 0;

  constructor(channels: number, capacityFrames: number) {
    this.channels = Math.max(1, channels);
    this.capacityFrames = Math.max(256, capacityFrames);
    this.planes = Array.from({ length: this.channels }, () => new Float32Array(this.capacityFrames));
  }

  get availableRead(): number {
    return this.writeIdx >= this.readIdx
      ? this.writeIdx - this.readIdx
      : this.capacityFrames - this.readIdx + this.writeIdx;
  }

  get availableWrite(): number {
    return this.capacityFrames - 1 - this.availableRead;
  }

  push(planar: Float32Array[], offset = 0, count?: number): number {
    const srcLen = count ?? (planar[0]?.length ?? 0) - offset;
    const toWrite = Math.min(srcLen, this.availableWrite);
    if (toWrite <= 0) return 0;

    const first = Math.min(toWrite, this.capacityFrames - this.writeIdx);
    const second = toWrite - first;
    for (let ch = 0; ch < this.channels; ch++) {
      const src = planar[Math.min(ch, planar.length - 1)]!;
      const dst = this.planes[ch]!;
      dst.set(src.subarray(offset, offset + first), this.writeIdx);
      if (second > 0) dst.set(src.subarray(offset + first, offset + first + second), 0);
    }
    this.writeIdx = (this.writeIdx + toWrite) % this.capacityFrames;
    return toWrite;
  }

  pop(destPlanar: Float32Array[], count: number): number {
    const toRead = Math.min(count, this.availableRead);
    if (toRead <= 0) return 0;

    const first = Math.min(toRead, this.capacityFrames - this.readIdx);
    const second = toRead - first;
    for (let ch = 0; ch < destPlanar.length; ch++) {
      const src = this.planes[Math.min(ch, this.channels - 1)]!;
      const dst = destPlanar[ch]!;
      dst.set(src.subarray(this.readIdx, this.readIdx + first), 0);
      if (second > 0) dst.set(src.subarray(0, second), first);
    }
    this.readIdx = (this.readIdx + toRead) % this.capacityFrames;
    return toRead;
  }

  clear(): void {
    this.readIdx = 0;
    this.writeIdx = 0;
  }
}

export function isSharedArrayBufferAvailable(): boolean {
  const g = globalThis as { crossOriginIsolated?: boolean; SharedArrayBuffer?: unknown };
  return Boolean(g.crossOriginIsolated) && typeof g.SharedArrayBuffer === "function";
}
