// Inline AudioWorkletProcessor source for gapless, click-free PCM playback.
// Supports both lock-free SharedArrayBuffer mode (when crossOriginIsolated) and
// Transferable MessagePort chunk queue fallback (when COOP/COEP headers are absent).

export const AMCORE_WORKLET_PROCESSOR_NAME = "amcore-pcm-processor";

export const AMCORE_WORKLET_SOURCE = /* js */ `
class AmcorePcmProcessor extends AudioWorkletProcessor {
  constructor(options) {
    super();
    const init = (options && options.processorOptions) || {};
    this.channels = init.channels || 2;
    this.sab = init.sab || null;
    this.ctrl = this.sab ? new Int32Array(this.sab, 0, 4) : null;
    this.sabPlanes = [];
    this.sabCap = 0;
    if (this.sab && this.ctrl) {
      this.sabCap = Atomics.load(this.ctrl, 3);
      const planeBytes = this.sabCap * 4;
      for (let ch = 0; ch < this.channels; ch++) {
        this.sabPlanes.push(new Float32Array(this.sab, 16 + ch * planeBytes, this.sabCap));
      }
    }

    // MessagePort fallback queue of { planes: Float32Array[], offset: number, length: number }
    this.chunks = [];
    this.bufferedFrames = 0;
    this.playing = false;
    this.fadeGain = 0;
    this.fadeTarget = 0;
    this.fadeStep = 1 / 256; // ~5ms micro-fade to eliminate clicks
    this.framesPlayed = 0;
    this.totalFramesEnqueued = 0;
    this.boundaries = []; // [{ frameIndex, trackId }]
    this.starved = false;
    this.reportCounter = 0;

    this.port.onmessage = (e) => {
      const msg = e.data;
      if (!msg || !msg.type) return;
      if (msg.type === "push" && msg.planes) {
        const len = msg.planes[0] ? msg.planes[0].length : 0;
        if (len > 0) {
          this.chunks.push({ planes: msg.planes, offset: 0, length: len });
          this.bufferedFrames += len;
          this.totalFramesEnqueued += len;
          if (this.starved) {
            this.starved = false;
            this.port.postMessage({ type: "recovered", bufferedFrames: this.availableFrames() });
          }
        }
      } else if (msg.type === "play") {
        this.playing = true;
        this.fadeTarget = 1;
      } else if (msg.type === "pause") {
        this.fadeTarget = 0;
      } else if (msg.type === "reset") {
        this.chunks = [];
        this.bufferedFrames = 0;
        this.boundaries = [];
        this.framesPlayed = msg.frameOffset || 0;
        this.totalFramesEnqueued = this.framesPlayed;
        this.fadeGain = 0;
        if (this.ctrl) {
          const w = Atomics.load(this.ctrl, 0);
          Atomics.store(this.ctrl, 1, w);
        }
      } else if (msg.type === "boundary") {
        this.boundaries.push({
          frameIndex: msg.frameIndex != null ? msg.frameIndex : this.totalFramesEnqueued,
          trackId: msg.trackId,
        });
      }
    };
  }

  availableFrames() {
    if (this.ctrl) {
      const w = Atomics.load(this.ctrl, 0);
      const r = Atomics.load(this.ctrl, 1);
      return w >= r ? w - r : this.sabCap - r + w;
    }
    return this.bufferedFrames;
  }

  readFromSab(outputs, count) {
    const avail = this.availableFrames();
    const toRead = Math.min(count, avail);
    if (toRead <= 0) return 0;
    const r = Atomics.load(this.ctrl, 1);
    const first = Math.min(toRead, this.sabCap - r);
    const second = toRead - first;
    for (let ch = 0; ch < outputs.length; ch++) {
      const src = this.sabPlanes[Math.min(ch, this.sabPlanes.length - 1)];
      const dst = outputs[ch];
      dst.set(src.subarray(r, r + first), 0);
      if (second > 0) dst.set(src.subarray(0, second), first);
    }
    Atomics.store(this.ctrl, 1, (r + toRead) % this.sabCap);
    return toRead;
  }

  readFromQueue(outputs, count) {
    let written = 0;
    while (written < count && this.chunks.length > 0) {
      const head = this.chunks[0];
      const rem = head.length - head.offset;
      const take = Math.min(count - written, rem);
      for (let ch = 0; ch < outputs.length; ch++) {
        const src = head.planes[Math.min(ch, head.planes.length - 1)];
        outputs[ch].set(src.subarray(head.offset, head.offset + take), written);
      }
      head.offset += take;
      written += take;
      this.bufferedFrames -= take;
      if (head.offset >= head.length) this.chunks.shift();
    }
    return written;
  }

  process(_inputs, outputs) {
    const out = outputs[0];
    if (!out || out.length === 0) return true;
    const frames = out[0].length;

    if (!this.playing && this.fadeGain <= 0.0001) {
      for (let ch = 0; ch < out.length; ch++) out[ch].fill(0);
      return true;
    }

    const got = this.ctrl ? this.readFromSab(out, frames) : this.readFromQueue(out, frames);
    if (got < frames) {
      for (let ch = 0; ch < out.length; ch++) out[ch].fill(0, got);
      if (this.playing && got === 0 && !this.starved) {
        this.starved = true;
        this.port.postMessage({ type: "underrun", framesPlayed: this.framesPlayed });
      }
    }

    // Apply click-free micro-fade envelope
    if (this.fadeGain !== this.fadeTarget) {
      for (let i = 0; i < frames; i++) {
        if (this.fadeGain < this.fadeTarget) {
          this.fadeGain = Math.min(this.fadeTarget, this.fadeGain + this.fadeStep);
        } else if (this.fadeGain > this.fadeTarget) {
          this.fadeGain = Math.max(this.fadeTarget, this.fadeGain - this.fadeStep);
        }
        for (let ch = 0; ch < out.length; ch++) {
          out[ch][i] *= this.fadeGain;
        }
      }
      if (this.fadeTarget === 0 && this.fadeGain <= 0.0001) {
        this.playing = false;
      }
    }

    this.framesPlayed += got;

    // Emit sample-accurate gapless track boundary crossings
    while (this.boundaries.length > 0 && this.framesPlayed >= this.boundaries[0].frameIndex) {
      const b = this.boundaries.shift();
      this.port.postMessage({ type: "trackBoundary", trackId: b.trackId, framesPlayed: this.framesPlayed });
    }

    this.reportCounter++;
    if (this.reportCounter >= 8) {
      this.reportCounter = 0;
      this.port.postMessage({
        type: "clock",
        framesPlayed: this.framesPlayed,
        bufferedFrames: this.availableFrames(),
      });
    }
    return true;
  }
}

registerProcessor("${AMCORE_WORKLET_PROCESSOR_NAME}", AmcorePcmProcessor);
`;

/** Creates a Blob URL suitable for `audioContext.audioWorklet.addModule(url)`. */
export function createWorkletBlobUrl(): string {
  const blob = new Blob([AMCORE_WORKLET_SOURCE], { type: "application/javascript" });
  return URL.createObjectURL(blob);
}
