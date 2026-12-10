// Pluggable audio codec decoders for PlayerEngine:
//   - PureTsAlacDecoderAdapter: zero-Wasm Pure-TS ALAC (16/44.1 -> 24/192)
//   - WebCodecsAudioDecoderAdapter: browser WebCodecs AudioDecoder for AAC-LC / HE-AAC / Atmos stereo
//   - AudioCodecRegistry: auto-selects or lets callers plug in custom decoders (e.g. Wasm FLAC/EC-3)

import { extractAlacParamsFromInit, type AlacParams } from "../mp4/alacfix.js";
import { findChild, sampleEntryChildStart } from "../mp4/box.js";
import { PureTsAlacDecoder } from "./alac-decoder.js";

export interface DecodedPcmFrame {
  /** Planar Float32 PCM buffers (one Float32Array per channel). */
  channels: Float32Array[];
  samples: number;
  sampleRate: number;
  timestampUs: number;
}

export interface AudioCodecConfig {
  codec: string;
  sampleRate: number;
  channels: number;
  bitDepth?: number;
  /** Optional clean fMP4 init segment for extracting codec-specific cookies (alac / esds). */
  cleanInit?: Uint8Array;
  /** Optional raw codec description bytes (alac cookie or AudioSpecificConfig). */
  description?: Uint8Array;
}

export interface AudioCodecDecoder {
  readonly name: string;
  configure(cfg: AudioCodecConfig): Promise<void> | void;
  decode(sample: Uint8Array, timestampUs: number, durationUs: number): Promise<DecodedPcmFrame[]>;
  flush(): Promise<DecodedPcmFrame[]>;
  close(): Promise<void> | void;
}

/** Extracts AudioSpecificConfig bytes from an esds box inside cleanInit (for WebCodecs AAC). */
export function extractAacDescriptionFromInit(init: Uint8Array): Uint8Array | undefined {
  const moov = findChild(init, 0, init.byteLength, "moov");
  if (!moov) return undefined;
  const trak = findChild(init, moov.dataStart, moov.end, "trak");
  if (!trak) return undefined;
  const mdia = findChild(init, trak.dataStart, trak.end, "mdia");
  if (!mdia) return undefined;
  const minf = findChild(init, mdia.dataStart, mdia.end, "minf");
  if (!minf) return undefined;
  const stbl = findChild(init, minf.dataStart, minf.end, "stbl");
  if (!stbl) return undefined;
  const stsd = findChild(init, stbl.dataStart, stbl.end, "stsd");
  if (!stsd || stsd.end - stsd.dataStart < 16) return undefined;
  const mp4a = findChild(init, stsd.dataStart + 8, stsd.end, "mp4a");
  if (!mp4a) return undefined;
  const childStart = sampleEntryChildStart(init, mp4a.type, mp4a.dataStart, mp4a.end);
  if (childStart >= mp4a.end) return undefined;
  const esds = findChild(init, childStart, mp4a.end, "esds");
  if (!esds || esds.end - esds.dataStart < 12) return undefined;

  // Walk MPEG-4 ES_Descriptor tags inside esds payload (skip 4-byte version/flags).
  const buf = init.subarray(esds.dataStart + 4, esds.end);
  let pos = 0;
  const readLen = (): number => {
    let len = 0;
    for (let i = 0; i < 4 && pos < buf.byteLength; i++) {
      const b = buf[pos++]!;
      len = (len << 7) | (b & 0x7f);
      if ((b & 0x80) === 0) break;
    }
    return len;
  };
  while (pos < buf.byteLength) {
    const tag = buf[pos++]!;
    const len = readLen();
    if (tag === 0x03) {
      // ES_Descriptor: skip ES_ID(2) + flags(1) + optional fields
      if (pos + 3 > buf.byteLength) break;
      const flags = buf[pos + 2]!;
      pos += 3;
      if (flags & 0x80) pos += 2;
      if (flags & 0x40) pos += 1 + (buf[pos] ?? 0);
      if (flags & 0x20) pos += 2;
      continue;
    }
    if (tag === 0x04) {
      // DecoderConfigDescriptor: skip objectType(1)+streamType(1)+bufSize(3)+maxBitrate(4)+avgBitrate(4)=13 bytes
      pos += 13;
      continue;
    }
    if (tag === 0x05) {
      // DecoderSpecificInfo = AudioSpecificConfig
      return buf.slice(pos, Math.min(buf.byteLength, pos + len));
    }
    pos += len;
  }
  return undefined;
}

/** Pure-TS ALAC adapter implementing AudioCodecDecoder. */
export class PureTsAlacDecoderAdapter implements AudioCodecDecoder {
  readonly name = "pure-ts-alac";
  private decoder: PureTsAlacDecoder | null = null;

  configure(cfg: AudioCodecConfig): void {
    let params: AlacParams | null = null;
    if (cfg.cleanInit) {
      params = extractAlacParamsFromInit(cfg.cleanInit);
    }
    if (!params && cfg.description) {
      this.decoder = new PureTsAlacDecoder(cfg.description);
      return;
    }
    if (!params) {
      params = {
        maxSamplesPerFrame: 4096,
        sampleSize: cfg.bitDepth || 16,
        riceHistoryMult: 40,
        riceInitialHistory: 10,
        riceLimit: 14,
        channels: cfg.channels || 2,
        sampleRate: cfg.sampleRate || 44100,
      };
    }
    this.decoder = new PureTsAlacDecoder(params);
  }

  async decode(sample: Uint8Array, timestampUs: number): Promise<DecodedPcmFrame[]> {
    if (!this.decoder) throw new Error("alac adapter: not configured");
    const res = this.decoder.decodeToFloat32(sample);
    return [
      {
        channels: res.channels,
        samples: res.samples,
        sampleRate: res.sampleRate,
        timestampUs,
      },
    ];
  }

  async flush(): Promise<DecodedPcmFrame[]> {
    return [];
  }

  close(): void {
    this.decoder = null;
  }
}

interface WebCodecsAudioDataLike {
  readonly numberOfChannels: number;
  readonly numberOfFrames: number;
  readonly sampleRate: number;
  readonly timestamp: number;
  readonly format: string;
  copyTo(destination: Float32Array, options: { planeIndex: number; format?: string }): void;
  close(): void;
}

interface WebCodecsAudioDecoderLike {
  configure(config: { codec: string; sampleRate: number; numberOfChannels: number; description?: Uint8Array }): void;
  decode(chunk: unknown): void;
  flush(): Promise<void>;
  close(): void;
}

/**
 * Browser WebCodecs `AudioDecoder` adapter for AAC-LC (`mp4a.40.2`), HE-AAC (`mp4a.40.5`),
 * and stereo Atmos binaural/downmix streams.
 */
export class WebCodecsAudioDecoderAdapter implements AudioCodecDecoder {
  readonly name = "webcodecs-audio";
  private decoder: WebCodecsAudioDecoderLike | null = null;
  private queue: DecodedPcmFrame[] = [];
  private lastError: unknown = null;

  static isSupported(): boolean {
    const g = globalThis as { AudioDecoder?: unknown; EncodedAudioChunk?: unknown };
    return typeof g.AudioDecoder === "function" && typeof g.EncodedAudioChunk === "function";
  }

  configure(cfg: AudioCodecConfig): void {
    const g = globalThis as {
      AudioDecoder?: new (init: {
        output: (data: WebCodecsAudioDataLike) => void;
        error: (err: unknown) => void;
      }) => WebCodecsAudioDecoderLike;
    };
    if (!g.AudioDecoder) {
      throw new Error("WebCodecs AudioDecoder is not available in this runtime");
    }
    this.queue = [];
    this.lastError = null;

    const webCodecString =
      cfg.codec === "he" || cfg.codec === "he-binaural" || cfg.codec === "he-downmix"
        ? "mp4a.40.5"
        : cfg.codec === "xhe"
          ? "mp4a.40.42"
          : cfg.codec.startsWith("mp4a.")
            ? cfg.codec
            : "mp4a.40.2";

    const description = cfg.description ?? (cfg.cleanInit ? extractAacDescriptionFromInit(cfg.cleanInit) : undefined);

    this.decoder = new g.AudioDecoder({
      output: (audioData) => {
        try {
          const chCount = audioData.numberOfChannels;
          const frames = audioData.numberOfFrames;
          const channels: Float32Array[] = [];
          const isPlanar = audioData.format.endsWith("-planar");
          if (isPlanar) {
            for (let ch = 0; ch < chCount; ch++) {
              const buf = new Float32Array(frames);
              audioData.copyTo(buf, { planeIndex: ch, format: "f32-planar" });
              channels.push(buf);
            }
          } else {
            const interleaved = new Float32Array(frames * chCount);
            audioData.copyTo(interleaved, { planeIndex: 0, format: "f32" });
            for (let ch = 0; ch < chCount; ch++) {
              const buf = new Float32Array(frames);
              for (let i = 0; i < frames; i++) buf[i] = interleaved[i * chCount + ch]!;
              channels.push(buf);
            }
          }
          this.queue.push({
            channels,
            samples: frames,
            sampleRate: audioData.sampleRate,
            timestampUs: audioData.timestamp,
          });
        } finally {
          audioData.close();
        }
      },
      error: (err) => {
        this.lastError = err;
      },
    });

    this.decoder.configure({
      codec: webCodecString,
      sampleRate: cfg.sampleRate || 44100,
      numberOfChannels: cfg.channels || 2,
      description,
    });
  }

  async decode(sample: Uint8Array, timestampUs: number, durationUs: number): Promise<DecodedPcmFrame[]> {
    if (!this.decoder) throw new Error("webcodecs adapter: not configured");
    if (this.lastError) throw this.lastError;
    const g = globalThis as {
      EncodedAudioChunk?: new (init: {
        type: "key" | "delta";
        timestamp: number;
        duration?: number;
        data: Uint8Array;
      }) => unknown;
    };
    const chunk = new g.EncodedAudioChunk!({
      type: "key",
      timestamp: Math.round(timestampUs),
      duration: Math.round(durationUs),
      data: sample,
    });
    this.decoder.decode(chunk);
    await this.decoder.flush();
    if (this.lastError) throw this.lastError;
    const out = this.queue;
    this.queue = [];
    return out;
  }

  async flush(): Promise<DecodedPcmFrame[]> {
    if (!this.decoder) return [];
    await this.decoder.flush();
    const out = this.queue;
    this.queue = [];
    return out;
  }

  close(): void {
    if (this.decoder) {
      this.decoder.close();
      this.decoder = null;
    }
    this.queue = [];
  }
}

export type CodecDecoderFactory = (cfg: AudioCodecConfig) => AudioCodecDecoder;

export class AudioCodecRegistry {
  private readonly factories = new Map<string, CodecDecoderFactory>();

  constructor() {
    this.register("alac", () => new PureTsAlacDecoderAdapter());
    for (const c of ["aac", "he", "xhe", "aac-binaural", "aac-downmix", "he-binaural", "he-downmix"]) {
      this.register(c, () => new WebCodecsAudioDecoderAdapter());
    }
  }

  register(codec: string, factory: CodecDecoderFactory): void {
    this.factories.set(codec.toLowerCase(), factory);
  }

  create(cfg: AudioCodecConfig): AudioCodecDecoder {
    const key = cfg.codec.toLowerCase();
    const factory = this.factories.get(key);
    if (!factory) {
      throw new Error(`player: no AudioCodecDecoder registered for codec "${cfg.codec}"`);
    }
    const dec = factory(cfg);
    return dec;
  }
}
