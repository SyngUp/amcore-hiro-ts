// Full browser-native Apple Music lossless + live radio PlayerEngine (Layer 3).
// Orchestrates PlaybackResolver, FairPlay key prefetch, progressive Range fetching,
// AudioCodecRegistry (Pure-TS ALAC 24/192 + WebCodecs AAC/Atmos), AudioWorklet + GainNode (Sound Check)
// + AnalyserNode (24-band log spectrum), MediaSession, ActivityReporter, and optional PlaybackBackend fallback.

import { ActivityReporter, ContainerType, type ActivityContainer } from "../activity/reporter.js";
import type { AmpApiClient } from "../ampapi/client.js";
import { PREFETCH_KEY, type Segment } from "../hls/audio.js";
import type { Manager } from "../manager.js";
import {
  decryptClassicMp4,
  decryptFragmentDetailed,
  plausibilityChecker,
  type FragmentKeyset,
  type KeyIV,
} from "../mp4/index.js";
import { fetchDirectWithFallback, type HttpClient, type RouteTraceEntry } from "../net/http.js";
import { PlaybackResolver, type PlaybackKind, type ResolvedStream } from "../playback/resolver.js";
import { CoreError } from "../util/errors.js";
import { AudioCodecRegistry, type AudioCodecDecoder, type DecodedPcmFrame } from "./codecs.js";
import { RadioStreamController } from "./radio-stream.js";
import { SabPcmRingBuffer, isSharedArrayBufferAvailable } from "./ring-buffer.js";
import {
  computeLogSpectrum24,
  computeSoundCheck,
  volumeToLinearGain,
  type SoundCheckMode,
} from "./soundcheck.js";
import { AMCORE_WORKLET_PROCESSOR_NAME, createWorkletBlobUrl } from "./worklet-source.js";

export type PlayerState = "idle" | "loading" | "playing" | "paused" | "buffering" | "ended" | "error";

export interface PlayerTrackInput {
  id: string;
  kind?: PlaybackKind;
  quality?: string;
  selector?: string;
  storefront?: string;
  title?: string;
  artist?: string;
  album?: string;
  artworkUrl?: string;
  container?: ActivityContainer;
}

export interface PlayerSnapshot {
  state: PlayerState;
  trackId: string | null;
  quality: string;
  codec: string;
  sampleRate: number;
  bitDepth: number;
  positionSec: number;
  durationSec: number;
  bufferedSec: number;
  volume: number;
  soundCheck: SoundCheckMode;
  soundCheckGainDb: number;
  isLive: boolean;
}

/**
 * Optional alternate playback backend (e.g., Safari ManagedMediaSource / HTMLMediaElement fallback)
 * that callers can inject if they prefer native MSE over AudioWorklet.
 */
export interface PlaybackBackend {
  readonly name: string;
  loadStream(stream: ResolvedStream, keys: FragmentKeyset | null): Promise<void>;
  play(): Promise<void>;
  pause(): Promise<void>;
  seek(positionSec: number): Promise<void>;
  setGain(linearGain: number): void;
  getPositionSec(): number;
  dispose(): Promise<void> | void;
}

export interface PlayerEngineConfig {
  manager: Manager;
  ampApi?: AmpApiClient;
  resolver?: PlaybackResolver;
  activity?: ActivityReporter;
  codecs?: AudioCodecRegistry;
  directHttp?: HttpClient;
  /** Optional custom AudioContext (otherwise lazily created on play). */
  audioContext?: AudioContext;
  /** Optional custom PlaybackBackend (e.g. Safari ManagedMediaSource). */
  backend?: PlaybackBackend;
  /** Default playback quality ("hires" | "lossless" | "high" | "efficient" | "atmos-headphones" | "atmos-speakers"). */
  defaultQuality?: string;
  soundCheck?: SoundCheckMode;
  volume?: number;
  /** Automatically wire `navigator.mediaSession` metadata and action handlers. Default true. */
  enableMediaSession?: boolean;
  onStateChange?: (snapshot: PlayerSnapshot) => void;
  onError?: (err: unknown) => void;
  onTrace?: (entry: RouteTraceEntry) => void;
}

export class PlayerEngine {
  private readonly manager: Manager;
  private readonly resolver: PlaybackResolver;
  private readonly activity?: ActivityReporter;
  private readonly codecs: AudioCodecRegistry;
  private readonly directHttp?: HttpClient;
  private readonly backend?: PlaybackBackend;
  private readonly enableMediaSession: boolean;
  private readonly onStateChange?: (snapshot: PlayerSnapshot) => void;
  private readonly onError?: (err: unknown) => void;
  private readonly onTrace?: (entry: RouteTraceEntry) => void;

  private defaultQuality: string;
  private soundCheckMode: SoundCheckMode;
  private volume: number;
  private soundCheckLinearGain = 1;
  private soundCheckGainDb = 0;

  private audioCtx: AudioContext | null = null;
  private workletNode: AudioWorkletNode | null = null;
  private workletUrl: string | null = null;
  private workletLoadedCtx: WeakSet<AudioContext> = new WeakSet();
  private gainNode: GainNode | null = null;
  private analyserNode: AnalyserNode | null = null;
  private fftScratch: Uint8Array<ArrayBuffer> | null = null;
  private sabRing: SabPcmRingBuffer | null = null;

  private state: PlayerState = "idle";
  private currentInput: PlayerTrackInput | null = null;
  private currentStream: ResolvedStream | null = null;
  private currentKeys: FragmentKeyset | null = null;
  private currentDecoder: AudioCodecDecoder | null = null;
  private radioCtrl: RadioStreamController | null = null;
  private streamAbort: AbortController | null = null;

  private baseOffsetSec = 0;
  private framesPlayed = 0;
  private bufferedFrames = 0;
  private prefetchedNext: { input: PlayerTrackInput; stream: ResolvedStream; keys: FragmentKeyset | null } | null = null;

  constructor(cfg: PlayerEngineConfig) {
    this.manager = cfg.manager;
    this.directHttp = cfg.directHttp ?? cfg.manager.directHttp;
    this.resolver =
      cfg.resolver ??
      new PlaybackResolver({
        manager: cfg.manager,
        ampApi: cfg.ampApi,
        directHttp: this.directHttp,
      });
    this.activity = cfg.activity;
    this.codecs = cfg.codecs ?? new AudioCodecRegistry();
    this.backend = cfg.backend;
    this.audioCtx = cfg.audioContext ?? null;
    this.defaultQuality = cfg.defaultQuality ?? "lossless";
    this.soundCheckMode = cfg.soundCheck ?? "track";
    this.volume = cfg.volume ?? 1;
    this.enableMediaSession = cfg.enableMediaSession ?? true;
    this.onStateChange = cfg.onStateChange;
    this.onError = cfg.onError;
    this.onTrace = cfg.onTrace;
  }

  getSnapshot(): PlayerSnapshot {
    const sr = this.currentStream?.sampleRate || this.audioCtx?.sampleRate || 44100;
    const positionSec = this.backend
      ? this.backend.getPositionSec()
      : this.baseOffsetSec + this.framesPlayed / sr;
    return {
      state: this.state,
      trackId: this.currentStream?.id ?? this.currentInput?.id ?? null,
      quality: this.currentStream?.quality ?? this.defaultQuality,
      codec: this.currentStream?.codec ?? "",
      sampleRate: sr,
      bitDepth: this.currentStream?.bitDepth ?? 16,
      positionSec: Math.max(0, positionSec),
      durationSec: this.currentStream?.durationSec ?? 0,
      bufferedSec: this.bufferedFrames / sr,
      volume: this.volume,
      soundCheck: this.soundCheckMode,
      soundCheckGainDb: this.soundCheckGainDb,
      isLive: this.currentStream?.kind === "radio",
    };
  }

  /** Returns 24 logarithmically-spaced spectrum bands in [0, 1] from the active AnalyserNode. */
  getSpectrum24(): Float32Array {
    if (!this.analyserNode || !this.audioCtx) return new Float32Array(24);
    if (!this.fftScratch || this.fftScratch.byteLength !== this.analyserNode.frequencyBinCount) {
      this.fftScratch = new Uint8Array(new ArrayBuffer(this.analyserNode.frequencyBinCount));
    }
    this.analyserNode.getByteFrequencyData(this.fftScratch);
    return computeLogSpectrum24(this.fftScratch, this.audioCtx.sampleRate);
  }

  setVolume(volume: number): void {
    this.volume = Math.max(0, Math.min(1, Number.isFinite(volume) ? volume : 1));
    this.applyEffectiveGain();
    this.emitState();
  }

  setSoundCheck(mode: SoundCheckMode): void {
    this.soundCheckMode = mode;
    this.recomputeSoundCheck();
    this.applyEffectiveGain();
    this.emitState();
  }

  /** Speculatively resolves & prefetches FairPlay keys for the next track in queue for gapless transitions. */
  async preloadNext(input: PlayerTrackInput, signal?: AbortSignal): Promise<void> {
    const stream = await this.resolver.resolve({
      id: input.id,
      kind: input.kind ?? (input.id.startsWith("i.") ? "upload" : "catalog"),
      quality: input.quality ?? this.defaultQuality,
      ahead: true,
      selector: input.selector,
      storefront: input.storefront,
      signal,
      onTrace: this.onTrace,
    });
    const keys = stream.mediaPlaylist ? await this.fetchStreamKeys(stream, input.selector, false, signal) : null;
    this.prefetchedNext = { input, stream, keys };
  }

  /** Loads and immediately begins playing a catalog song, library/upload track, or live radio station. */
  async play(input: PlayerTrackInput): Promise<void> {
    this.stopCurrentPipeline(false);
    this.currentInput = input;
    this.setState("loading");

    try {
      let stream: ResolvedStream;
      let keys: FragmentKeyset | null = null;
      if (this.prefetchedNext && this.prefetchedNext.input.id === input.id) {
        stream = this.prefetchedNext.stream;
        keys = this.prefetchedNext.keys;
        this.prefetchedNext = null;
      } else {
        stream = await this.resolver.resolve({
          id: input.id,
          kind: input.kind ?? (input.id.startsWith("i.") ? "upload" : "catalog"),
          quality: input.quality ?? this.defaultQuality,
          selector: input.selector,
          storefront: input.storefront,
          onTrace: this.onTrace,
        });
      }

      this.currentStream = stream;
      this.baseOffsetSec = 0;
      this.framesPlayed = 0;
      this.bufferedFrames = 0;
      this.recomputeSoundCheck();
      this.updateMediaSession(input, stream);

      if (this.backend) {
        if (!keys && stream.mediaPlaylist) {
          keys = await this.fetchStreamKeys(stream, input.selector, false);
        }
        this.currentKeys = keys;
        this.applyEffectiveGain();
        await this.backend.loadStream(stream, keys);
        await this.backend.play();
        this.setState("playing");
        this.reportActivityStart(input, stream, 0);
        return;
      }

      await this.ensureAudioGraph(stream.sampleRate);
      this.applyEffectiveGain();

      if (stream.kind === "radio" && stream.radioStation && stream.radioAsset) {
        await this.startRadioPlayback(input, stream);
        return;
      }

      if (stream.classic) {
        await this.startClassicPlayback(input, stream);
        return;
      }

      if (!stream.mediaPlaylist || !stream.cleanInit) {
        throw new CoreError("unavailable", "player.play", `track ${input.id} has no playable HLS playlist`);
      }

      if (!keys) {
        keys = await this.fetchStreamKeys(stream, input.selector, false);
      }
      this.currentKeys = keys;

      this.workletNode?.port.postMessage({ type: "reset", frameOffset: 0 });
      this.workletNode?.port.postMessage({ type: "play" });
      await this.audioCtx?.resume();
      this.setState("playing");
      this.reportActivityStart(input, stream, 0);

      void this.streamSegmentsFrom(0, stream, keys, input.selector);
    } catch (err) {
      this.setState("error");
      this.onError?.(err);
      throw err;
    }
  }

  async pause(): Promise<void> {
    if (this.state !== "playing" && this.state !== "buffering") return;
    const pos = this.getSnapshot().positionSec;
    if (this.backend) {
      await this.backend.pause();
    } else {
      this.workletNode?.port.postMessage({ type: "pause" });
      await this.audioCtx?.suspend();
    }
    this.activity?.pause(pos);
    this.setState("paused");
  }

  async resume(): Promise<void> {
    if (this.state !== "paused") return;
    if (this.backend) {
      await this.backend.play();
    } else {
      this.workletNode?.port.postMessage({ type: "play" });
      await this.audioCtx?.resume();
    }
    if (this.currentInput && this.currentStream) {
      this.reportActivityStart(this.currentInput, this.currentStream, this.getSnapshot().positionSec);
    }
    this.setState("playing");
  }

  async seek(positionSec: number): Promise<void> {
    if (!this.currentStream || this.currentStream.kind === "radio") return;
    const clamped = Math.max(0, Math.min(this.currentStream.durationSec || positionSec, positionSec));
    const prevPos = this.getSnapshot().positionSec;
    this.activity?.scrub(prevPos, clamped);

    if (this.backend) {
      await this.backend.seek(clamped);
      this.emitState();
      return;
    }

    if (!this.currentStream.mediaPlaylist || !this.currentKeys) return;
    this.streamAbort?.abort();
    this.sabRing?.clear();
    this.workletNode?.port.postMessage({ type: "reset", frameOffset: 0 });
    this.baseOffsetSec = clamped;
    this.framesPlayed = 0;
    this.bufferedFrames = 0;

    // Locate segment covering clamped position
    const segs = this.currentStream.mediaPlaylist.segments;
    let acc = 0;
    let segIdx = 0;
    for (let i = 0; i < segs.length; i++) {
      if (acc + segs[i]!.duration > clamped) {
        segIdx = i;
        break;
      }
      acc += segs[i]!.duration;
      segIdx = i;
    }

    this.workletNode?.port.postMessage({ type: "play" });
    this.setState("buffering");
    void this.streamSegmentsFrom(segIdx, this.currentStream, this.currentKeys, this.currentInput?.selector);
  }

  async stop(): Promise<void> {
    await this.activity?.flush(this.getSnapshot().positionSec);
    this.stopCurrentPipeline(true);
    this.setState("idle");
  }

  async dispose(): Promise<void> {
    await this.stop();
    if (this.backend) await this.backend.dispose();
    if (this.workletUrl) {
      URL.revokeObjectURL(this.workletUrl);
      this.workletUrl = null;
    }
    if (this.audioCtx) {
      await this.audioCtx.close().catch(() => undefined);
      this.audioCtx = null;
    }
  }

  private stopCurrentPipeline(resetState: boolean): void {
    this.streamAbort?.abort();
    this.streamAbort = null;
    this.radioCtrl?.stop();
    this.radioCtrl = null;
    this.currentDecoder?.close();
    this.currentDecoder = null;
    this.sabRing?.clear();
    this.workletNode?.port.postMessage({ type: "pause" });
    if (resetState) {
      this.currentStream = null;
      this.currentKeys = null;
      this.currentInput = null;
    }
  }

  private async ensureAudioGraph(sampleRate: number): Promise<void> {
    const AudioCtxCtor = (globalThis as { AudioContext?: typeof AudioContext }).AudioContext;
    if (!this.audioCtx) {
      if (!AudioCtxCtor) throw new Error("player: AudioContext is not available in this runtime");
      this.audioCtx = new AudioCtxCtor({ sampleRate: sampleRate || 44100 });
    }
    if (!this.workletLoadedCtx.has(this.audioCtx)) {
      if (!this.workletUrl) this.workletUrl = createWorkletBlobUrl();
      await this.audioCtx.audioWorklet.addModule(this.workletUrl);
      this.workletLoadedCtx.add(this.audioCtx);
    }
    if (!this.workletNode) {
      const useSab = isSharedArrayBufferAvailable();
      this.sabRing = useSab ? new SabPcmRingBuffer({ channels: 2, capacityFrames: Math.max(65536, sampleRate * 4) }) : null;
      this.workletNode = new AudioWorkletNode(this.audioCtx, AMCORE_WORKLET_PROCESSOR_NAME, {
        numberOfInputs: 0,
        numberOfOutputs: 1,
        outputChannelCount: [2],
        processorOptions: {
          channels: 2,
          sab: this.sabRing?.buffer ?? null,
        },
      });
      this.workletNode.port.onmessage = (e) => {
        const msg = e.data as { type?: string; framesPlayed?: number; bufferedFrames?: number };
        if (msg.type === "clock") {
          this.framesPlayed = msg.framesPlayed ?? this.framesPlayed;
          this.bufferedFrames = msg.bufferedFrames ?? this.bufferedFrames;
          this.emitState();
        } else if (msg.type === "underrun") {
          if (this.state === "playing") this.setState("buffering");
        } else if (msg.type === "recovered") {
          if (this.state === "buffering") this.setState("playing");
        }
      };

      this.gainNode = this.audioCtx.createGain();
      this.analyserNode = this.audioCtx.createAnalyser();
      this.analyserNode.fftSize = 2048;
      this.analyserNode.smoothingTimeConstant = 0.78;

      this.workletNode.connect(this.gainNode);
      this.gainNode.connect(this.analyserNode);
      this.analyserNode.connect(this.audioCtx.destination);
    }
  }

  private pushPcmFrame(frame: DecodedPcmFrame): void {
    if (this.sabRing) {
      let off = 0;
      while (off < frame.samples) {
        const wrote = this.sabRing.push(frame.channels, off, frame.samples - off);
        if (wrote === 0) break;
        off += wrote;
      }
    } else if (this.workletNode) {
      const copies = frame.channels.map((c) => c.slice());
      const transfer = copies.map((c) => c.buffer);
      this.workletNode.port.postMessage({ type: "push", planes: copies }, transfer);
    }
  }

  /** Paces PCM writes against a finite SAB ring buffer instead of dropping overflow frames. */
  private async pushPcmFrameAsync(frame: DecodedPcmFrame, signal: AbortSignal): Promise<void> {
    if (this.sabRing) {
      let off = 0;
      while (off < frame.samples) {
        if (signal.aborted) return;
        const wrote = this.sabRing.push(frame.channels, off, frame.samples - off);
        if (wrote > 0) {
          off += wrote;
          this.bufferedFrames += wrote;
          continue;
        }
        await new Promise<void>((resolve) => {
          const onAbort = () => {
            clearTimeout(timer);
            resolve();
          };
          const timer = setTimeout(() => {
            signal.removeEventListener("abort", onAbort);
            resolve();
          }, 10);
          signal.addEventListener("abort", onAbort, { once: true });
        });
      }
    } else if (this.workletNode) {
      const copies = frame.channels.map((c) => c.slice());
      const transfer = copies.map((c) => c.buffer);
      this.workletNode.port.postMessage({ type: "push", planes: copies }, transfer);
      this.bufferedFrames += frame.samples;
    }
  }

  private async startClassicPlayback(input: PlayerTrackInput, stream: ResolvedStream): Promise<void> {
    const classic = stream.classic!;
    const client = this.manager.client(input.selector);
    const ac = new AbortController();
    this.streamAbort = ac;

    const resp = await fetchDirectWithFallback({
      label: "classic-audio",
      url: classic.asset.url,
      directHttp: this.directHttp,
      fallbackHttp: client.http,
      fallbackHeaders: { "User-Agent": client.userAgent },
      signal: ac.signal,
      onTrace: this.onTrace,
    });
    if (ac.signal.aborted) return;

    const decrypted = decryptClassicMp4(resp.body, classic.keysByTrack);
    if (!this.audioCtx) {
      throw new CoreError("unsupported", "player.classic", "AudioContext unavailable for Classic audio decoding");
    }
    const copy = new ArrayBuffer(decrypted.data.byteLength);
    new Uint8Array(copy).set(decrypted.data);
    const audioBuf = await this.audioCtx.decodeAudioData(copy);
    if (ac.signal.aborted) return;

    this.workletNode?.port.postMessage({ type: "reset", frameOffset: 0 });
    this.workletNode?.port.postMessage({ type: "play" });
    await this.audioCtx.resume();
    this.setState("playing");
    this.reportActivityStart(input, stream, 0);

    const chCount = Math.min(2, Math.max(1, audioBuf.numberOfChannels));
    const total = audioBuf.length;
    const chunkSamples = 4096;
    for (let off = 0; off < total; off += chunkSamples) {
      if (ac.signal.aborted) return;
      const n = Math.min(chunkSamples, total - off);
      const planes: Float32Array[] = [];
      for (let c = 0; c < chCount; c++) {
        planes.push(audioBuf.getChannelData(c).slice(off, off + n));
      }
      await this.pushPcmFrameAsync(
        {
          channels: planes,
          samples: n,
          sampleRate: audioBuf.sampleRate,
          timestampUs: Math.round((off / audioBuf.sampleRate) * 1_000_000),
        },
        ac.signal,
      );
    }
    if (!ac.signal.aborted) {
      this.workletNode?.port.postMessage({ type: "eof" });
    }
  }

  private async startRadioPlayback(input: PlayerTrackInput, stream: ResolvedStream): Promise<void> {
    this.workletNode?.port.postMessage({ type: "reset", frameOffset: 0 });
    this.workletNode?.port.postMessage({ type: "play" });
    await this.audioCtx?.resume();
    this.setState("playing");
    this.reportActivityStart(input, stream, 0);

    let decoder: AudioCodecDecoder | null = null;
    this.radioCtrl = new RadioStreamController({
      manager: this.manager,
      station: stream.radioStation!,
      asset: stream.radioAsset!,
      selector: input.selector,
      directHttp: this.directHttp,
      onInitSegment: (cleanInit) => {
        decoder?.close();
        decoder = this.codecs.create({
          codec: stream.codec,
          sampleRate: stream.sampleRate,
          channels: 2,
          cleanInit,
        });
        decoder.configure({
          codec: stream.codec,
          sampleRate: stream.sampleRate,
          channels: 2,
          cleanInit,
        });
        this.currentDecoder = decoder;
      },
      onSegment: async (res) => {
        if (!decoder) return;
        let tsUs = Number(res.baseDecodeTime) * (1_000_000 / (stream.sampleRate || 44100));
        for (const sample of res.samples) {
          const durUs = (sample.duration * 1_000_000) / (stream.sampleRate || 44100);
          const frames = await decoder.decode(sample.data, tsUs, durUs);
          for (const f of frames) this.pushPcmFrame(f);
          tsUs += durUs;
        }
      },
      onError: (err) => this.onError?.(err),
      onTrace: this.onTrace,
    });
    void this.radioCtrl.start();
  }

  private async streamSegmentsFrom(
    startSegIdx: number,
    stream: ResolvedStream,
    initialKeys: FragmentKeyset,
    selector?: string,
  ): Promise<void> {
    const abort = new AbortController();
    this.streamAbort = abort;
    const signal = abort.signal;
    const client = this.manager.client(selector);
    const media = stream.mediaPlaylist!;
    let keys = initialKeys;

    const decoder = this.codecs.create({
      codec: stream.codec,
      sampleRate: stream.sampleRate,
      channels: 2,
      bitDepth: stream.bitDepth,
      cleanInit: stream.cleanInit,
    });
    await decoder.configure({
      codec: stream.codec,
      sampleRate: stream.sampleRate,
      channels: 2,
      bitDepth: stream.bitDepth,
      cleanInit: stream.cleanInit,
    });
    this.currentDecoder = decoder;

    const checkPlausible = plausibilityChecker(stream.codec);
    let verifiedFirst = false;

    try {
      for (let i = startSegIdx; i < media.segments.length; i++) {
        if (signal.aborted) return;
        const seg = media.segments[i]!;
        const enc = await this.fetchSegmentBytes(seg, client.http, client.userAgent, signal);
        let dec = decryptFragmentDetailed(enc, keys, { extractSamples: true, emitFragmentBytes: false });

        if (!verifiedFirst && checkPlausible && dec.samples.length > 0) {
          verifiedFirst = true;
          if (!checkPlausible(dec.samples.map((s) => s.data))) {
            keys = await this.fetchStreamKeys(stream, selector, true, signal);
            this.currentKeys = keys;
            dec = decryptFragmentDetailed(enc, keys, { extractSamples: true, emitFragmentBytes: false });
          }
        }

        let tsUs = Number(dec.baseDecodeTime) * (1_000_000 / (stream.sampleRate || 44100));
        for (const sample of dec.samples) {
          if (signal.aborted) return;
          const durUs = (sample.duration * 1_000_000) / (stream.sampleRate || 44100);
          const frames = await decoder.decode(sample.data, tsUs, durUs);
          for (const f of frames) this.pushPcmFrame(f);
          tsUs += durUs;
        }
        if (this.state === "buffering") this.setState("playing");
      }

      const flushed = await decoder.flush();
      for (const f of flushed) this.pushPcmFrame(f);
    } catch (err) {
      if (signal.aborted) return;
      this.setState("error");
      this.onError?.(err);
    }
  }

  private async fetchSegmentBytes(
    seg: Segment,
    fallbackHttp: HttpClient,
    userAgent: string,
    signal: AbortSignal,
  ): Promise<Uint8Array> {
    const headers: Record<string, string> = {};
    if (seg.byteRange) {
      headers["Range"] = `bytes=${seg.byteRange.offset}-${seg.byteRange.offset + seg.byteRange.length - 1}`;
    }
    const resp = await fetchDirectWithFallback({
      label: "player-segment",
      url: seg.uri,
      directHttp: Object.keys(headers).length === 0 ? this.directHttp : undefined,
      fallbackHttp: this.directHttp
        ? {
            do: (r) =>
              this.directHttp!.do({ ...r, headers: { ...r.headers, ...headers } }).catch(() =>
                fallbackHttp.do({ ...r, headers: { "User-Agent": userAgent, ...headers } }),
              ),
          }
        : fallbackHttp,
      fallbackHeaders: { "User-Agent": userAgent, ...headers },
      signal,
      onTrace: this.onTrace,
    });
    return resp.body;
  }

  private async fetchStreamKeys(
    stream: ResolvedStream,
    selector: string | undefined,
    forceRefresh: boolean,
    signal?: AbortSignal,
  ): Promise<FragmentKeyset> {
    const media = stream.mediaPlaylist!;
    const byDescIndex = new Map<number, KeyIV>();
    const byUri = new Map<string, KeyIV>();
    const uris = media.keys.length > 0 ? media.keys : [PREFETCH_KEY];
    let last: KeyIV | null = null;
    for (let i = 0; i < uris.length; i++) {
      const uri = uris[i]!;
      let kv = byUri.get(uri);
      if (!kv) {
        const reqAdam = uri === PREFETCH_KEY ? "0" : stream.id;
        let k;
        try {
          k = await this.manager.key(reqAdam, uri, {
            selector,
            certUrl: stream.fpsCertUrl,
            forceRefresh,
            signal,
            onTrace: this.onTrace,
          });
        } catch (err) {
          if (reqAdam === "0") {
            k = await this.manager.key(stream.id, uri, {
              selector,
              certUrl: stream.fpsCertUrl,
              forceRefresh,
              signal,
              onTrace: this.onTrace,
            });
          } else {
            throw err;
          }
        }
        kv = { key: k.key, iv: k.iv };
        byUri.set(uri, kv);
      }
      // 1-based sample_description_index matches media.keys order (sdi=1 -> PREFETCH_KEY, sdi=2 -> track key).
      byDescIndex.set(i + 1, kv);
      last = kv;
    }
    if (!last) throw new CoreError("crypto", "player.fetchKeys", `no FairPlay keys for ${stream.id}`);
    return { byDescIndex, fallback: last, defaultDescIndex: 1 };
  }

  private recomputeSoundCheck(): void {
    const res = computeSoundCheck(this.currentStream?.loudness, this.soundCheckMode);
    this.soundCheckLinearGain = res.linearGain;
    this.soundCheckGainDb = res.gainDb;
  }

  private applyEffectiveGain(): void {
    const effective = volumeToLinearGain(this.volume) * this.soundCheckLinearGain;
    if (this.backend) {
      this.backend.setGain(effective);
    } else if (this.gainNode && this.audioCtx) {
      this.gainNode.gain.setTargetAtTime(effective, this.audioCtx.currentTime, 0.015);
    }
  }

  private reportActivityStart(input: PlayerTrackInput, stream: ResolvedStream, posSec: number): void {
    if (!this.activity) return;
    this.activity.start(
      {
        id: stream.id,
        durationSec: stream.durationSec,
        isLibrary: stream.kind === "library" || stream.kind === "upload",
        container:
          input.container ??
          (stream.kind === "radio"
            ? { type: ContainerType.Radio, ids: { stationId: stream.id } }
            : undefined),
      },
      posSec,
    );
  }

  private updateMediaSession(input: PlayerTrackInput, stream: ResolvedStream): void {
    if (!this.enableMediaSession) return;
    const nav = (globalThis as { navigator?: { mediaSession?: MediaSession } }).navigator;
    const ms = nav?.mediaSession;
    const MetaCtor = (globalThis as { MediaMetadata?: typeof MediaMetadata }).MediaMetadata;
    if (!ms || !MetaCtor) return;

    const art = input.artworkUrl || stream.metadata?.artworkUrl;
    ms.metadata = new MetaCtor({
      title: input.title || stream.metadata?.title || stream.radioStation?.name || stream.id,
      artist: input.artist || stream.metadata?.artist || "",
      album: input.album || stream.metadata?.album || "",
      artwork: art ? [{ src: art.replace(/\{w\}x\{h\}/gi, "512x512").replace(/\{f\}/gi, "jpg"), sizes: "512x512" }] : [],
    });
    try {
      ms.setActionHandler("play", () => void this.resume());
      ms.setActionHandler("pause", () => void this.pause());
      ms.setActionHandler("seekto", (d) => {
        if (typeof d.seekTime === "number") void this.seek(d.seekTime);
      });
    } catch {
      // Ignore unsupported actions
    }
  }

  private setState(next: PlayerState): void {
    this.state = next;
    this.emitState();
  }

  private emitState(): void {
    this.onStateChange?.(this.getSnapshot());
  }
}
