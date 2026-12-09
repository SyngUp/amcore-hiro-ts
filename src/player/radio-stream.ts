// Live Apple Music Radio CMAF continuous streaming controller (Layer 3).
// Polls live HLS media playlists, prefetches rotating `skd://linear/` FairPlay keys via Manager.radioKey(),
// decrypts incoming CMAF segments, rebases `tfdt` decode timestamps monotonically across discontinuities,
// and emits continuous decrypted samples + fMP4 fragments.

import { parseAudioMaster, parseMediaPlaylist, selectAudioVariant, type MediaPlaylist, type Segment } from "../hls/audio.js";
import type { Manager } from "../manager.js";
import {
  decryptFragmentDetailed,
  parseTencEntries,
  rebaseFragmentTfdt,
  transformInitSegment,
  type DecryptedFragmentResult,
  type FragmentKeyset,
  type KeyIV,
  type TencInfo,
} from "../mp4/index.js";
import { fetchDirectWithFallback, type HttpClient, type RouteTraceEntry } from "../net/http.js";
import type { RadioAsset, RadioStationInfo } from "../radio.js";
import { fromUtf8 } from "../util/bytes.js";

export interface RadioStreamOptions {
  manager: Manager;
  station: RadioStationInfo;
  asset: RadioAsset;
  selector?: string;
  directHttp?: HttpClient;
  /** Preferred codec ("aac" or "he"). Default "aac". */
  preferredCodec?: string;
  /** Maximum consecutive poll errors before aborting. Default 5. */
  maxConsecutiveErrors?: number;
  /** Optional custom sleep function (injectable for deterministic tests). */
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  onInitSegment?: (cleanInit: Uint8Array, mapUri: string) => void;
  onSegment?: (result: DecryptedFragmentResult, segment: Segment) => Promise<void> | void;
  onKeyRotated?: (keyUri: string) => void;
  onError?: (err: unknown) => void;
  onTrace?: (entry: RouteTraceEntry) => void;
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason ?? new DOMException("Aborted", "AbortError"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export class RadioStreamController {
  private readonly opts: RadioStreamOptions;
  private readonly directHttp?: HttpClient;
  private readonly sleepFn: (ms: number, signal?: AbortSignal) => Promise<void>;

  private abortCtrl: AbortController | null = null;
  private running = false;
  private mediaPlaylistUrl = "";
  private lastMapUri = "";
  private lastSequence = -1;
  private activeKeyUri = "";
  private activeKey: KeyIV | null = null;
  private activeTenc: Map<number, TencInfo> | undefined;
  private keyCache = new Map<string, KeyIV>();
  private nextRebasedTfdt = 0n;

  constructor(opts: RadioStreamOptions) {
    this.opts = opts;
    this.directHttp = opts.directHttp ?? opts.manager.directHttp;
    this.sleepFn = opts.sleep ?? defaultSleep;
  }

  get isRunning(): boolean {
    return this.running;
  }

  get rebasedDecodeTime(): bigint {
    return this.nextRebasedTfdt;
  }

  stop(): void {
    this.running = false;
    this.abortCtrl?.abort();
    this.abortCtrl = null;
  }

  /** Resolves the master playlist -> live media playlist URL once. */
  async resolveMediaPlaylistUrl(signal?: AbortSignal): Promise<string> {
    if (this.mediaPlaylistUrl) return this.mediaPlaylistUrl;
    const client = this.opts.manager.client(this.opts.selector);
    const resp = await fetchDirectWithFallback({
      label: "radio-master.m3u8",
      url: this.opts.asset.hlsUrl,
      directHttp: this.directHttp,
      fallbackHttp: client.http,
      fallbackHeaders: { "User-Agent": client.userAgent },
      signal,
      onTrace: this.opts.onTrace,
    });
    const text = fromUtf8(resp.body);
    if (text.includes("#EXT-X-STREAM-INF:")) {
      const variants = parseAudioMaster(text, this.opts.asset.hlsUrl);
      const preferred = this.opts.preferredCodec || "aac";
      let chosen = variants[0];
      try {
        chosen = selectAudioVariant(variants, preferred);
      } catch {
        try {
          chosen = selectAudioVariant(variants, "he");
        } catch {
          chosen = variants[0];
        }
      }
      if (!chosen) throw new Error("radio: master playlist has no playable audio variants");
      this.mediaPlaylistUrl = chosen.uri;
    } else {
      this.mediaPlaylistUrl = this.opts.asset.hlsUrl;
    }
    return this.mediaPlaylistUrl;
  }

  /** Performs a single live poll cycle: fetches playlist, rotates keys, decrypts & rebases new segments. */
  async pollOnce(signal?: AbortSignal): Promise<{ newSegments: number; targetDurationSec: number; endList: boolean }> {
    const client = this.opts.manager.client(this.opts.selector);
    const mediaUrl = await this.resolveMediaPlaylistUrl(signal);
    const resp = await fetchDirectWithFallback({
      label: "radio-media.m3u8",
      url: mediaUrl,
      directHttp: this.directHttp,
      fallbackHttp: client.http,
      fallbackHeaders: { "User-Agent": client.userAgent },
      signal,
      onTrace: this.opts.onTrace,
    });
    const playlist: MediaPlaylist = parseMediaPlaylist(fromUtf8(resp.body), mediaUrl);

    // Prefetch any new FairPlay keys advertised in this playlist window (when DRM is enabled).
    const hasDrm = this.opts.asset.hasDrm !== false;
    if (hasDrm) {
      for (const keyUri of playlist.keys) {
        if (!keyUri || keyUri.includes("P000000000") || this.keyCache.has(keyUri)) continue;
        const fetched = await this.opts.manager.radioKey(keyUri, this.opts.asset.certUrl, {
          selector: this.opts.selector,
          keyServerUrl: this.opts.asset.keyServerUrl,
          stationId: this.opts.station.stationId,
          queryParameters: this.opts.asset.keyServerQueryParameters,
          signal,
        });
        this.keyCache.set(keyUri, { key: fetched.key, iv: fetched.iv });
      }
    }

    // Start near the live edge on first poll (last 2 segments for fast start without starvation).
    let segmentsToProcess: Segment[];
    if (this.lastSequence < 0) {
      const startIdx = Math.max(0, playlist.segments.length - 2);
      segmentsToProcess = playlist.segments.slice(startIdx);
    } else {
      segmentsToProcess = playlist.segments.filter((s) => s.mediaSequence > this.lastSequence);
    }

    let processed = 0;
    for (const seg of segmentsToProcess) {
      if (signal?.aborted) break;

      // Refresh init segment if EXT-X-MAP changed (common on live radio program/ad boundaries).
      if (seg.mapURI && seg.mapURI !== this.lastMapUri) {
        const initResp = await fetchDirectWithFallback({
          label: "radio-init.mp4",
          url: seg.mapURI,
          directHttp: this.directHttp,
          fallbackHttp: client.http,
          fallbackHeaders: { "User-Agent": client.userAgent },
          signal,
          onTrace: this.opts.onTrace,
        });
        const parsedTenc = parseTencEntries(initResp.body);
        this.activeTenc = parsedTenc.size > 0 ? parsedTenc : undefined;
        const cleanInit = transformInitSegment(initResp.body, 0);
        this.lastMapUri = seg.mapURI;
        this.opts.onInitSegment?.(cleanInit, seg.mapURI);
      }

      // Resolve key for this segment (clear segments skip DRM).
      if (hasDrm && seg.keyURI && seg.keyURI !== this.activeKeyUri) {
        let kv = this.keyCache.get(seg.keyURI);
        if (!kv) {
          const fetched = await this.opts.manager.radioKey(seg.keyURI, this.opts.asset.certUrl, {
            selector: this.opts.selector,
            keyServerUrl: this.opts.asset.keyServerUrl,
            stationId: this.opts.station.stationId,
            queryParameters: this.opts.asset.keyServerQueryParameters,
            signal,
          });
          kv = { key: fetched.key, iv: fetched.iv };
          this.keyCache.set(seg.keyURI, kv);
        }
        this.activeKeyUri = seg.keyURI;
        this.activeKey = kv;
        this.opts.onKeyRotated?.(seg.keyURI);
      }

      // Fetch CMAF segment.
      const segResp = await fetchDirectWithFallback({
        label: "radio-seg.m4s",
        url: seg.uri,
        directHttp: this.directHttp,
        fallbackHttp: client.http,
        fallbackHeaders: { "User-Agent": client.userAgent },
        signal,
        onTrace: this.opts.onTrace,
      });

      let decrypted: DecryptedFragmentResult;
      if (!hasDrm || !seg.keyURI) {
        const rebased = rebaseFragmentTfdt(segResp.body, this.nextRebasedTfdt);
        decrypted = {
          fragmentBytes: rebased,
          samples: [],
          baseDecodeTime: this.nextRebasedTfdt,
          totalDuration: BigInt(Math.round((seg.duration || 0) * 44100)),
        };
      } else {
        const keyset: FragmentKeyset = this.activeKey
          ? {
              byDescIndex: new Map([[1, this.activeKey]]),
              fallback: this.activeKey,
              defaultDescIndex: 1,
              tencByDescIndex: this.activeTenc,
            }
          : {
              byDescIndex: new Map(),
              fallback: { key: new Uint8Array(16), iv: new Uint8Array(16) },
              defaultDescIndex: 1,
              tencByDescIndex: this.activeTenc,
            };

        decrypted = decryptFragmentDetailed(segResp.body, keyset, {
          extractSamples: true,
          emitFragmentBytes: true,
          rebaseTfdt: this.nextRebasedTfdt,
        });
      }
      this.nextRebasedTfdt += decrypted.totalDuration;
      this.lastSequence = seg.mediaSequence;
      processed++;

      await this.opts.onSegment?.(decrypted, seg);
    }

    return {
      newSegments: processed,
      targetDurationSec: playlist.targetDuration || 6,
      endList: playlist.endList,
    };
  }

  /** Runs the continuous live radio polling loop until `stop()` or abort. */
  async start(externalSignal?: AbortSignal): Promise<void> {
    if (this.running) return;
    this.running = true;
    this.abortCtrl = new AbortController();
    const signal = this.abortCtrl.signal;
    const onExtAbort = () => this.stop();
    externalSignal?.addEventListener("abort", onExtAbort, { once: true });

    const maxErrors = this.opts.maxConsecutiveErrors ?? 5;
    let consecutiveErrors = 0;

    try {
      while (this.running && !signal.aborted) {
        try {
          const { targetDurationSec, endList } = await this.pollOnce(signal);
          consecutiveErrors = 0;
          if (endList) break;
          const waitMs = Math.max(1000, Math.round(targetDurationSec * 500));
          await this.sleepFn(waitMs, signal);
        } catch (err) {
          if (signal.aborted || !this.running) break;
          consecutiveErrors++;
          this.opts.onError?.(err);
          if (consecutiveErrors >= maxErrors) throw err;
          await this.sleepFn(Math.min(5000, 500 * consecutiveErrors), signal);
        }
      }
    } finally {
      externalSignal?.removeEventListener("abort", onExtAbort);
      this.running = false;
    }
  }
}
