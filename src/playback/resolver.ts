// Unified playback stream resolver (aligned with amcore-hiro-go/playback).
// Resolves Catalog songs, Library tracks, iCloud Uploads, and Live Radio stations
// into a ResolvedStream ready for either PlayerEngine or Downloader.

import type { AmpApiClient } from "../ampapi/client.js";
import type { DispatchTrackMetadata } from "../client.js";
import {
  Codec,
  isAudioGroupQuality,
  parseAudioMaster,
  parseMediaPlaylist,
  selectAudioVariant,
  validateQualityPriority,
  type AudioVariant,
  type MediaPlaylist,
} from "../hls/audio.js";
import type { Manager } from "../manager.js";
import {
  inspectInitDefaults,
  parseTencEntries,
  readLoudness,
  transformInitSegment,
  type InitDefaults,
  type Loudness,
  type TencInfo,
} from "../mp4/index.js";
import {
  deriveAssetKeys,
  normalizeVideoQuality,
  selectClassicAsset,
  type ClassicAsset,
  type TrackKeyMaterial,
} from "../fairplay/classic.js";
import { fetchDirectWithFallback, type HttpClient, type RouteTraceEntry } from "../net/http.js";
import type { RadioAsset, RadioStationInfo } from "../radio.js";
import { fromUtf8 } from "../util/bytes.js";
import { CoreError } from "../util/errors.js";

export type PlaybackKind = "catalog" | "library" | "upload" | "radio";

export interface PlaybackRequest {
  id: string;
  kind: PlaybackKind;
  /** Tier ("efficient" | "high" | "lossless" | "hires" | "atmos-headphones" | "atmos-speakers" | "alac" | "ac3" | "auto") or exact HLS `audio-*` GROUP-ID. */
  quality: string;
  /** Optional ordered fallback chain of quality tiers and/or `audio-*` group IDs (Hiro a46e638). */
  qualityPriority?: string[];
  /** Requests the Classic music-video / video asset path when available. */
  video?: boolean;
  /** Video quality tier for Classic/MV assets ("best" | "1080p" | "720p" | "480p" | "sd"). */
  videoQuality?: string;
  /** Marks speculative next-track prefetch so it yields priority to active playback. */
  ahead?: boolean;
  selector?: string;
  storefront?: string;
  signal?: AbortSignal;
  onTrace?: (entry: RouteTraceEntry) => void;
}

export interface ResolvedClassicStream {
  asset: ClassicAsset;
  assets: ClassicAsset[];
  keysByTrack: Record<string, TrackKeyMaterial>;
}

export interface ResolvedStream {
  kind: PlaybackKind;
  id: string;
  quality: string;
  codec: string;
  sampleRate: number;
  bitDepth: number;
  bitRate: number;
  atmos: boolean;
  noAtmos: boolean;
  durationSec: number;
  loudness?: Loudness;
  /** Raw encrypted init segment bytes (before sinf stripping). */
  rawInit?: Uint8Array;
  /** Pre-collapse init defaults (including original trex defaultSampleDescIndex). */
  initDefaults?: InitDefaults;
  /** Parsed 1-based tenc protection entries from rawInit (used for pattern/subsample CBCS). */
  tencByDescIndex?: Map<number, TencInfo>;
  /** Clean plaintext fMP4 init segment (for FairPlay catalog/library streams). */
  cleanInit?: Uint8Array;
  /** Parsed media playlist (for FairPlay catalog/library streams). */
  mediaPlaylist?: MediaPlaylist;
  /** FairPlay certificate URL for SPC generation. */
  fpsCertUrl?: string;
  /** Selected audio variant from master playlist. */
  variant?: AudioVariant;
  /** Unencrypted direct M4A URL (for iCloud upload tracks). */
  directUrl?: string;
  /** Live radio metadata and asset (for kind === "radio"). */
  radioStation?: RadioStationInfo;
  radioAsset?: RadioAsset;
  /** Classic non-fragmented asset + per-track derived keys (music videos / legacy tracks). */
  classic?: ResolvedClassicStream;
  metadata?: DispatchTrackMetadata;
}

interface QualityAsk {
  level: "efficient" | "high" | "lossless" | "hires";
  atmos: "" | "headphones" | "speakers";
  directAtmos: boolean;
}

interface QualityCandidate {
  quality: string;
  codec: string;
  atmos: boolean;
  maxSampleRate?: number;
  maxBitDepth?: number;
}

export function parseQualityAsk(raw: string): QualityAsk {
  const s = raw.trim().toLowerCase();
  if (s === "atmos-headphones" || s === "binaural") return { level: "high", atmos: "headphones", directAtmos: true };
  if (s === "atmos-speakers" || s === "downmix") return { level: "high", atmos: "speakers", directAtmos: true };
  if (s === "hi-res" || s === "hires" || s === "auto") return { level: "hires", atmos: "", directAtmos: false };
  if (s === "alac" || s === "lossless") return { level: "lossless", atmos: "", directAtmos: false };
  if (s === "aac") return { level: "high", atmos: "", directAtmos: false };
  const [lvlRaw, atmosRaw = ""] = s.split("+");
  const atmos = atmosRaw === "headphones" || atmosRaw === "speakers" ? atmosRaw : "";
  const level =
    lvlRaw === "efficient" || lvlRaw === "high" || lvlRaw === "lossless" || lvlRaw === "hires"
      ? lvlRaw
      : "high";
  return { level, atmos, directAtmos: false };
}

function buildCandidatesForSpec(spec: string): QualityCandidate[] {
  const trimmed = spec.trim();
  if (isAudioGroupQuality(trimmed)) {
    return [{ quality: trimmed, codec: trimmed, atmos: trimmed.toLowerCase().includes("atmos") }];
  }
  const low = trimmed.toLowerCase();
  if (low === "atmos" || low === "ec3") {
    return [{ quality: "atmos", codec: Codec.EC3, atmos: true }];
  }
  if (low === "ac3") {
    return [{ quality: "ac3", codec: Codec.AC3, atmos: false }];
  }
  return buildQualityCandidates(parseQualityAsk(trimmed));
}

export function buildQualityCandidates(ask: QualityAsk): QualityCandidate[] {
  const out: QualityCandidate[] = [];
  if (ask.atmos) {
    out.push({
      quality: ask.atmos === "headphones" ? "atmos-headphones" : "atmos-speakers",
      codec: ask.atmos === "headphones" ? Codec.AACBinaural : Codec.AACDownmix,
      atmos: true,
    });
  }
  if (ask.level === "hires") {
    out.push({ quality: "hires", codec: Codec.ALAC, atmos: false, maxSampleRate: 192_000, maxBitDepth: 24 });
    out.push({ quality: "lossless", codec: Codec.ALAC, atmos: false, maxSampleRate: 48_000, maxBitDepth: 24 });
    out.push({ quality: "high", codec: Codec.AAC, atmos: false });
    out.push({ quality: "efficient", codec: Codec.HE, atmos: false });
  } else if (ask.level === "lossless") {
    out.push({ quality: "lossless", codec: Codec.ALAC, atmos: false, maxSampleRate: 48_000, maxBitDepth: 24 });
    out.push({ quality: "high", codec: Codec.AAC, atmos: false });
    out.push({ quality: "efficient", codec: Codec.HE, atmos: false });
  } else if (ask.level === "efficient") {
    out.push({ quality: "efficient", codec: Codec.HE, atmos: false });
    out.push({ quality: "high", codec: Codec.AAC, atmos: false });
  } else {
    out.push({ quality: "high", codec: Codec.AAC, atmos: false });
    out.push({ quality: "efficient", codec: Codec.HE, atmos: false });
  }
  return out;
}

export interface PlaybackResolverConfig {
  manager: Manager;
  ampApi?: AmpApiClient;
  /** Optional direct fetch client for public CDN playlists & init segments. */
  directHttp?: HttpClient;
}

export class PlaybackResolver {
  private readonly manager: Manager;
  private readonly ampApi?: AmpApiClient;
  private readonly directHttp?: HttpClient;
  private readonly negativeCache = new Map<string, number>();

  constructor(cfg: PlaybackResolverConfig) {
    this.manager = cfg.manager;
    this.ampApi = cfg.ampApi;
    this.directHttp = cfg.directHttp ?? cfg.manager.directHttp;
  }

  async resolve(req: PlaybackRequest): Promise<ResolvedStream> {
    if (req.kind === "radio") {
      return this.resolveRadio(req);
    }
    if (req.kind === "upload" || (req.kind === "library" && req.id.startsWith("i."))) {
      return this.resolveUpload(req);
    }
    return this.resolveFairPlayTrack(req);
  }

  private async resolveRadio(req: PlaybackRequest): Promise<ResolvedStream> {
    const station = await this.manager.radioStation(req.id, {
      selector: req.selector,
      storefront: req.storefront,
      signal: req.signal,
    });
    const asset = await this.manager.radioPlayAsset(station.playParams, {
      selector: req.selector,
      signal: req.signal,
    });
    return {
      kind: "radio",
      id: station.stationId,
      quality: "live",
      codec: "aac",
      sampleRate: 44100,
      bitDepth: 16,
      bitRate: 256_000,
      atmos: false,
      noAtmos: false,
      durationSec: 0,
      fpsCertUrl: asset.certUrl,
      radioStation: station,
      radioAsset: asset,
    };
  }

  private async resolveUpload(req: PlaybackRequest): Promise<ResolvedStream> {
    if (!this.ampApi) {
      throw new CoreError("setup", "playback.resolveUpload", "AmpApiClient is required for iCloud upload playback");
    }
    const mut = await this.manager.mediaUserToken({ selector: req.selector, signal: req.signal });
    const directUrl = await this.ampApi.getUploadAsset(mut, req.id, req.signal);
    return {
      kind: "upload",
      id: req.id,
      quality: "high",
      codec: "aac",
      sampleRate: 44100,
      bitDepth: 16,
      bitRate: 256_000,
      atmos: false,
      noAtmos: false,
      durationSec: 0,
      directUrl,
    };
  }

  private async resolveFairPlayTrack(req: PlaybackRequest): Promise<ResolvedStream> {
    const client = this.manager.client(req.selector);
    const reqQualityLower = (req.quality ?? "").trim().toLowerCase();
    const wantsClassicAudio = reqQualityLower === "aac-classic" || reqQualityLower === "classic";
    const dispatch = await client.dispatch(req.id, {
      signal: req.signal,
      onTrace: req.onTrace,
      bootstrap: req.video || wantsClassicAudio ? true : undefined,
    });

    const classicAssets = dispatch.classicAssets ?? [];
    let wantsClassic = classicAssets.length > 0 && (req.video === true || wantsClassicAudio || !dispatch.hlsUrl);
    if (wantsClassic && req.video === true) {
      try {
        normalizeVideoQuality(req.videoQuality ?? "best");
      } catch (err) {
        if (!dispatch.hlsUrl) throw err;
        wantsClassic = false;
      }
    }
    let classicAsset: ClassicAsset | null = null;
    if (wantsClassic) {
      const preferVideo = req.video === true || (!wantsClassicAudio && classicAssets.some((a) => a.isVideo));
      try {
        classicAsset = selectClassicAsset(classicAssets, {
          videoQuality: req.videoQuality ?? "best",
          preferVideo,
        });
      } catch (err) {
        if (!dispatch.hlsUrl) throw err;
      }
    }
    if (classicAsset) {
      const asset = classicAsset;
      let keysByTrack: Record<string, TrackKeyMaterial> | null = null;
      try {
        keysByTrack = deriveAssetKeys(asset.sinfs, {
          isVideo: asset.isVideo,
          includeSubtitles: true,
          seedContext: client.classicSeedContext,
        });
      } catch (err) {
        if (!dispatch.hlsUrl) throw err;
      }
      if (keysByTrack) {
      const meta = asset.metadata;
      const numMeta = (key: string): number | undefined => {
        const v = meta[key];
        if (typeof v === "number" && Number.isFinite(v)) return v;
        if (typeof v === "bigint") return Number(v);
        return undefined;
      };
      const durationMs = numMeta("duration");
      const sampleRate = numMeta("sampleRate") ?? (asset.isVideo ? 48_000 : 44_100);
      const bitDepth = numMeta("bitDepth") ?? 16;
      const bitRate = numMeta("bitRate") ?? 0;
      return {
        kind: req.kind,
        id: req.id,
        quality: asset.flavor || req.videoQuality || "classic",
        codec: asset.isVideo ? "avc1" : "mp4a",
        sampleRate,
        bitDepth,
        bitRate,
        atmos: false,
        noAtmos: false,
        durationSec: durationMs ? durationMs / 1000 : 0,
        fpsCertUrl: dispatch.fpsCertUrl,
        metadata: dispatch.metadata,
        classic: { asset, assets: classicAssets, keysByTrack },
      };
      }
    }

    const masterResp = await fetchDirectWithFallback({
      label: "master.m3u8",
      url: dispatch.hlsUrl ?? dispatch.masterUrl,
      directHttp: this.directHttp,
      fallbackHttp: client.http,
      fallbackHeaders: { "User-Agent": client.userAgent },
      signal: req.signal,
      onTrace: req.onTrace,
    });
    const variants = parseAudioMaster(fromUtf8(masterResp.body), dispatch.hlsUrl ?? dispatch.masterUrl);
    const ask = parseQualityAsk(req.quality);
    const priorityChain =
      req.qualityPriority && req.qualityPriority.length > 0
        ? validateQualityPriority(req.qualityPriority)
        : [req.quality];
    const candidates: QualityCandidate[] = [];
    for (const spec of priorityChain) {
      candidates.push(...buildCandidatesForSpec(spec));
    }

    let chosen: { candidate: QualityCandidate; variant: AudioVariant } | null = null;
    for (const cand of candidates) {
      const negKey = `${req.id}::${cand.quality}`;
      const negAt = this.negativeCache.get(negKey);
      if (negAt && Date.now() - negAt < 5 * 60 * 1000) continue;
      try {
        const variant = selectAudioVariant(variants, cand.codec, {
          maxSampleRate: cand.maxSampleRate,
          maxBitDepth: cand.maxBitDepth,
        });
        chosen = { candidate: cand, variant };
        break;
      } catch {
        this.negativeCache.set(negKey, Date.now());
      }
    }
    if (!chosen) {
      throw new CoreError("unavailable", "playback.resolve", `no playable HLS audio variant for track ${req.id}`);
    }

    const mediaResp = await fetchDirectWithFallback({
      label: "media.m3u8",
      url: chosen.variant.uri,
      directHttp: this.directHttp,
      fallbackHttp: client.http,
      fallbackHeaders: { "User-Agent": client.userAgent },
      signal: req.signal,
      onTrace: req.onTrace,
    });
    const mediaPlaylist = parseMediaPlaylist(fromUtf8(mediaResp.body), chosen.variant.uri);

    // Fetch only the init segment (typically 1-4 KiB) upfront to extract ludt loudness and clean stsd.
    let rawInit: Uint8Array | undefined;
    let initDefaults: InitDefaults | undefined;
    let tencByDescIndex: Map<number, TencInfo> | undefined;
    let cleanInit: Uint8Array | undefined;
    let loudness: Loudness | undefined;
    if (mediaPlaylist.mediaURI) {
      const initHeaders: Record<string, string> = {};
      if (mediaPlaylist.mapRange) {
        const start = mediaPlaylist.mapRange.offset;
        const end = start + mediaPlaylist.mapRange.length - 1;
        initHeaders["Range"] = `bytes=${start}-${end}`;
      }
      const initResp = await fetchDirectWithFallback({
        label: "init.mp4",
        url: mediaPlaylist.mediaURI,
        directHttp: Object.keys(initHeaders).length === 0 ? this.directHttp : undefined,
        fallbackHttp: this.directHttp
          ? {
              do: (r) =>
                this.directHttp!.do({ ...r, headers: { ...r.headers, ...initHeaders } }).catch(() =>
                  client.http.do({ ...r, headers: { "User-Agent": client.userAgent, ...initHeaders } }),
                ),
            }
          : client.http,
        fallbackHeaders: { "User-Agent": client.userAgent, ...initHeaders },
        signal: req.signal,
        onTrace: req.onTrace,
      });
      rawInit = initResp.body;
      initDefaults = inspectInitDefaults(rawInit);
      const tenc = parseTencEntries(rawInit);
      if (tenc.size > 0) tencByDescIndex = tenc;
      const lr = readLoudness(rawInit);
      if (lr.ok) loudness = lr.loudness;
      cleanInit = transformInitSegment(rawInit, mediaPlaylist.duration);
    }

    return {
      kind: req.kind,
      id: req.id,
      quality: chosen.candidate.quality,
      codec: chosen.candidate.codec,
      sampleRate: chosen.variant.sampleRate || 44100,
      bitDepth: chosen.variant.bitDepth || 16,
      bitRate: chosen.variant.bandwidth,
      atmos: chosen.candidate.atmos,
      noAtmos: Boolean(ask.atmos) && !chosen.candidate.atmos,
      durationSec: mediaPlaylist.duration,
      loudness,
      rawInit,
      initDefaults,
      tencByDescIndex,
      cleanInit,
      mediaPlaylist,
      fpsCertUrl: dispatch.fpsCertUrl,
      variant: chosen.variant,
      metadata: dispatch.metadata,
    };
  }
}
