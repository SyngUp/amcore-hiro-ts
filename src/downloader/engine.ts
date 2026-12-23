// Full browser-native AMDL Downloader engine (Layer 3).
// Orchestrates catalog/collection resolution, parallel critical-path prefetch (cover + lyrics + FairPlay keys),
// concurrent Range segment fetching, FairPlay cbcs decryption with plausibility validation & 1x key refresh,
// progressive M4A muxing (faststart + ALAC terminator repair + iTunes ilst tags), and sidecar lyrics export.

import {
  ArtworkCache,
  enrichSongWithAlbum,
  type AmpApiClient,
  type CatalogCollection,
  type CatalogSong,
} from "../ampapi/client.js";
import type { DispatchTrackMetadata } from "../client.js";
import { parseAppleMusicUrl, parseBatchManifest, storefrontCountryCode } from "../ampapi/url.js";
import { PREFETCH_KEY, parseMediaPlaylist, type Segment } from "../hls/audio.js";
import {
  parseDualTrackMaster,
  selectAudioRenditionForVideo,
  selectVideoVariant,
  type SelectVideoOptions,
} from "../hls/video.js";
import {
  fetchHlsWebVtt,
  formatSubtitleSrt,
  formatSubtitleVtt,
  selectSubtitleRendition,
  type SubtitleCue,
} from "../hls/subtitles.js";
import {
  formatLRC,
  formatPlainText,
  formatSRT,
  parseTTML,
  type LRCOptions,
} from "../lyrics/index.js";
import type { Manager } from "../manager.js";
import {
  decryptClassicMp4,
  decryptFragmentDetailed,
  extractFragmentOriginMs,
  inspectInitDefaults,
  muxDualTrackFmp4,
  muxProgressiveM4A,
  muxProgressiveMP4,
  inspectClassicMp4,
  parseTencEntries,
  plausibilityChecker,
  retagMP4,
  setMultiValueCustom,
  transformInitSegment,
  type AlacRepairReport,
  type FragmentKeyset,
  type KeyIV,
  type MP4TrackTags,
  type OutputSink,
} from "../mp4/index.js";
import {
  deriveAssetKeys,
  normalizeVideoQuality,
  selectClassicAsset,
  verifyClassicChunks,
  type ClassicAsset,
  type TrackKeyMaterial,
} from "../fairplay/classic.js";
import { fetchDirectWithFallback, type HttpClient, type RouteTraceEntry } from "../net/http.js";
import { PlaybackResolver, type ResolvedStream } from "../playback/resolver.js";
import {
  classifyStation,
  isGeoblockedRadioUrl,
  isMasterPlaylistText,
  parseHexIv,
  radioStationToTags,
  validateRadioDuration,
  type RadioStationInfo,
} from "../radio.js";
import { concat, fromUtf8 } from "../util/bytes.js";
import { CoreError } from "../util/errors.js";
import { DEFAULT_TRACK_TEMPLATE, renderM3u8Playlist, renderPathTemplate } from "./naming.js";

export type LyricsSidecarFormat = "lrc" | "elrc" | "karaoke" | "ttml" | "srt" | "txt" | "plain";
export type MuxerMode = "progressive" | "fmp4";

export interface DownloaderConfig {
  manager: Manager;
  ampApi?: AmpApiClient;
  resolver?: PlaybackResolver;
  directHttp?: HttpClient;
  /** Default segment fetch concurrency per track. Default 4. */
  segmentConcurrency?: number;
  /** Default collection track concurrency. Default 2. */
  trackConcurrency?: number;
}

export interface DownloadProgress {
  stage: "resolve" | "keys" | "segments" | "mux" | "write" | "done";
  trackId: string;
  title?: string;
  segmentsDone: number;
  segmentsTotal: number;
  bytesDownloaded: number;
  totalBytes?: number;
}

export interface DownloadTrackOptions {
  /** Requested quality tier or exact HLS `audio-*` GROUP-ID ("hires", "lossless", "alac", "atmos", "audio-alac-stereo-96000-24", etc.). */
  quality?: string;
  /** Optional ordered fallback chain of quality tiers / `audio-*` group IDs (Hiro a46e638). */
  qualityPriority?: string[];
  selector?: string;
  storefront?: string;
  /** Optional pre-fetched catalog metadata to enrich tags without extra API calls. */
  songMeta?: CatalogSong;
  /** Fetch cover artwork (prefers max/5000px, falls back to standard). Default true. */
  embedCover?: boolean;
  /** Artwork size or variant ("max" | "original" | ""). */
  artworkVariant?: "" | "max" | "original";
  /** Fetch and embed lyrics into ©lyr. Default true. */
  embedLyrics?: boolean;
  /** Optional sidecar lyric formats to emit alongside the M4A. */
  sidecarLyrics?: LyricsSidecarFormat[];
  lyricsOptions?: LRCOptions & { language?: string; script?: string };
  /** Output container mode: "progressive" (faststart M4A/MP4, default) or "fmp4" (Hiro 70ff0de). */
  muxer?: MuxerMode;
  /** Place moov before mdat (faststart). Default true. */
  faststart?: boolean;
  /** Trailing `free` box padding size after `moov` in faststart mode (bytes). Default 16 KiB (AMDL parity). */
  freePaddingBytes?: number;
  /** Separator used to join multi-artist lists in `©ART` / `aART` (aligned with AMDL `download.artist_separator`). */
  artistSeparator?: string;
  /** Repair ALAC packet terminators in-place. Default true. */
  repairAlac?: boolean;
  /** Conceal upstream-damaged ALAC escape frames via bilateral VAR(16)/AR(24). Default true. */
  concealAlacEscape?: boolean;
  /** Segment download concurrency. Default from DownloaderConfig (4). */
  segmentConcurrency?: number;
  /** Optional OutputSink to stream the finalized M4A into (OPFS, FileSystemWritable, etc.). */
  sink?: OutputSink;
  /** Filename template for suggestedPath. Default "{track:02} - {title}.{ext}". */
  filenameTemplate?: string;
  /** Extra custom iTunes freeform tags to embed. */
  customTags?: Record<string, string>;
  signal?: AbortSignal;
  onProgress?: (p: DownloadProgress) => void;
  onTrace?: (entry: RouteTraceEntry) => void;
}

export interface DownloadedSidecar {
  format: LyricsSidecarFormat | "vtt";
  extension: string;
  content: string;
}

export interface DownloadedTrack {
  id: string;
  quality: string;
  codec: string;
  sampleRate: number;
  bitDepth: number;
  durationSec: number;
  repairedAlacPackets: number;
  /** Detailed ALAC scan/repair/concealment report (populated for ALAC progressive downloads). */
  alacRepairReport?: AlacRepairReport;
  /** Honest fidelity flag: false if upstream ALAC escape-frame corruption was detected. */
  bitPerfect?: boolean;
  suggestedPath: string;
  tags: MP4TrackTags;
  /** Populated when no custom sink was provided (or always returned for immediate Blob creation). */
  data: Uint8Array;
  cover?: Uint8Array;
  sidecars: DownloadedSidecar[];
  /** Non-fatal warnings encountered during download (e.g. optional subtitle fetch failure). */
  warnings?: string[];
}

export interface DownloadMusicVideoOptions
  extends Omit<DownloadTrackOptions, "repairAlac" | "concealAlacEscape" | "embedLyrics" | "sidecarLyrics"> {
  /** Video quality tier ("best" | "4k" | "2160p" | "1080p" | "720p" | "480p" | "sd"). Default "best". */
  videoQuality?: string;
  videoOptions?: SelectVideoOptions;
  /** Preferred independent `#EXT-X-MEDIA` audio group ID (optional). */
  audioGroup?: string;
  /** Prefer Classic non-fragmented MV path before Enhanced HLS (default false; matches Hiro #15 & Go #50). */
  preferClassic?: boolean;
  /** Fetch HLS WebVTT subtitles and mux as `tx3g` (progressive MP4) / emit sidecars. Default false. */
  includeSubtitles?: boolean;
  /** Preferred subtitle language tag (e.g. "en", "zh-Hans", "ja"). */
  subtitleLanguage?: string;
  /** Sidecar subtitle formats to emit when `includeSubtitles` is enabled. */
  sidecarSubtitles?: Array<"vtt" | "srt">;
}

export interface DownloadRadioOptions
  extends Omit<DownloadTrackOptions, "songMeta"> {
  /** Recording cap in seconds for live/continuous streams (optional for VOD episodes; default 30s for live). */
  durationSec?: number;
  /** Max tracks to fetch for tracks-based radio stations (1–100, default 10). */
  trackLimit?: number;
  /** Prefer dual-track video when the station is a video broadcast/episode. Default true for video stations. */
  preferVideo?: boolean;
  /** Video quality tier for video radio stations. Default "best". */
  videoQuality?: string;
  /** Rebase CMAF `tfdt` timestamps to start at 0. Default true. */
  rebaseTimestamps?: boolean;
}

export interface DownloadRadioResult {
  station: RadioStationInfo;
  stationType: "tracks" | "live" | "episode" | "stream";
  isVideo: boolean;
  /** True when Apple CDN returned a `/nogeo/` unavailable slate. */
  geoblockedWarning?: boolean;
  /** Populated when stationType === "tracks". */
  collectionResult?: DownloadCollectionResult;
  /** Populated when stationType is "live" | "episode" | "stream". */
  recording?: DownloadedTrack;
}

export interface DownloadCollectionOptions extends Omit<DownloadTrackOptions, "songMeta" | "sink"> {
  /** 1-based track numbers to include (if omitted, downloads all tracks in collection). */
  tracks?: number[];
  /** Number of tracks to download concurrently. Default from DownloaderConfig (2). */
  trackConcurrency?: number;
  /** Pre-warm catalog metadata in parallel with in-flight deduplication (Hiro a46e638). Default true. */
  prefetchMetadata?: boolean;
  /** Generate an extended `.m3u8` playlist string referencing downloaded tracks (Hiro `--save-playlist`). */
  exportM3u8?: boolean;
  /** Video quality tier when a music-video URL is passed to downloadUrl/downloadBatch. */
  videoQuality?: string;
  /** Radio options when a station URL is passed to downloadUrl/downloadBatch. */
  radioDurationSec?: number;
  radioTrackLimit?: number;
  /** Optional sink factory per track, receiving suggested relative path. */
  createSink?: (suggestedPath: string, song: CatalogSong) => Promise<OutputSink> | OutputSink;
  /** Optional sidecar writer callback. */
  onSidecar?: (basePath: string, sidecar: DownloadedSidecar, song: CatalogSong) => Promise<void> | void;
  onTrackDone?: (result: DownloadedTrack, index: number, total: number) => void;
  onTrackError?: (error: unknown, song: CatalogSong, index: number, total: number) => void;
}

export interface DownloadCollectionResult {
  collection?: CatalogCollection;
  succeeded: DownloadedTrack[];
  failed: Array<{ trackId: string; title: string; error: unknown }>;
  /** Populated when `exportM3u8: true`. */
  m3u8Playlist?: string;
}

function parseIntegerId(raw?: string | number): number | bigint | undefined {
  if (typeof raw === "number" && Number.isSafeInteger(raw) && raw > 0) return raw;
  if (typeof raw === "string" && /^\d+$/.test(raw.trim())) {
    const big = BigInt(raw.trim());
    if (big <= 0n) return undefined;
    return big <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(big) : big;
  }
  return undefined;
}

function firstNonEmpty(...vals: Array<string | undefined>): string {
  for (const v of vals) {
    if (v && v.trim() !== "") return v;
  }
  return "";
}

/**
 * Formats an artist display string matching AMDL `internal/media/paths.go#formatArtistList`:
 * joins structured `artists` with `sep` whenever `sep` is non-empty and there are > 1 entries;
 * otherwise returns `fallback`.
 */
export function formatArtistList(fallback: string, artists?: readonly string[], sep?: string): string {
  if (sep && artists && artists.length > 1) {
    return artists.join(sep);
  }
  return fallback;
}

export interface BuildAmdlTrackTagsInput {
  id: string;
  songMeta?: CatalogSong;
  dispatchMeta?: DispatchTrackMetadata;
  cover?: Uint8Array;
  lyrics?: string;
  artistSeparator?: string;
  customTags?: Record<string, string>;
}

/**
 * Builds `MP4TrackTags` matching AMDL `internal/media/mp4.go#writeMetadata` field-for-field:
 * - Sort tags (`sonm`, `soal`, `soaa`, `soar`, `soco`) always populated from raw metadata
 * - `©day` prefers `albumRelease`, falling back to `releaseDate`
 * - `©ART` / `aART` honor `artistSeparator` over multi-artist lists
 * - `----` custom atoms include `PERFORMER`, `RELEASETIME`, `ISRC`, `LABEL`, `UPC`,
 *   plus multi-value `ARTISTS` and `ALBUMARTISTS` when > 1 non-empty entries exist.
 */
export function buildAmdlTrackTags(input: BuildAmdlTrackTagsInput): MP4TrackTags {
  const { id, songMeta, dispatchMeta: m, cover, lyrics, artistSeparator, customTags } = input;
  const title = firstNonEmpty(songMeta?.name, m?.title, id);
  const rawArtist = firstNonEmpty(songMeta?.artistName, m?.artist);
  const rawAlbumArtist = firstNonEmpty(songMeta?.albumArtist, m?.albumArtist, rawArtist);
  const artist = formatArtistList(rawArtist, songMeta?.artists, artistSeparator);
  const albumArtist = formatArtistList(rawAlbumArtist, songMeta?.albumArtists, artistSeparator);
  const album = firstNonEmpty(songMeta?.albumName, m?.album);
  const composer = firstNonEmpty(songMeta?.composerName, m?.composer);
  const releaseTime = firstNonEmpty(songMeta?.releaseDate, m?.releaseDate);
  const date = firstNonEmpty(songMeta?.albumRelease, songMeta?.releaseDate, m?.releaseDate, m?.date);
  const copyright = firstNonEmpty(songMeta?.copyright, m?.copyright);
  const isrc = firstNonEmpty(songMeta?.isrc, m?.isrc);
  const label = songMeta?.recordLabel ?? "";
  const upc = songMeta?.upc ?? "";

  const advisoryRaw = (songMeta?.contentRating ?? "").toLowerCase();
  const advisory = advisoryRaw === "explicit" ? 1 : advisoryRaw === "clean" ? 2 : 0;

  const custom: Record<string, string> = {};
  const multiCustom: Record<string, string[]> = {};
  if (rawArtist) custom["PERFORMER"] = rawArtist;
  if (releaseTime) custom["RELEASETIME"] = releaseTime;
  if (isrc) custom["ISRC"] = isrc;
  if (label) custom["LABEL"] = label;
  if (upc) custom["UPC"] = upc;
  setMultiValueCustom(custom, multiCustom, "ARTISTS", songMeta?.artists);
  setMultiValueCustom(custom, multiCustom, "ALBUMARTISTS", songMeta?.albumArtists);
  if (customTags) {
    for (const [k, v] of Object.entries(customTags)) {
      if (v.trim() !== "") custom[k.toUpperCase()] = v;
    }
  }

  return {
    title,
    titleSort: title || undefined,
    artist: artist || undefined,
    artistSort: rawArtist || undefined,
    album: album || undefined,
    albumSort: album || undefined,
    albumArtist: albumArtist || undefined,
    albumArtistSort: rawAlbumArtist || undefined,
    composer: composer || undefined,
    composerSort: composer || undefined,
    genre: songMeta?.genreNames?.[0] || m?.genre || undefined,
    copyright: copyright || undefined,
    publisher: label || undefined,
    date: date || undefined,
    trackNumber: songMeta?.trackNumber ?? m?.trackNumber,
    trackTotal: songMeta?.trackCount ?? m?.trackCount,
    discNumber: songMeta?.discNumber ?? m?.discNumber,
    discTotal: songMeta?.discCount ?? m?.discCount,
    advisory: (advisory || m?.explicit || 0) as 0 | 1 | 2,
    catalogId: parseIntegerId(songMeta?.id) ?? parseIntegerId(id) ?? parseIntegerId(m?.catalogId),
    itunesAlbumId: parseIntegerId(songMeta?.albumId) ?? parseIntegerId(m?.albumId),
    itunesArtistId: parseIntegerId(songMeta?.artistId) ?? parseIntegerId(m?.artistId),
    cover: cover && cover.byteLength > 0 ? cover : undefined,
    lyrics: lyrics || undefined,
    custom: Object.keys(custom).length > 0 ? custom : undefined,
    multiCustom: Object.keys(multiCustom).length > 0 ? multiCustom : undefined,
  };
}

function buildTrackTags(
  stream: ResolvedStream,
  songMeta?: CatalogSong,
  cover?: Uint8Array,
  embeddedLyrics?: string,
  customTags?: Record<string, string>,
  artistSeparator?: string,
): MP4TrackTags {
  return buildAmdlTrackTags({
    id: stream.id,
    songMeta,
    dispatchMeta: stream.metadata,
    cover,
    lyrics: embeddedLyrics,
    artistSeparator,
    customTags,
  });
}

async function runPool<T, R>(
  items: T[],
  concurrency: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const limit = Math.max(1, Math.min(concurrency, items.length || 1));
  const results = new Array<R>(items.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    for (;;) {
      const idx = next++;
      if (idx >= items.length) return;
      results[idx] = await fn(items[idx]!, idx);
    }
  };
  await Promise.all(Array.from({ length: limit }, () => worker()));
  return results;
}

export class Downloader {
  readonly artworkCache = new ArtworkCache(128);
  private readonly manager: Manager;
  private readonly ampApi?: AmpApiClient;
  private readonly resolver: PlaybackResolver;
  private readonly directHttp?: HttpClient;
  private readonly defaultSegmentConcurrency: number;
  private readonly defaultTrackConcurrency: number;
  private readonly metadataPrefetchFlights = new Map<string, Promise<CatalogSong | undefined>>();
  private readonly albumPrefetchFlights = new Map<string, Promise<CatalogCollection | undefined>>();

  constructor(cfg: DownloaderConfig) {
    this.manager = cfg.manager;
    this.ampApi = cfg.ampApi;
    this.directHttp = cfg.directHttp ?? cfg.manager.directHttp;
    this.resolver =
      cfg.resolver ??
      new PlaybackResolver({
        manager: cfg.manager,
        ampApi: cfg.ampApi,
        directHttp: this.directHttp,
      });
    this.defaultSegmentConcurrency = Math.max(1, cfg.segmentConcurrency ?? 4);
    this.defaultTrackConcurrency = Math.max(1, cfg.trackConcurrency ?? 2);
  }

  /** Pre-warms catalog metadata with in-flight deduplication (Hiro a46e638); transient errors are not cached. */
  prefetchSongMetadata(storefront: string, songId: string, signal?: AbortSignal): Promise<CatalogSong | undefined> {
    if (!this.ampApi) return Promise.resolve(undefined);
    const key = `${storefrontCountryCode(storefront)}:${songId}`;
    const existing = this.metadataPrefetchFlights.get(key);
    if (existing) return existing;
    const p: Promise<CatalogSong | undefined> = this.ampApi
      .getSong(storefrontCountryCode(storefront), songId, { signal })
      .then(
        (song) => {
          if (!song && this.metadataPrefetchFlights.get(key) === p) {
            this.metadataPrefetchFlights.delete(key);
          }
          return song;
        },
        () => {
          if (this.metadataPrefetchFlights.get(key) === p) {
            this.metadataPrefetchFlights.delete(key);
          }
          return undefined;
        },
      );
    this.metadataPrefetchFlights.set(key, p);
    return p;
  }

  /** Pre-warms and coalesces album metadata across concurrent tracks sharing an albumId (AMDL trackMetadataResolver); transient errors are not cached. */
  prefetchAlbumMetadata(storefront: string, albumId: string, signal?: AbortSignal): Promise<CatalogCollection | undefined> {
    if (!this.ampApi || !albumId) return Promise.resolve(undefined);
    const key = `${storefrontCountryCode(storefront)}:${albumId}`;
    const existing = this.albumPrefetchFlights.get(key);
    if (existing) return existing;
    const p: Promise<CatalogCollection | undefined> = this.ampApi
      .getAlbumWithFallback(storefrontCountryCode(storefront), albumId, { signal })
      .then(
        (album) => {
          if (!album && this.albumPrefetchFlights.get(key) === p) {
            this.albumPrefetchFlights.delete(key);
          }
          return album;
        },
        () => {
          if (this.albumPrefetchFlights.get(key) === p) {
            this.albumPrefetchFlights.delete(key);
          }
          return undefined;
        },
      );
    this.albumPrefetchFlights.set(key, p);
    return p;
  }

  private async fetchRangeBytes(
    url: string,
    byteRange: { offset: number; length: number } | null,
    userAgent: string,
    fallbackHttp: HttpClient,
    label: string,
    signal?: AbortSignal,
    onTrace?: (entry: RouteTraceEntry) => void,
  ): Promise<Uint8Array> {
    const headers: Record<string, string> = {};
    if (byteRange) {
      headers["Range"] = `bytes=${byteRange.offset}-${byteRange.offset + byteRange.length - 1}`;
    }
    const resp = await fetchDirectWithFallback({
      label,
      url,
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
      onTrace,
    });
    return resp.body;
  }

  /**
   * Downloads, verifies, decrypts, patches codec boxes, and retags a Classic non-fragmented
   * MP4/M4V/M4P asset using per-track derived keys.
   */
  private async downloadClassicAsset(
    client: ReturnType<Manager["client"]>,
    input: {
      id: string;
      asset: ClassicAsset;
      assets: ClassicAsset[];
      keysByTrack: Record<string, TrackKeyMaterial>;
      metadata?: DispatchTrackMetadata;
      durationSec?: number;
      sampleRate?: number;
      bitDepth?: number;
    },
    opts: DownloadTrackOptions & { videoQuality?: string },
    resolvedSongMeta?: CatalogSong,
    isVideo = false,
  ): Promise<DownloadedTrack> {
    const title = resolvedSongMeta?.name || input.metadata?.title || input.id;
    const asset = input.asset;
    opts.onProgress?.({
      stage: "resolve",
      trackId: input.id,
      title,
      segmentsDone: 0,
      segmentsTotal: 0,
      bytesDownloaded: 0,
    });
    const headers = client.mediaHeaders();
    const fetchRaw = async (): Promise<Uint8Array> => {
      let directErr = "";
      const t0 = performance.now();
      if (this.directHttp) {
        try {
          const resp = await this.directHttp.do({ method: "GET", url: asset.url, headers, signal: opts.signal });
          if (resp.status === 200) {
            opts.onTrace?.({
              label: "classic asset",
              url: asset.url,
              via: resp.via,
              bytes: resp.body.byteLength,
              elapsedMs: Math.round(performance.now() - t0),
            });
            return resp.body;
          }
          directErr = `direct HTTP ${resp.status}`;
        } catch (err) {
          if (opts.signal?.aborted) throw err;
          directErr = err instanceof Error ? err.message : String(err);
        }
      }
      const resp = await client.http.do({ method: "GET", url: asset.url, headers, signal: opts.signal });
      if (resp.status !== 200) {
        throw new CoreError(
          "unavailable",
          "downloader.classic",
          `classic asset download failed: HTTP ${resp.status}${directErr ? ` (direct: ${directErr})` : ""}`,
        );
      }
      opts.onTrace?.({
        label: "classic asset",
        url: asset.url,
        via: resp.via,
        bytes: resp.body.byteLength,
        elapsedMs: Math.round(performance.now() - t0),
      });
      return resp.body;
    };

    const raw = await fetchRaw();
    opts.onProgress?.({
      stage: "segments",
      trackId: input.id,
      title,
      segmentsDone: 1,
      segmentsTotal: 1,
      bytesDownloaded: raw.byteLength,
      totalBytes: raw.byteLength,
    });
    const verification = verifyClassicChunks(raw, asset.chunks, {
      expectedMd5: asset.md5 || "",
      expectedSize: asset.fileSize,
    });
    if (!verification.ok) {
      throw new CoreError(
        "crypto",
        "downloader.classic",
        `classic asset integrity check failed: ${verification.errors.join("; ")}`,
      );
    }

    const keys: Record<string, [Uint8Array, Uint8Array]> = {};
    for (const [trackName, material] of Object.entries(input.keysByTrack)) {
      keys[trackName] = [material.key, material.iv];
    }
    const decrypted = decryptClassicMp4(raw, keys, { patchBoxes: true });
    const mediaInfo = inspectClassicMp4(decrypted.data);
    const sampleRate = mediaInfo.sampleRate ?? input.sampleRate ?? 44_100;
    const bitDepth = mediaInfo.bitDepth ?? input.bitDepth ?? 16;
    const durationSec = mediaInfo.durationSec > 0 ? mediaInfo.durationSec : (input.durationSec ?? 0);

    const cover = (opts.embedCover ?? true) && (resolvedSongMeta?.artworkUrl || input.metadata?.artworkUrl || asset.artworkUrl)
      ? await this.artworkCache
          .fetch(resolvedSongMeta?.artworkUrl || input.metadata?.artworkUrl || asset.artworkUrl, {
            http: client.http,
            directHttp: this.directHttp,
            size: opts.artworkVariant === "max" ? "max" : 5000,
            variant: opts.artworkVariant,
            signal: opts.signal,
            onTrace: opts.onTrace,
          })
          .then((r) => r?.data)
      : undefined;

    const tags: MP4TrackTags = {
      ...buildAmdlTrackTags({
        id: input.id,
        songMeta: resolvedSongMeta,
        dispatchMeta: input.metadata,
        cover,
        artistSeparator: opts.artistSeparator,
        customTags: opts.customTags,
      }),
    };
    if (asset.isVideo || isVideo) {
      tags.mediaKind = 6;
      const flavor = asset.flavor.toLowerCase();
      tags.hdVideo = flavor === "1080p" ? 2 : flavor === "720p" || flavor === "hdmv" ? 1 : 0;
    }
    const finalData = retagMP4(decrypted.data, tags, {
      freePaddingBytes: opts.freePaddingBytes,
    }).data;

    const ext = asset.isVideo || isVideo ? "mp4" : "m4a";
    const suggestedPath = renderPathTemplate(opts.filenameTemplate ?? DEFAULT_TRACK_TEMPLATE, {
      title: tags.title,
      artist: tags.artist,
      albumArtist: tags.albumArtist,
      album: tags.album,
      genre: tags.genre,
      track: tags.trackNumber,
      disc: tags.discNumber,
      year: tags.date,
      codec: asset.isVideo ? "avc1" : "mp4a",
      sampleRate,
      bitDepth,
      quality: asset.flavor || "classic",
      id: input.id,
      ext,
    });
    if (opts.sink) {
      await opts.sink.write(finalData);
      await opts.sink.close();
    }
    opts.onProgress?.({
      stage: "done",
      trackId: input.id,
      title,
      segmentsDone: 1,
      segmentsTotal: 1,
      bytesDownloaded: raw.byteLength,
      totalBytes: finalData.byteLength,
    });
    return {
      id: input.id,
      quality: asset.flavor || "classic",
      codec: asset.isVideo ? "avc1" : "mp4a",
      sampleRate,
      bitDepth,
      durationSec,
      repairedAlacPackets: 0,
      suggestedPath,
      tags,
      data: finalData,
      cover,
      sidecars: [],
    };
  }

  /**
   * Downloads, decrypts, repairs, tags, and muxes a single catalog or upload track into a progressive M4A.
   */
  async downloadTrack(trackId: string, opts: DownloadTrackOptions = {}): Promise<DownloadedTrack> {
    const quality = opts.quality ?? "lossless";
    const embedCover = opts.embedCover ?? true;
    const embedLyrics = opts.embedLyrics ?? true;
    const client = this.manager.client(opts.selector);
    const storefront = storefrontCountryCode(opts.storefront || client.storefront, "us");

    opts.onProgress?.({
      stage: "resolve",
      trackId,
      title: opts.songMeta?.name,
      segmentsDone: 0,
      segmentsTotal: 0,
      bytesDownloaded: 0,
    });

    const isUpload = trackId.startsWith("i.");
    const resolveSongMeta = async (): Promise<CatalogSong | undefined> => {
      let meta = opts.songMeta;
      if (!meta && !isUpload && this.ampApi) {
        meta = await this.prefetchSongMetadata(storefront, trackId, opts.signal);
      }
      if (meta && !isUpload && this.ampApi && meta.albumId && (meta.discCount === undefined || !meta.copyright)) {
        const album = await this.prefetchAlbumMetadata(storefront, meta.albumId, opts.signal);
        if (album && album.tracks.length > 0) {
          meta = enrichSongWithAlbum(meta, album);
        }
      }
      return meta;
    };

    const [stream, resolvedSongMeta] = await Promise.all([
      this.resolver.resolve({
        id: trackId,
        kind: isUpload ? "upload" : "catalog",
        quality,
        qualityPriority: opts.qualityPriority,
        selector: opts.selector,
        storefront,
        signal: opts.signal,
        onTrace: opts.onTrace,
      }),
      resolveSongMeta(),
    ]);

    // For unencrypted iCloud Upload assets, fetch directly and return.
    if (stream.kind === "upload" && stream.directUrl) {
      const resp = await fetchDirectWithFallback({
        label: "upload.m4a",
        url: stream.directUrl,
        directHttp: this.directHttp,
        fallbackHttp: client.http,
        signal: opts.signal,
        onTrace: opts.onTrace,
      });
      const tags = buildTrackTags(stream, resolvedSongMeta, undefined, undefined, opts.customTags, opts.artistSeparator);
      const suggestedPath = renderPathTemplate(opts.filenameTemplate ?? DEFAULT_TRACK_TEMPLATE, {
        title: tags.title,
        artist: tags.artist,
        albumArtist: tags.albumArtist,
        album: tags.album,
        track: tags.trackNumber,
        disc: tags.discNumber,
        year: tags.date,
        codec: stream.codec,
        sampleRate: stream.sampleRate,
        bitDepth: stream.bitDepth,
        quality: stream.quality,
        id: stream.id,
        ext: "m4a",
      });
      if (opts.sink) {
        await opts.sink.write(resp.body);
        await opts.sink.close();
      }
      opts.onProgress?.({
        stage: "done",
        trackId,
        title: tags.title,
        segmentsDone: 1,
        segmentsTotal: 1,
        bytesDownloaded: resp.body.byteLength,
        totalBytes: resp.body.byteLength,
      });
      return {
        id: trackId,
        quality: stream.quality,
        codec: stream.codec,
        sampleRate: stream.sampleRate,
        bitDepth: stream.bitDepth,
        durationSec: stream.durationSec,
        repairedAlacPackets: 0,
        suggestedPath,
        tags,
        data: resp.body,
        sidecars: [],
      };
    }

    if (stream.classic) {
      return this.downloadClassicAsset(
        client,
        {
          id: trackId,
          asset: stream.classic.asset,
          assets: stream.classic.assets,
          keysByTrack: stream.classic.keysByTrack,
          metadata: stream.metadata,
          durationSec: stream.durationSec,
          sampleRate: stream.sampleRate,
          bitDepth: stream.bitDepth,
        },
        opts,
        resolvedSongMeta,
        stream.classic.asset.isVideo,
      );
    }

    const media = stream.mediaPlaylist;
    if (!media || !stream.cleanInit) {
      throw new CoreError("unavailable", "downloader.downloadTrack", `track ${trackId} resolved without media playlist or init segment`);
    }

    const title = resolvedSongMeta?.name || stream.metadata?.title || trackId;
    opts.onProgress?.({
      stage: "keys",
      trackId,
      title,
      segmentsDone: 0,
      segmentsTotal: media.segments.length,
      bytesDownloaded: 0,
    });

    const defaultDescIndex = stream.initDefaults?.defaultSampleDescIndex ?? 1;
    // Critical-path parallel prefetch: FairPlay keys + Cover art + TTML lyrics.
    const fetchKeys = async (forceRefresh: boolean): Promise<{ keyset: FragmentKeyset; byUri: Map<string, KeyIV> }> => {
      const byDescIndex = new Map<number, KeyIV>();
      const byUri = new Map<string, KeyIV>();
      const orderedUris = media.keys.length > 0 ? media.keys : [PREFETCH_KEY];
      let lastKey: KeyIV | null = null;
      for (let i = 0; i < orderedUris.length; i++) {
        const uri = orderedUris[i]!;
        let kv = byUri.get(uri);
        if (!kv) {
          const reqAdam = uri === PREFETCH_KEY ? "0" : trackId;
          let fetched;
          try {
            fetched = await this.manager.key(reqAdam, uri, {
              selector: opts.selector,
              certUrl: stream.fpsCertUrl,
              forceRefresh,
              signal: opts.signal,
              onTrace: opts.onTrace,
            });
          } catch (err) {
            if (reqAdam === "0") {
              fetched = await this.manager.key(trackId, uri, {
                selector: opts.selector,
                certUrl: stream.fpsCertUrl,
                forceRefresh,
                signal: opts.signal,
                onTrace: opts.onTrace,
              });
            } else {
              throw err;
            }
          }
          kv = { key: fetched.key, iv: fetched.iv };
          byUri.set(uri, kv);
        }
        // 1-based sample_description_index matches media.keys order (sdi=1 -> PREFETCH_KEY, sdi=2 -> track key).
        byDescIndex.set(i + 1, kv);
        lastKey = kv;
      }
      if (!lastKey) {
        throw new CoreError("crypto", "downloader.fetchKeys", `no FairPlay keys resolved for track ${trackId}`);
      }
      return {
        keyset: {
          byDescIndex,
          fallback: lastKey,
          defaultDescIndex,
          tencByDescIndex: stream.tencByDescIndex,
        },
        byUri,
      };
    };

    const fetchCover = async (): Promise<Uint8Array | undefined> => {
      if (!embedCover) return undefined;
      const artTemplate =
        resolvedSongMeta?.artworkUrl || resolvedSongMeta?.albumArtworkUrl || stream.metadata?.artworkUrl;
      if (!artTemplate) return undefined;
      const cached = await this.artworkCache.fetch(artTemplate, {
        http: client.http,
        directHttp: this.directHttp,
        size: opts.artworkVariant === "max" ? "max" : 5000,
        variant: opts.artworkVariant,
        fallbackSize: 1200,
        signal: opts.signal,
        onTrace: opts.onTrace,
      });
      return cached?.data;
    };

    const fetchLyrics = async (): Promise<string | undefined> => {
      if (!embedLyrics && (!opts.sidecarLyrics || opts.sidecarLyrics.length === 0)) return undefined;
      if (!this.ampApi) return undefined;
      try {
        const mut = await this.manager.mediaUserToken({ selector: opts.selector, signal: opts.signal });
        return await this.ampApi.getSongLyrics(mut, storefront, trackId, {
          language: opts.lyricsOptions?.language,
          script: opts.lyricsOptions?.script,
          signal: opts.signal,
        });
      } catch {
        return undefined;
      }
    };

    const [initialKeysRes, cover, rawTtml] = await Promise.all([fetchKeys(false), fetchCover(), fetchLyrics()]);

    let keys = initialKeysRes.keyset;
    let keysByUri = initialKeysRes.byUri;
    const checkPlausible = plausibilityChecker(stream.codec);
    const totalSegments = media.segments.length;
    let segmentsDone = 0;
    let bytesDownloaded = 0;

    opts.onProgress?.({
      stage: "segments",
      trackId,
      title,
      segmentsDone: 0,
      segmentsTotal: totalSegments,
      bytesDownloaded: 0,
    });

    const fetchSegmentBytes = async (seg: Segment): Promise<Uint8Array> => {
      const headers: Record<string, string> = {};
      if (seg.byteRange) {
        const start = seg.byteRange.offset;
        const end = start + seg.byteRange.length - 1;
        headers["Range"] = `bytes=${start}-${end}`;
      }
      const resp = await fetchDirectWithFallback({
        label: "segment",
        url: seg.uri,
        directHttp: Object.keys(headers).length === 0 ? this.directHttp : undefined,
        fallbackHttp: this.directHttp
          ? {
              do: (r) =>
                this.directHttp!.do({ ...r, headers: { ...r.headers, ...headers } }).catch(() =>
                  client.http.do({ ...r, headers: { "User-Agent": client.userAgent, ...headers } }),
                ),
            }
          : client.http,
        fallbackHeaders: { "User-Agent": client.userAgent, ...headers },
        signal: opts.signal,
        onTrace: opts.onTrace,
      });
      bytesDownloaded += resp.body.byteLength;
      segmentsDone++;
      opts.onProgress?.({
        stage: "segments",
        trackId,
        title,
        segmentsDone,
        segmentsTotal: totalSegments,
        bytesDownloaded,
      });
      return resp.body;
    };

    const segConcurrency = Math.max(1, opts.segmentConcurrency ?? this.defaultSegmentConcurrency);
    const encryptedSegments = await runPool(media.segments, segConcurrency, (seg) => fetchSegmentBytes(seg));

    // Decrypt segments sequentially with per-sdi plausibility check + 1x key refresh fallback.
    const decryptedFragments: Uint8Array[] = [];
    const verifiedDescs = new Set<number>();
    const trexDefaultDuration = stream.initDefaults?.defaultSampleDuration;
    const trexDefaultSize = stream.initDefaults?.defaultSampleSize;
    for (let i = 0; i < encryptedSegments.length; i++) {
      const enc = encryptedSegments[i]!;
      const segKeyUri = media.segments[i]?.keyURI;
      const segKv = segKeyUri ? keysByUri.get(segKeyUri) : undefined;
      const segKeys: FragmentKeyset = segKv ? { ...keys, fallback: segKv } : keys;
      let dec = decryptFragmentDetailed(enc, segKeys, {
        extractSamples: Boolean(checkPlausible),
        emitFragmentBytes: true,
        trexDefaultDuration,
        trexDefaultSize,
      });
      if (checkPlausible && dec.samples.length > 0) {
        const groupByDesc = (samples: typeof dec.samples, fallbackDesc: number) => {
          const map = new Map<number, Uint8Array[]>();
          for (const s of samples) {
            const d = s.descIndex ?? fallbackDesc;
            let bucket = map.get(d);
            if (!bucket) {
              bucket = [];
              map.set(d, bucket);
            }
            bucket.push(s.data);
          }
          return map;
        };
        const byDesc = groupByDesc(dec.samples, defaultDescIndex);
        const uncheckedDescs = [...byDesc.keys()].filter((d) => !verifiedDescs.has(d));
        if (uncheckedDescs.length > 0) {
          const allPlausible = (groups: Map<number, Uint8Array[]>, targets: number[]) =>
            targets.every((d) => {
              const arr = groups.get(d);
              return !arr || arr.length === 0 || checkPlausible(arr);
            });
          if (!allPlausible(byDesc, uncheckedDescs)) {
            const refreshed = await fetchKeys(true);
            keys = refreshed.keyset;
            keysByUri = refreshed.byUri;
            const retryKv = segKeyUri ? keysByUri.get(segKeyUri) : undefined;
            const retryKeys: FragmentKeyset = retryKv ? { ...keys, fallback: retryKv } : keys;
            dec = decryptFragmentDetailed(enc, retryKeys, {
              extractSamples: true,
              emitFragmentBytes: true,
              trexDefaultDuration,
              trexDefaultSize,
            });
            const retryByDesc = groupByDesc(dec.samples, retryKeys.defaultDescIndex ?? defaultDescIndex);
            const retryUnchecked = [...retryByDesc.keys()].filter((d) => !verifiedDescs.has(d));
            if (!allPlausible(retryByDesc, retryUnchecked)) {
              throw new CoreError("crypto", "downloader.decrypt", `decrypted audio failed plausibility check for ${trackId}`);
            }
            for (const d of retryUnchecked) verifiedDescs.add(d);
          } else {
            for (const d of uncheckedDescs) verifiedDescs.add(d);
          }
        }
      }
      if (dec.fragmentBytes) decryptedFragments.push(dec.fragmentBytes);
    }

    // Prepare lyrics sidecars & embedded text.
    const sidecars: DownloadedSidecar[] = [];
    let embeddedLyrics: string | undefined;
    if (rawTtml) {
      const parsed = parseTTML(rawTtml);
      if (embedLyrics) {
        try {
          embeddedLyrics = formatLRC(parsed, { wordTiming: false, ...opts.lyricsOptions }) || formatPlainText(parsed);
        } catch {
          embeddedLyrics = formatPlainText(parsed);
        }
      }
      for (const fmt of opts.sidecarLyrics ?? []) {
        try {
          if (fmt === "ttml") {
            sidecars.push({ format: "ttml", extension: "ttml", content: rawTtml });
          } else if (fmt === "lrc") {
            sidecars.push({
              format: "lrc",
              extension: "lrc",
              content: formatLRC(parsed, { ...opts.lyricsOptions, wordTiming: false }),
            });
          } else if (fmt === "elrc" || fmt === "karaoke") {
            sidecars.push({
              format: fmt,
              extension: "lrc",
              content: formatLRC(parsed, { ...opts.lyricsOptions, wordTiming: true }),
            });
          } else if (fmt === "srt") {
            sidecars.push({ format: "srt", extension: "srt", content: formatSRT(parsed, opts.lyricsOptions) });
          } else if (fmt === "txt" || fmt === "plain") {
            sidecars.push({ format: fmt, extension: "txt", content: formatPlainText(parsed) });
          }
        } catch {
          // Skip incompatible sidecar format (e.g. unsynced lyrics requested as SRT)
        }
      }
    }

    const tags = buildTrackTags(
      stream,
      resolvedSongMeta,
      cover,
      embeddedLyrics,
      opts.customTags,
      opts.artistSeparator,
    );

    opts.onProgress?.({
      stage: "mux",
      trackId,
      title,
      segmentsDone: totalSegments,
      segmentsTotal: totalSegments,
      bytesDownloaded,
    });

    const muxerMode: MuxerMode = opts.muxer ?? "progressive";
    let finalData: Uint8Array;
    let repairedAlacPackets = 0;
    let alacRepairReport: AlacRepairReport | undefined;

    if (muxerMode === "fmp4") {
      finalData = concat(stream.cleanInit, ...decryptedFragments);
    } else {
      const muxed = muxProgressiveM4A(stream.cleanInit, decryptedFragments, tags, {
        faststart: opts.faststart ?? true,
        freePaddingBytes: opts.freePaddingBytes,
        repairAlac: opts.repairAlac ?? true,
        concealAlacEscape: opts.concealAlacEscape ?? true,
      });
      finalData = muxed.data;
      repairedAlacPackets = muxed.repairedAlacPackets;
      alacRepairReport = muxed.alacRepairReport;
    }

    const suggestedPath = renderPathTemplate(opts.filenameTemplate ?? DEFAULT_TRACK_TEMPLATE, {
      title: tags.title,
      artist: tags.artist,
      albumArtist: tags.albumArtist,
      album: tags.album,
      genre: tags.genre,
      track: tags.trackNumber,
      disc: tags.discNumber,
      year: tags.date,
      codec: stream.codec,
      sampleRate: stream.sampleRate,
      bitDepth: stream.bitDepth,
      quality: stream.quality,
      id: stream.id,
      ext: "m4a",
    });

    if (opts.sink) {
      opts.onProgress?.({
        stage: "write",
        trackId,
        title,
        segmentsDone: totalSegments,
        segmentsTotal: totalSegments,
        bytesDownloaded,
        totalBytes: finalData.byteLength,
      });
      await opts.sink.write(finalData);
      await opts.sink.close();
    }

    opts.onProgress?.({
      stage: "done",
      trackId,
      title,
      segmentsDone: totalSegments,
      segmentsTotal: totalSegments,
      bytesDownloaded,
      totalBytes: finalData.byteLength,
    });

    return {
      id: trackId,
      quality: stream.quality,
      codec: stream.codec,
      sampleRate: stream.sampleRate,
      bitDepth: stream.bitDepth,
      durationSec: stream.durationSec,
      repairedAlacPackets,
      alacRepairReport,
      bitPerfect: alacRepairReport ? alacRepairReport.bitPerfect : true,
      suggestedPath,
      tags,
      data: finalData,
      cover,
      sidecars,
    };
  }

  /**
   * Downloads and muxes a dual-track FairPlay Music Video (video + audio) purely in TypeScript
   * using CBCS pattern/subsample decryption and either progressive MP4 or fMP4 muxing (Hiro a2081c7 / 3cd6bca).
   */
  async downloadMusicVideo(
    videoId: string,
    opts: DownloadMusicVideoOptions = {},
  ): Promise<DownloadedTrack> {
    const client = this.manager.client(opts.selector);
    const dispatch = await client.dispatch(videoId, {
      signal: opts.signal,
      onTrace: opts.onTrace,
      bootstrap: true,
    });

    const tryClassicFallback = async (): Promise<DownloadedTrack | null> => {
      if (!dispatch.classicAssets || dispatch.classicAssets.length === 0) return null;
      normalizeVideoQuality(opts.videoQuality ?? "best");
      const asset = selectClassicAsset(dispatch.classicAssets, {
        videoQuality: opts.videoQuality ?? "best",
        preferVideo: true,
      });
      if (!asset) return null;
      const keysByTrack = deriveAssetKeys(asset.sinfs, {
        isVideo: asset.isVideo,
        includeSubtitles: true,
        seedContext: client.classicSeedContext,
      });
      const classicOpts: DownloadTrackOptions & { videoQuality?: string } = {
        ...(opts as DownloadTrackOptions),
        videoQuality: opts.videoQuality,
      };
      return this.downloadClassicAsset(
        client,
        {
          id: videoId,
          asset,
          assets: dispatch.classicAssets,
          keysByTrack,
          metadata: dispatch.metadata,
        },
        classicOpts,
        opts.songMeta,
        true,
      );
    };

    const hlsMasterUrl =
      dispatch.hlsUrl ?? (dispatch.classicAssets && dispatch.classicAssets.length > 0 ? "" : dispatch.masterUrl);
    if (opts.preferClassic || !hlsMasterUrl) {
      try {
        const classicResult = await tryClassicFallback();
        if (classicResult) return classicResult;
      } catch (err) {
        if (!hlsMasterUrl) throw err;
      }
    }

    try {
      return await this.downloadEnhancedHlsMusicVideo(client, videoId, dispatch, hlsMasterUrl, opts);
    } catch (hlsErr) {
      if (!opts.preferClassic && dispatch.classicAssets && dispatch.classicAssets.length > 0) {
        try {
          const classicResult = await tryClassicFallback();
          if (classicResult) return classicResult;
        } catch {
          // Surface original Enhanced HLS error when Classic fallback also fails.
        }
      }
      throw hlsErr;
    }
  }

  private async downloadEnhancedHlsMusicVideo(
    client: ReturnType<Manager["client"]>,
    videoId: string,
    dispatch: Awaited<ReturnType<ReturnType<Manager["client"]>["dispatch"]>>,
    hlsMasterUrl: string,
    opts: DownloadMusicVideoOptions,
  ): Promise<DownloadedTrack> {
    const masterResp = await fetchDirectWithFallback({
      label: "mv-master.m3u8",
      url: hlsMasterUrl,
      directHttp: this.directHttp,
      fallbackHttp: client.http,
      fallbackHeaders: { "User-Agent": client.userAgent },
      signal: opts.signal,
      onTrace: opts.onTrace,
    });
    const master = parseDualTrackMaster(fromUtf8(masterResp.body), hlsMasterUrl);
    const videoVariant = selectVideoVariant(master, opts.videoQuality ?? "best", opts.videoOptions);
    const audioRendition = selectAudioRenditionForVideo(master, videoVariant, opts.audioGroup);

    const [vMediaResp, aMediaResp] = await Promise.all([
      fetchDirectWithFallback({
        label: "mv-video.m3u8",
        url: videoVariant.uri,
        directHttp: this.directHttp,
        fallbackHttp: client.http,
        fallbackHeaders: { "User-Agent": client.userAgent },
        signal: opts.signal,
        onTrace: opts.onTrace,
      }),
      audioRendition?.uri
        ? fetchDirectWithFallback({
            label: "mv-audio.m3u8",
            url: audioRendition.uri,
            directHttp: this.directHttp,
            fallbackHttp: client.http,
            fallbackHeaders: { "User-Agent": client.userAgent },
            signal: opts.signal,
            onTrace: opts.onTrace,
          })
        : Promise.resolve(null),
    ]);

    const vMedia = parseMediaPlaylist(fromUtf8(vMediaResp.body), videoVariant.uri);
    const aMedia = aMediaResp && audioRendition ? parseMediaPlaylist(fromUtf8(aMediaResp.body), audioRendition.uri) : null;

    // Shared FairPlay key cache across video & audio tracks (Hiro 4e50ded).
    const keyByUri = new Map<string, KeyIV>();
    const allKeyUris = [...new Set([...vMedia.keys, ...(aMedia?.keys ?? [])])];
    for (const uri of allKeyUris) {
      if (!uri || keyByUri.has(uri)) continue;
      const reqAdam = uri === PREFETCH_KEY ? "0" : videoId;
      let fetched;
      try {
        fetched = await this.manager.key(reqAdam, uri, {
          selector: opts.selector,
          certUrl: dispatch.fpsCertUrl,
          signal: opts.signal,
          onTrace: opts.onTrace,
        });
      } catch (err) {
        if (reqAdam === "0") {
          fetched = await this.manager.key(videoId, uri, {
            selector: opts.selector,
            certUrl: dispatch.fpsCertUrl,
            signal: opts.signal,
            onTrace: opts.onTrace,
          });
        } else {
          throw err;
        }
      }
      keyByUri.set(uri, { key: fetched.key, iv: fetched.iv });
    }

    const buildTrackKeyset = (
      uris: string[],
      tencMap: ReturnType<typeof parseTencEntries>,
      defaultDescIndex = 1,
    ): FragmentKeyset => {
      const byDescIndex = new Map<number, KeyIV>();
      let fallback: KeyIV | null = null;
      uris.forEach((uri, idx) => {
        const kv = keyByUri.get(uri);
        if (kv) {
          byDescIndex.set(idx + 1, kv);
          fallback = kv;
        }
      });
      return {
        byDescIndex,
        fallback: fallback ?? { key: new Uint8Array(16), iv: new Uint8Array(16) },
        defaultDescIndex,
        tencByDescIndex: tencMap.size > 0 ? tencMap : undefined,
      };
    };

    const segConc = Math.max(1, opts.segmentConcurrency ?? this.defaultSegmentConcurrency);
    const decryptTrack = async (
      media: ReturnType<typeof parseMediaPlaylist>,
      label: string,
    ): Promise<{ cleanInit: Uint8Array; fragments: Uint8Array[] }> => {
      const rawInit = await this.fetchRangeBytes(
        media.mediaURI,
        media.mapRange,
        client.userAgent,
        client.http,
        `${label}-init.mp4`,
        opts.signal,
        opts.onTrace,
      );
      const initDefs = inspectInitDefaults(rawInit);
      const tencMap = parseTencEntries(rawInit);
      const cleanInit = transformInitSegment(rawInit, media.duration);
      const keyset = buildTrackKeyset(media.keys, tencMap, initDefs.defaultSampleDescIndex);
      const encSegs = await runPool(media.segments, segConc, (seg) =>
        this.fetchRangeBytes(seg.uri, seg.byteRange, client.userAgent, client.http, `${label}-seg`, opts.signal, opts.onTrace),
      );
      const decFrags: Uint8Array[] = [];
      for (let i = 0; i < encSegs.length; i++) {
        const segKeyUri = media.segments[i]?.keyURI;
        const segKv = segKeyUri ? keyByUri.get(segKeyUri) : undefined;
        const segKeys = segKv ? { ...keyset, fallback: segKv } : keyset;
        const dec = decryptFragmentDetailed(encSegs[i]!, segKeys, {
          extractSamples: false,
          emitFragmentBytes: true,
          trexDefaultDuration: initDefs.defaultSampleDuration,
          trexDefaultSize: initDefs.defaultSampleSize,
        });
        if (dec.fragmentBytes) decFrags.push(dec.fragmentBytes);
      }
      return { cleanInit, fragments: decFrags };
    };

    const [videoTrack, audioTrack, cover] = await Promise.all([
      decryptTrack(vMedia, "mv-video"),
      aMedia ? decryptTrack(aMedia, "mv-audio") : Promise.resolve(null),
      (opts.embedCover ?? true) && (opts.songMeta?.artworkUrl || dispatch.metadata.artworkUrl)
        ? this.artworkCache
            .fetch((opts.songMeta?.artworkUrl || dispatch.metadata.artworkUrl)!, {
              http: client.http,
              directHttp: this.directHttp,
              size: opts.artworkVariant === "max" ? "max" : 5000,
              variant: opts.artworkVariant,
              signal: opts.signal,
              onTrace: opts.onTrace,
            })
            .then((r) => r?.data)
        : Promise.resolve(undefined),
    ]);

    const tags: MP4TrackTags = {
      ...buildAmdlTrackTags({
        id: videoId,
        songMeta: opts.songMeta,
        dispatchMeta: dispatch.metadata,
        cover,
        artistSeparator: opts.artistSeparator,
        customTags: opts.customTags,
      }),
      mediaKind: 6, // iTunes Music Video
      hdVideo: videoVariant.height >= 2160 ? 3 : videoVariant.height >= 1080 ? 2 : videoVariant.height >= 720 ? 1 : 0,
    };

    const subtitleRendition =
      opts.includeSubtitles
        ? selectSubtitleRendition(master, videoVariant.subtitlesGroup, opts.subtitleLanguage)
        : undefined;
    let subtitleCues: SubtitleCue[] = [];
    const sidecars: DownloadedSidecar[] = [];
    const warnings: string[] = [];
    if (subtitleRendition?.uri) {
      try {
        const videoInitDefs = inspectInitDefaults(videoTrack.cleanInit);
        const mediaOriginMs =
          videoTrack.fragments.length > 0 && videoInitDefs.timescale > 0
            ? extractFragmentOriginMs(videoTrack.fragments[0]!, videoInitDefs.timescale)
            : null;
        subtitleCues = await fetchHlsWebVtt(subtitleRendition.uri, {
          http: this.directHttp ?? client.http,
          headers: { "User-Agent": client.userAgent },
          signal: opts.signal,
          webVtt: {
            mediaOriginMs,
            maxDurationMs: vMedia.duration > 0 ? Math.round(vMedia.duration * 1000) : undefined,
          },
        });
        for (const fmt of opts.sidecarSubtitles ?? []) {
          const content = fmt === "srt" ? formatSubtitleSrt(subtitleCues) : formatSubtitleVtt(subtitleCues);
          if (content) sidecars.push({ format: fmt, extension: fmt, content });
        }
      } catch (err) {
        if (opts.signal?.aborted || (err instanceof Error && err.name === "AbortError")) {
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        warnings.push(`subtitle fetch failed: ${msg}`);
      }
    }

    const subtitleTracks =
      subtitleCues.length > 0
        ? [
            {
              cues: subtitleCues,
              language: subtitleRendition?.language,
              name: subtitleRendition?.name,
              trackId: audioTrack ? 3 : 2,
            },
          ]
        : undefined;

    const muxerMode: MuxerMode = opts.muxer ?? "progressive";
    let finalData: Uint8Array;
    if (audioTrack) {
      if (muxerMode === "fmp4") {
        finalData = muxDualTrackFmp4(
          videoTrack.cleanInit,
          audioTrack.cleanInit,
          videoTrack.fragments,
          audioTrack.fragments,
          { tags },
        ).data;
      } else {
        finalData = muxProgressiveMP4(
          [
            { cleanInit: videoTrack.cleanInit, decryptedFragments: videoTrack.fragments, trackId: 1 },
            { cleanInit: audioTrack.cleanInit, decryptedFragments: audioTrack.fragments, trackId: 2 },
          ],
          tags,
          {
            faststart: opts.faststart ?? true,
            freePaddingBytes: opts.freePaddingBytes,
            subtitleTracks,
          },
        ).data;
      }
    } else if (muxerMode === "fmp4") {
      finalData = concat(videoTrack.cleanInit, ...videoTrack.fragments);
    } else {
      finalData = muxProgressiveMP4(
        [{ cleanInit: videoTrack.cleanInit, decryptedFragments: videoTrack.fragments, trackId: 1 }],
        tags,
        {
          faststart: opts.faststart ?? true,
          freePaddingBytes: opts.freePaddingBytes,
          subtitleTracks,
        },
      ).data;
    }

    const suggestedPath = renderPathTemplate(opts.filenameTemplate ?? DEFAULT_TRACK_TEMPLATE, {
      title: tags.title,
      artist: tags.artist,
      albumArtist: tags.albumArtist,
      album: tags.album,
      genre: tags.genre,
      year: tags.date,
      codec: videoVariant.codecs,
      quality: `${videoVariant.height}p`,
      id: videoId,
      ext: "mp4",
    });

    if (opts.sink) {
      await opts.sink.write(finalData);
      await opts.sink.close();
    }

    return {
      id: videoId,
      quality: `${videoVariant.height}p`,
      codec: videoVariant.codecs || "avc1",
      sampleRate: 48000,
      bitDepth: 16,
      durationSec: Math.max(vMedia.duration, aMedia?.duration ?? 0),
      repairedAlacPackets: 0,
      suggestedPath,
      tags,
      data: finalData,
      cover,
      sidecars,
      warnings: warnings.length > 0 ? warnings : undefined,
    };
  }

  /**
   * Downloads or records ANY Apple Music radio station kind (Hiro a9c972a / 4e50ded / 70ff0de):
   * - `"tracks"` stations -> resolves `/v1/me/stations/next-tracks` and downloads tracks
   * - `"live"` / `"episode"` / `"stream"` (audio or dual-track video) -> records CMAF with multi-key
   *   rotation, shared dual-track CKC cache, `/nogeo/` slate detection, and progressive/fMP4 muxing.
   */
  async downloadRadio(stationInput: string, opts: DownloadRadioOptions = {}): Promise<DownloadRadioResult> {
    const client = this.manager.client(opts.selector);
    const station = await this.manager.radioStation(stationInput, {
      selector: opts.selector,
      storefront: opts.storefront,
      signal: opts.signal,
    });
    const { stationType, isVideo } = classifyStation(station);

    if (stationType === "tracks") {
      const tracks = await this.manager.radioStationNextTracks(station.stationId, {
        selector: opts.selector,
        limit: opts.trackLimit ?? 10,
        signal: opts.signal,
      });
      const collectionResult = await this.downloadTracks(tracks, {
        ...opts,
        storefront: station.storefront,
      });
      return { station, stationType, isVideo: false, collectionResult };
    }

    const asset = await this.manager.radioPlayAsset(station.playParams, {
      selector: opts.selector,
      signal: opts.signal,
    });
    const geoblockedWarning = isGeoblockedRadioUrl(asset.hlsUrl);
    const hlsResp = await fetchDirectWithFallback({
      label: "radio-hls.m3u8",
      url: asset.hlsUrl,
      directHttp: this.directHttp,
      fallbackHttp: client.http,
      fallbackHeaders: { "User-Agent": client.userAgent },
      signal: opts.signal,
      onTrace: opts.onTrace,
    });
    const hlsText = fromUtf8(hlsResp.body);

    let mediaUrl = asset.hlsUrl;
    let audioUrl = "";
    let dualTrack = false;
    if (isMasterPlaylistText(hlsText)) {
      const master = parseDualTrackMaster(hlsText, asset.hlsUrl);
      const wantVideo = (opts.preferVideo ?? isVideo) && master.variants.some((v) => v.isVideo);
      if (wantVideo) {
        const vVar = selectVideoVariant(master, opts.videoQuality ?? "best");
        mediaUrl = vVar.uri;
        const aRen = selectAudioRenditionForVideo(master, vVar);
        if (aRen?.uri) {
          audioUrl = aRen.uri;
          dualTrack = true;
        }
      } else {
        const audioVars = master.variants.filter((v) => !v.isVideo);
        const pool = audioVars.length > 0 ? audioVars : master.variants;
        mediaUrl = [...pool].sort((a, b) => b.bandwidth - a.bandwidth)[0]!.uri;
      }
    }

    const hasDrm = asset.hasDrm !== false;
    const certDer = hasDrm ? await client.radioCertificate(asset.certUrl, opts.signal) : null;
    const sharedKeys = new Map<string, KeyIV>();
    const resolveRadioKey = async (keyUri: string): Promise<KeyIV> => {
      const cached = sharedKeys.get(keyUri);
      if (cached) return cached;
      const fetched = await this.manager.radioKey(keyUri, certDer!, {
        selector: opts.selector,
        keyServerUrl: asset.keyServerUrl,
        stationId: station.stationId,
        queryParameters: asset.keyServerQueryParameters,
        signal: opts.signal,
      });
      const kv = { key: fetched.key, iv: fetched.iv };
      sharedKeys.set(keyUri, kv);
      return kv;
    };

    const durationCap = opts.durationSec !== undefined ? validateRadioDuration(opts.durationSec) : undefined;
    const rebase = opts.rebaseTimestamps ?? true;

    const recordTrack = async (
      playlistUrl: string,
      label: string,
    ): Promise<{ cleanInit: Uint8Array; fragments: Uint8Array[]; durationSec: number }> => {
      const plResp = await fetchDirectWithFallback({
        label: `${label}.m3u8`,
        url: playlistUrl,
        directHttp: this.directHttp,
        fallbackHttp: client.http,
        fallbackHeaders: { "User-Agent": client.userAgent },
        signal: opts.signal,
        onTrace: opts.onTrace,
      });
      const pl = parseMediaPlaylist(fromUtf8(plResp.body), playlistUrl);
      const cap = durationCap ?? (pl.endList ? undefined : 30);
      const selectedSegs: Segment[] = [];
      let accum = 0;
      for (const seg of pl.segments) {
        selectedSegs.push(seg);
        accum += seg.duration || 0;
        if (cap !== undefined && accum >= cap) break;
      }

      const rawInit = await this.fetchRangeBytes(
        pl.mediaURI,
        pl.mapRange,
        client.userAgent,
        client.http,
        `${label}-init.mp4`,
        opts.signal,
        opts.onTrace,
      );
      const tencMap = parseTencEntries(rawInit);
      const cleanInit = transformInitSegment(rawInit, accum);

      const segConc = Math.max(1, opts.segmentConcurrency ?? this.defaultSegmentConcurrency);
      const encSegs = await runPool(selectedSegs, segConc, (seg) =>
        this.fetchRangeBytes(seg.uri, seg.byteRange, client.userAgent, client.http, `${label}-seg`, opts.signal, opts.onTrace),
      );

      const fragments: Uint8Array[] = [];
      let runningTfdt = 0n;
      for (let i = 0; i < encSegs.length; i++) {
        const seg = selectedSegs[i]!;
        const rawSeg = encSegs[i]!;
        if (!hasDrm || !seg.keyURI) {
          fragments.push(rawSeg);
          continue;
        }
        const kv = await resolveRadioKey(seg.keyURI);
        const ivOverride = parseHexIv(seg.keyIV);
        const effectiveKv: KeyIV = ivOverride ? { key: kv.key, iv: ivOverride } : kv;
        const dec = decryptFragmentDetailed(
          rawSeg,
          {
            byDescIndex: new Map([[1, effectiveKv]]),
            fallback: effectiveKv,
            defaultDescIndex: 1,
            tencByDescIndex: tencMap.size > 0 ? tencMap : undefined,
          },
          {
            extractSamples: false,
            emitFragmentBytes: true,
            rebaseTfdt: rebase ? runningTfdt : undefined,
          },
        );
        runningTfdt += dec.totalDuration;
        if (dec.fragmentBytes) fragments.push(dec.fragmentBytes);
      }
      return { cleanInit, fragments, durationSec: accum };
    };

    const [primary, secondary, cover] = await Promise.all([
      recordTrack(mediaUrl, dualTrack ? "radio-video" : "radio-audio"),
      dualTrack && audioUrl ? recordTrack(audioUrl, "radio-audio") : Promise.resolve(null),
      (opts.embedCover ?? true) && station.artworkUrl
        ? this.artworkCache
            .fetch(station.artworkUrl, {
              http: client.http,
              directHttp: this.directHttp,
              size: 1200,
              signal: opts.signal,
              onTrace: opts.onTrace,
            })
            .then((r) => r?.data)
        : Promise.resolve(undefined),
    ]);

    const tags = radioStationToTags(station, cover);
    const muxerMode: MuxerMode = opts.muxer ?? "progressive";
    let finalData: Uint8Array;
    if (secondary) {
      if (muxerMode === "fmp4") {
        finalData = muxDualTrackFmp4(
          primary.cleanInit,
          secondary.cleanInit,
          primary.fragments,
          secondary.fragments,
          { tags, rebaseTimestamps: rebase },
        ).data;
      } else {
        finalData = muxProgressiveMP4(
          [
            { cleanInit: primary.cleanInit, decryptedFragments: primary.fragments, trackId: 1 },
            { cleanInit: secondary.cleanInit, decryptedFragments: secondary.fragments, trackId: 2 },
          ],
          tags,
          { faststart: opts.faststart ?? true },
        ).data;
      }
    } else if (muxerMode === "fmp4") {
      finalData = concat(primary.cleanInit, ...primary.fragments);
    } else {
      finalData = muxProgressiveM4A(primary.cleanInit, primary.fragments, tags, {
        faststart: opts.faststart ?? true,
        repairAlac: false,
      }).data;
    }

    const ext = secondary || isVideo ? "mp4" : "m4a";
    const suggestedPath = renderPathTemplate(opts.filenameTemplate ?? "{title}.{ext}", {
      title: tags.title,
      artist: tags.artist,
      album: tags.album,
      id: station.stationId,
      ext,
    });
    if (opts.sink) {
      await opts.sink.write(finalData);
      await opts.sink.close();
    }

    return {
      station,
      stationType,
      isVideo: Boolean(secondary) || isVideo,
      geoblockedWarning: geoblockedWarning || undefined,
      recording: {
        id: station.stationId,
        quality: stationType,
        codec: secondary || isVideo ? "avc1" : "aac",
        sampleRate: 44100,
        bitDepth: 16,
        durationSec: Math.max(primary.durationSec, secondary?.durationSec ?? 0),
        repairedAlacPackets: 0,
        suggestedPath,
        tags,
        data: finalData,
        cover,
        sidecars: [],
      },
    };
  }

  /**
   * Resolves ANY Apple Music URL or `isrc:<CODE>` (song, album, playlist, artist, ISRC,
   * music-video, or station) and downloads all selected items with error isolation.
   */
  async downloadUrl(url: string, opts: DownloadCollectionOptions = {}): Promise<DownloadCollectionResult> {
    const parsed = parseAppleMusicUrl(url, "album");
    const client = this.manager.client(opts.selector);
    const storefront = storefrontCountryCode(opts.storefront || parsed.storefront || client.storefront, "us");

    if (parsed.type === "song") {
      const songMeta = await this.prefetchSongMetadata(storefront, parsed.id, opts.signal);
      return this.downloadTracks(
        [
          songMeta ?? {
            id: parsed.id,
            name: parsed.id,
            artistName: "",
            albumName: "",
            genreNames: [],
            hasLyrics: false,
            appleDigitalMaster: false,
            hiResLossless: false,
            audioTraits: [],
          },
        ],
        { ...opts, storefront },
      );
    }

    if (parsed.type === "music-video") {
      const mvMeta = this.ampApi
        ? await this.ampApi.getMusicVideo(storefront, parsed.id, { signal: opts.signal }).catch(() => undefined)
        : undefined;
      try {
        const res = await this.downloadMusicVideo(parsed.id, {
          ...opts,
          storefront,
          songMeta: mvMeta,
          videoQuality: opts.videoQuality,
        });
        return {
          succeeded: [res],
          failed: [],
          m3u8Playlist: opts.exportM3u8
            ? renderM3u8Playlist([{ path: res.suggestedPath, durationSec: res.durationSec, artist: res.tags.artist, title: res.tags.title }])
            : undefined,
        };
      } catch (error) {
        return {
          succeeded: [],
          failed: [{ trackId: parsed.id, title: mvMeta?.name || parsed.id, error }],
        };
      }
    }

    if (parsed.type === "station") {
      const radioRes = await this.downloadRadio(url, {
        ...opts,
        storefront,
        durationSec: opts.radioDurationSec,
        trackLimit: opts.radioTrackLimit,
        videoQuality: opts.videoQuality,
      });
      if (radioRes.collectionResult) return radioRes.collectionResult;
      const rec = radioRes.recording;
      return {
        succeeded: rec ? [rec] : [],
        failed: [],
        m3u8Playlist:
          opts.exportM3u8 && rec
            ? renderM3u8Playlist([{ path: rec.suggestedPath, durationSec: rec.durationSec, artist: rec.tags.artist, title: rec.tags.title }])
            : undefined,
      };
    }

    if (!this.ampApi) {
      throw new CoreError("setup", "downloader.downloadUrl", "AmpApiClient is required to expand album/playlist/artist/ISRC URLs");
    }

    const collection =
      parsed.type === "album"
        ? await this.ampApi.getAlbumWithFallback(storefront, parsed.id, { signal: opts.signal })
        : parsed.type === "playlist"
          ? await this.ampApi.getPlaylist(storefront, parsed.id, { signal: opts.signal })
          : parsed.type === "artist"
            ? await this.ampApi.getArtistCollection(storefront, parsed.id, { signal: opts.signal })
            : parsed.type === "isrc"
              ? await this.ampApi.getSongByIsrc(storefront, parsed.id, { signal: opts.signal })
              : null;
    if (!collection) {
      throw new CoreError("unavailable", "downloader.downloadUrl", `unsupported download URL type "${parsed.type}"`);
    }
    let tracks = collection.tracks;
    if (parsed.trackId && (!opts.tracks || opts.tracks.length === 0)) {
      const match = tracks.filter((t) => t.id === parsed.trackId);
      if (match.length > 0) tracks = match;
    }
    const res = await this.downloadTracks(tracks, { ...opts, storefront });
    return { ...res, collection };
  }

  /**
   * Downloads a batch of URLs / `isrc:<CODE>` entries or a newline-separated manifest string
   * (skipping blanks and `#` comments, Hiro `--batch-file`).
   */
  async downloadBatch(
    inputsOrManifest: string | readonly string[],
    opts: DownloadCollectionOptions = {},
  ): Promise<DownloadCollectionResult> {
    const links = typeof inputsOrManifest === "string" ? parseBatchManifest(inputsOrManifest) : [...inputsOrManifest];
    const succeeded: DownloadedTrack[] = [];
    const failed: Array<{ trackId: string; title: string; error: unknown }> = [];
    for (const link of links) {
      try {
        const res = await this.downloadUrl(link, { ...opts, exportM3u8: false });
        succeeded.push(...res.succeeded);
        failed.push(...res.failed);
      } catch (error) {
        failed.push({ trackId: link, title: link, error });
      }
    }
    return {
      succeeded,
      failed,
      m3u8Playlist: opts.exportM3u8
        ? renderM3u8Playlist(
            succeeded.map((t) => ({
              path: t.suggestedPath,
              durationSec: t.durationSec,
              artist: t.tags.artist,
              title: t.tags.title,
            })),
          )
        : undefined,
    };
  }

  /**
   * Downloads a list of CatalogSong entries with deduplication, subset filtering, metadata prefetch,
   * concurrency control, and optional `.m3u8` playlist export.
   */
  async downloadTracks(songs: CatalogSong[], opts: DownloadCollectionOptions = {}): Promise<DownloadCollectionResult> {
    const trackFilter = opts.tracks && opts.tracks.length > 0 ? new Set(opts.tracks) : null;
    const seen = new Set<string>();
    const queue: CatalogSong[] = [];
    for (let i = 0; i < songs.length; i++) {
      const s = songs[i]!;
      const ord = s.trackNumber ?? i + 1;
      if (trackFilter && !trackFilter.has(ord) && !trackFilter.has(i + 1)) continue;
      if (seen.has(s.id)) continue;
      seen.add(s.id);
      queue.push(s);
    }

    // Pre-warm missing metadata with in-flight deduplication (Hiro a46e638).
    if ((opts.prefetchMetadata ?? true) && this.ampApi && opts.storefront) {
      for (const s of queue) {
        if (!s.name || !s.artworkUrl) {
          void this.prefetchSongMetadata(opts.storefront, s.id, opts.signal);
        }
      }
    }

    const succeeded: DownloadedTrack[] = [];
    const failed: Array<{ trackId: string; title: string; error: unknown }> = [];
    const concurrency = Math.max(1, opts.trackConcurrency ?? this.defaultTrackConcurrency);

    await runPool(queue, concurrency, async (song, idx) => {
      try {
        const enriched =
          (!song.name || !song.artworkUrl) && opts.storefront
            ? (await this.prefetchSongMetadata(opts.storefront, song.id, opts.signal)) ?? song
            : song;
        const prePath = renderPathTemplate(opts.filenameTemplate ?? DEFAULT_TRACK_TEMPLATE, {
          title: enriched.name,
          artist: enriched.artistName,
          albumArtist: enriched.albumArtist || enriched.artistName,
          album: enriched.albumName,
          genre: enriched.genreNames?.[0],
          track: enriched.trackNumber ?? idx + 1,
          disc: enriched.discNumber,
          year: enriched.releaseDate,
          quality: opts.quality,
          id: enriched.id,
          ext: enriched.kind === "music-videos" ? "mp4" : "m4a",
        });
        const sink = opts.createSink ? await opts.createSink(prePath, enriched) : undefined;
        const result =
          enriched.kind === "music-videos"
            ? await this.downloadMusicVideo(enriched.id, {
                ...opts,
                songMeta: enriched,
                sink,
                videoQuality: opts.videoQuality,
              })
            : await this.downloadTrack(enriched.id, {
                ...opts,
                songMeta: enriched,
                sink,
              });
        if (opts.onSidecar) {
          for (const sc of result.sidecars) {
            await opts.onSidecar(result.suggestedPath, sc, enriched);
          }
        }
        succeeded.push(result);
        opts.onTrackDone?.(result, idx, queue.length);
      } catch (error) {
        failed.push({ trackId: song.id, title: song.name || song.id, error });
        opts.onTrackError?.(error, song, idx, queue.length);
      }
    });

    return {
      succeeded,
      failed,
      m3u8Playlist: opts.exportM3u8
        ? renderM3u8Playlist(
            succeeded.map((t) => ({
              path: t.suggestedPath,
              durationSec: t.durationSec,
              artist: t.tags.artist,
              title: t.tags.title,
            })),
          )
        : undefined,
    };
  }
}
