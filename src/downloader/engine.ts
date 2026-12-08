// Full browser-native AMDL Downloader engine (Layer 3).
// Orchestrates catalog/collection resolution, parallel critical-path prefetch (cover + lyrics + FairPlay keys),
// concurrent Range segment fetching, FairPlay cbcs decryption with plausibility validation & 1x key refresh,
// progressive M4A muxing (faststart + ALAC terminator repair + iTunes ilst tags), and sidecar lyrics export.

import type { AmpApiClient, CatalogCollection, CatalogSong } from "../ampapi/client.js";
import { parseAppleMusicUrl } from "../ampapi/url.js";
import { PREFETCH_KEY, type Segment } from "../hls/audio.js";
import { formatLRC, formatPlainText, formatSRT, parseTTML, type LRCOptions } from "../lyrics/index.js";
import type { Manager } from "../manager.js";
import {
  decryptFragmentDetailed,
  muxProgressiveM4A,
  plausibilityChecker,
  type FragmentKeyset,
  type KeyIV,
  type MP4TrackTags,
  type OutputSink,
} from "../mp4/index.js";
import { fetchDirectWithFallback, type HttpClient, type RouteTraceEntry } from "../net/http.js";
import { PlaybackResolver, type ResolvedStream } from "../playback/resolver.js";
import { CoreError } from "../util/errors.js";
import { DEFAULT_TRACK_TEMPLATE, renderPathTemplate } from "./naming.js";

export type LyricsSidecarFormat = "lrc" | "elrc" | "ttml" | "srt" | "txt";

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
  /** Requested quality ("hires", "lossless", "high", "efficient", "atmos-headphones", "atmos-speakers"). */
  quality?: string;
  selector?: string;
  storefront?: string;
  /** Optional pre-fetched catalog metadata to enrich tags without extra API calls. */
  songMeta?: CatalogSong;
  /** Fetch cover artwork (prefers 5000x5000bb.jpg, falls back to standard). Default true. */
  embedCover?: boolean;
  /** Fetch and embed lyrics into ©lyr. Default true. */
  embedLyrics?: boolean;
  /** Optional sidecar lyric formats to emit alongside the M4A. */
  sidecarLyrics?: LyricsSidecarFormat[];
  lyricsOptions?: LRCOptions & { language?: string; script?: string };
  /** Place moov before mdat (faststart). Default true. */
  faststart?: boolean;
  /** Repair ALAC packet terminators in-place. Default true. */
  repairAlac?: boolean;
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
  format: LyricsSidecarFormat;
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
  suggestedPath: string;
  tags: MP4TrackTags;
  /** Populated when no custom sink was provided (or always returned for immediate Blob creation). */
  data: Uint8Array;
  cover?: Uint8Array;
  sidecars: DownloadedSidecar[];
}

export interface DownloadCollectionOptions extends Omit<DownloadTrackOptions, "songMeta" | "sink"> {
  /** 1-based track numbers to include (if omitted, downloads all tracks in collection). */
  tracks?: number[];
  /** Number of tracks to download concurrently. Default from DownloaderConfig (2). */
  trackConcurrency?: number;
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
}

function formatArtworkUrl(template: string, size = 5000): string {
  return template
    .replace(/\{w\}/gi, String(size))
    .replace(/\{h\}/gi, String(size))
    .replace(/\{f\}/gi, "jpg");
}

function buildTrackTags(
  stream: ResolvedStream,
  songMeta?: CatalogSong,
  cover?: Uint8Array,
  embeddedLyrics?: string,
  customTags?: Record<string, string>,
): MP4TrackTags {
  const m = stream.metadata;
  const advisoryRaw = (songMeta?.contentRating ?? "").toLowerCase();
  const advisory = advisoryRaw === "explicit" ? 1 : advisoryRaw === "clean" ? 2 : 0;
  const parsedId = Number(stream.id);
  const parsedAlbumId = songMeta?.albumId ? Number(songMeta.albumId) : NaN;
  const parsedArtistId = songMeta?.artistId ? Number(songMeta.artistId) : NaN;

  const custom: Record<string, string> = { ...(customTags ?? {}) };
  const isrc = songMeta?.isrc || m?.isrc;
  if (isrc) custom["ISRC"] = isrc;
  if (songMeta?.upc) custom["UPC"] = songMeta.upc;
  if (songMeta?.recordLabel) custom["LABEL"] = songMeta.recordLabel;

  return {
    title: songMeta?.name || m?.title || stream.id,
    artist: songMeta?.artistName || m?.artist,
    album: songMeta?.albumName || m?.album,
    albumArtist: songMeta?.albumArtist || m?.albumArtist || songMeta?.artistName || m?.artist,
    composer: songMeta?.composerName || m?.composer,
    genre: songMeta?.genreNames?.[0] || m?.genre,
    copyright: songMeta?.copyright || m?.copyright,
    publisher: songMeta?.recordLabel,
    date: songMeta?.releaseDate || m?.releaseDate || m?.date,
    trackNumber: songMeta?.trackNumber ?? m?.trackNumber,
    trackTotal: songMeta?.trackCount ?? m?.trackCount,
    discNumber: songMeta?.discNumber ?? m?.discNumber,
    discTotal: songMeta?.discCount ?? m?.discCount,
    advisory: (advisory || m?.explicit || 0) as 0 | 1 | 2,
    catalogId: (Number.isInteger(parsedId) && parsedId > 0 ? parsedId : m?.catalogId) || undefined,
    itunesAlbumId: (Number.isInteger(parsedAlbumId) && parsedAlbumId > 0 ? parsedAlbumId : m?.albumId) || undefined,
    itunesArtistId: (Number.isInteger(parsedArtistId) && parsedArtistId > 0 ? parsedArtistId : m?.artistId) || undefined,
    cover,
    lyrics: embeddedLyrics || undefined,
    custom: Object.keys(custom).length > 0 ? custom : undefined,
  };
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
  private readonly manager: Manager;
  private readonly ampApi?: AmpApiClient;
  private readonly resolver: PlaybackResolver;
  private readonly directHttp?: HttpClient;
  private readonly defaultSegmentConcurrency: number;
  private readonly defaultTrackConcurrency: number;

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

  /**
   * Downloads, decrypts, repairs, tags, and muxes a single catalog or upload track into a progressive M4A.
   */
  async downloadTrack(trackId: string, opts: DownloadTrackOptions = {}): Promise<DownloadedTrack> {
    const quality = opts.quality ?? "lossless";
    const embedCover = opts.embedCover ?? true;
    const embedLyrics = opts.embedLyrics ?? true;
    const client = this.manager.client(opts.selector);
    const storefront = opts.storefront || client.storefront.split(",")[0] || "us";

    opts.onProgress?.({
      stage: "resolve",
      trackId,
      title: opts.songMeta?.name,
      segmentsDone: 0,
      segmentsTotal: 0,
      bytesDownloaded: 0,
    });

    const isUpload = trackId.startsWith("i.");
    const stream = await this.resolver.resolve({
      id: trackId,
      kind: isUpload ? "upload" : "catalog",
      quality,
      selector: opts.selector,
      storefront,
      signal: opts.signal,
      onTrace: opts.onTrace,
    });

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
      const tags = buildTrackTags(stream, opts.songMeta, undefined, undefined, opts.customTags);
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

    const media = stream.mediaPlaylist;
    if (!media || !stream.cleanInit) {
      throw new CoreError("unavailable", "downloader.downloadTrack", `track ${trackId} resolved without media playlist or init segment`);
    }

    const title = opts.songMeta?.name || stream.metadata?.title || trackId;
    opts.onProgress?.({
      stage: "keys",
      trackId,
      title,
      segmentsDone: 0,
      segmentsTotal: media.segments.length,
      bytesDownloaded: 0,
    });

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
        keyset: { byDescIndex, fallback: lastKey, defaultDescIndex: 1 },
        byUri,
      };
    };

    const fetchCover = async (): Promise<Uint8Array | undefined> => {
      if (!embedCover) return undefined;
      const artTemplate = opts.songMeta?.artworkUrl || stream.metadata?.artworkUrl;
      if (!artTemplate) return undefined;
      const urls = [formatArtworkUrl(artTemplate, 5000), formatArtworkUrl(artTemplate, 1200)];
      for (const url of urls) {
        try {
          const resp = await fetchDirectWithFallback({
            label: "cover.jpg",
            url,
            directHttp: this.directHttp,
            fallbackHttp: client.http,
            signal: opts.signal,
            onTrace: opts.onTrace,
          });
          if (resp.body.byteLength > 0) return resp.body;
        } catch {
          // Try lower-resolution fallback
        }
      }
      return undefined;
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

    // Decrypt segments sequentially with first-segment plausibility check + 1x key refresh fallback.
    const decryptedFragments: Uint8Array[] = [];
    let verifiedFirst = false;
    for (let i = 0; i < encryptedSegments.length; i++) {
      const enc = encryptedSegments[i]!;
      const segKeyUri = media.segments[i]?.keyURI;
      const segKv = segKeyUri ? keysByUri.get(segKeyUri) : undefined;
      const segKeys: FragmentKeyset = segKv ? { ...keys, fallback: segKv } : keys;
      let dec = decryptFragmentDetailed(enc, segKeys, {
        extractSamples: !verifiedFirst && Boolean(checkPlausible),
        emitFragmentBytes: true,
      });
      if (!verifiedFirst && checkPlausible && dec.samples.length > 0) {
        verifiedFirst = true;
        if (!checkPlausible(dec.samples.map((s) => s.data))) {
          const refreshed = await fetchKeys(true);
          keys = refreshed.keyset;
          keysByUri = refreshed.byUri;
          const retryKv = segKeyUri ? keysByUri.get(segKeyUri) : undefined;
          const retryKeys: FragmentKeyset = retryKv ? { ...keys, fallback: retryKv } : keys;
          dec = decryptFragmentDetailed(enc, retryKeys, {
            extractSamples: true,
            emitFragmentBytes: true,
          });
          if (!checkPlausible(dec.samples.map((s) => s.data))) {
            throw new CoreError("crypto", "downloader.decrypt", `decrypted audio failed plausibility check for ${trackId}`);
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
          embeddedLyrics = formatLRC(parsed, { ...opts.lyricsOptions, wordTiming: false }) || formatPlainText(parsed);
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
          } else if (fmt === "elrc") {
            sidecars.push({
              format: "elrc",
              extension: "lrc",
              content: formatLRC(parsed, { ...opts.lyricsOptions, wordTiming: true }),
            });
          } else if (fmt === "srt") {
            sidecars.push({ format: "srt", extension: "srt", content: formatSRT(parsed, opts.lyricsOptions) });
          } else if (fmt === "txt") {
            sidecars.push({ format: "txt", extension: "txt", content: formatPlainText(parsed) });
          }
        } catch {
          // Skip incompatible sidecar format (e.g. unsynced lyrics requested as SRT)
        }
      }
    }

    const tags = buildTrackTags(stream, opts.songMeta, cover, embeddedLyrics, opts.customTags);

    opts.onProgress?.({
      stage: "mux",
      trackId,
      title,
      segmentsDone: totalSegments,
      segmentsTotal: totalSegments,
      bytesDownloaded,
    });

    const muxed = muxProgressiveM4A(stream.cleanInit, decryptedFragments, tags, {
      faststart: opts.faststart ?? true,
      repairAlac: opts.repairAlac ?? true,
    });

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
      opts.onProgress?.({
        stage: "write",
        trackId,
        title,
        segmentsDone: totalSegments,
        segmentsTotal: totalSegments,
        bytesDownloaded,
        totalBytes: muxed.data.byteLength,
      });
      await opts.sink.write(muxed.data);
      await opts.sink.close();
    }

    opts.onProgress?.({
      stage: "done",
      trackId,
      title,
      segmentsDone: totalSegments,
      segmentsTotal: totalSegments,
      bytesDownloaded,
      totalBytes: muxed.data.byteLength,
    });

    return {
      id: trackId,
      quality: stream.quality,
      codec: stream.codec,
      sampleRate: stream.sampleRate,
      bitDepth: stream.bitDepth,
      durationSec: stream.durationSec,
      repairedAlacPackets: muxed.repairedAlacPackets,
      suggestedPath,
      tags,
      data: muxed.data,
      cover,
      sidecars,
    };
  }

  /**
   * Resolves an Apple Music URL (song / album / playlist) and downloads all selected tracks with error isolation.
   */
  async downloadUrl(url: string, opts: DownloadCollectionOptions = {}): Promise<DownloadCollectionResult> {
    const parsed = parseAppleMusicUrl(url, "album");
    const storefront = opts.storefront || parsed.storefront;
    if (parsed.type === "song") {
      const songMeta = this.ampApi
        ? await this.ampApi.getSong(storefront, parsed.id, { signal: opts.signal }).catch(() => undefined)
        : undefined;
      return this.downloadTracks([songMeta ?? ({ id: parsed.id, name: parsed.id, artistName: "", albumName: "", genreNames: [], hasLyrics: false, appleDigitalMaster: false, hiResLossless: false, audioTraits: [] })], {
        ...opts,
        storefront,
      });
    }
    if (!this.ampApi) {
      throw new CoreError("setup", "downloader.downloadUrl", "AmpApiClient is required to expand album/playlist URLs");
    }
    const collection =
      parsed.type === "album"
        ? await this.ampApi.getAlbum(storefront, parsed.id, { signal: opts.signal })
        : parsed.type === "playlist"
          ? await this.ampApi.getPlaylist(storefront, parsed.id, { signal: opts.signal })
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
   * Downloads a list of CatalogSong entries with deduplication, subset filtering, and concurrency control.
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

    const succeeded: DownloadedTrack[] = [];
    const failed: Array<{ trackId: string; title: string; error: unknown }> = [];
    const concurrency = Math.max(1, opts.trackConcurrency ?? this.defaultTrackConcurrency);

    await runPool(queue, concurrency, async (song, idx) => {
      try {
        const prePath = renderPathTemplate(opts.filenameTemplate ?? DEFAULT_TRACK_TEMPLATE, {
          title: song.name,
          artist: song.artistName,
          albumArtist: song.albumArtist || song.artistName,
          album: song.albumName,
          track: song.trackNumber ?? idx + 1,
          disc: song.discNumber,
          year: song.releaseDate,
          quality: opts.quality,
          id: song.id,
          ext: "m4a",
        });
        const sink = opts.createSink ? await opts.createSink(prePath, song) : undefined;
        const result = await this.downloadTrack(song.id, {
          ...opts,
          songMeta: song,
          sink,
        });
        if (opts.onSidecar) {
          for (const sc of result.sidecars) {
            await opts.onSidecar(result.suggestedPath, sc, song);
          }
        }
        succeeded.push(result);
        opts.onTrackDone?.(result, idx, queue.length);
      } catch (error) {
        failed.push({ trackId: song.id, title: song.name || song.id, error });
        opts.onTrackError?.(error, song, idx, queue.length);
      }
    });

    return { succeeded, failed };
  }
}
