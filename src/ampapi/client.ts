// Hardened, rate-limited Apple Music AMP API & WebPlayback client
// (aligned with amcore-hiro-go/ampapi).

import { sha256 } from "../crypto/sha256.js";
import { RequestGate, type RequestPriority } from "../net/gate.js";
import { assertAllowedCredentialURL, fetchDirectWithFallback, header, type HttpClient, type RouteTraceEntry } from "../net/http.js";
import { fromB64, fromUtf8, toB64, toHex, utf8 } from "../util/bytes.js";
import { CoreError } from "../util/errors.js";
import { formatArtworkUrl, storefrontCountryCode, type AppleMusicUrlType } from "./url.js";

export const DEFAULT_API_BASE = "https://amp-api.music.apple.com";
export const DEFAULT_EDGE_API_BASE = "https://amp-api-edge.music.apple.com";
export const DEFAULT_WEB_PLAYER_BASE = "https://music.apple.com";
export const DEFAULT_WEB_PLAYBACK_URL = "https://play.music.apple.com/WebObjects/MZPlay.woa/wa/webPlayback";
export const DEFAULT_WEB_PLAYBACK_LICENSE_URL =
  "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/acquireWebPlaybackLicense";
export const KEY_SYSTEM_FAIRPLAY = "com.apple.fps";
export const KEY_SYSTEM_WIDEVINE = "com.widevine.alpha";
export const KEY_SYSTEM_PLAYREADY = "com.microsoft.playready";
export const DEFAULT_LYRICS_SCRIPT = "en-Latn";

const DEFAULT_WEB_UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15";
const INDEX_JS_RE = /\/assets\/index[~-][^"'\s]+\.js/;
const JWT_RE = /eyJ[A-Za-z0-9_\-=]{10,}\.[A-Za-z0-9_\-=]+\.[A-Za-z0-9_\-=]+/g;
const WEB_PLAY_KID_PREFIX = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiIsImtpZCI6IldlYlBsYXlLaWQifQ.";

export type DeveloperTokenProvider = (
  forceRefresh: boolean,
  signal?: AbortSignal,
) => Promise<{ token: string; expiresAtMs?: number } | null>;

export type MediaUserTokenRefreshFn = (
  rejectedToken: string,
  signal?: AbortSignal,
) => Promise<string | null>;

export interface AmpApiConfig {
  http: HttpClient;
  language?: string;
  tokenTtlMs?: number;
  gate?: RequestGate;
  developerTokenProvider?: DeveloperTokenProvider;
  onMediaUserTokenRejected?: MediaUserTokenRefreshFn;
  apiBase?: string;
  /** Optional Apple Music Edge API base with automatic primary fallback on GET (Go #43/#49). Set `""` to disable. */
  edgeApiBase?: string;
  webPlayerBase?: string;
  webPlaybackUrl?: string;
  webPlaybackLicenseUrl?: string;
  allowedHosts?: string[];
  allowInsecureHttp?: boolean;
}

export interface WebPlaybackResult {
  adamId: string;
  m3u8: string;
  hlsPlaylistUrl?: string;
  keyServerUrl?: string;
  keyCertUrl?: string;
}

export interface WebPlaybackLicenseResult {
  license: Uint8Array;
  licenseBase64: string;
  renewAfter: number;
}

export interface ArtworkColors {
  bgColor?: string;
  textColor1?: string;
  textColor2?: string;
  textColor3?: string;
  textColor4?: string;
}

export interface ArtistCredit {
  id: string;
  name: string;
}

export interface CatalogSong {
  id: string;
  name: string;
  artistName: string;
  /** Structured per-track artist names from `relationships.artists.data` (AMDL multi-artist tags). */
  artists?: string[];
  /** Ordered artist identities (id + name) from `relationships.artists.data` (Go #42). */
  artistCredits?: ArtistCredit[];
  albumName: string;
  composerName?: string;
  genreNames: string[];
  releaseDate?: string;
  /** Album-level release date (`relationships.albums[0].attributes.releaseDate`), preferred for `©day` in AMDL. */
  albumRelease?: string;
  trackNumber?: number;
  discNumber?: number;
  trackCount?: number;
  discCount?: number;
  durationInMillis?: number;
  isrc?: string;
  contentRating?: string;
  hasLyrics: boolean;
  appleDigitalMaster: boolean;
  artworkUrl?: string;
  albumArtworkUrl?: string;
  artworkColors?: ArtworkColors;
  enhancedHls?: string;
  previewUrl?: string;
  albumId?: string;
  albumArtist?: string;
  /** Structured album artist names (empty for compilations so multi-artist lists don't leak onto "Various Artists"). */
  albumArtists?: string[];
  /** Ordered album artist identities (id + name, Go #42). */
  albumArtistCredits?: ArtistCredit[];
  artistId?: string;
  copyright?: string;
  recordLabel?: string;
  upc?: string;
  isCompilation?: boolean;
  hiResLossless: boolean;
  audioTraits: string[];
  url?: string;
  /** Resource kind ("songs" or "music-videos"). */
  kind?: "songs" | "music-videos";
}

export interface CatalogCollection {
  id: string;
  type: AppleMusicUrlType;
  name: string;
  artist?: string;
  artists?: string[];
  artistCredits?: ArtistCredit[];
  artworkUrl?: string;
  artworkColors?: ArtworkColors;
  artistId?: string;
  releaseDate?: string;
  genreNames: string[];
  contentRating?: string;
  appleDigitalMaster: boolean;
  copyright?: string;
  recordLabel?: string;
  upc?: string;
  isCompilation?: boolean;
  url?: string;
  trackCount: number;
  audioTraits: string[];
  isSingle: boolean;
  tracks: CatalogSong[];
}

export interface CatalogArtist {
  id: string;
  name: string;
  url?: string;
  genreNames: string[];
  artworkUrl?: string;
  artworkColors?: ArtworkColors;
}

export interface CatalogStation {
  id: string;
  name: string;
  artworkUrl?: string;
  artworkColors?: ArtworkColors;
  format?: string;
  isLive: boolean;
  playParams?: Record<string, unknown>;
}

export interface MotionArtwork {
  square?: string;
  tall?: string;
  squareColors?: ArtworkColors;
  tallColors?: ArtworkColors;
}

export interface LyricsFetchOptions {
  language?: string;
  script?: string;
  signal?: AbortSignal;
}

export class PlaybackApiError extends CoreError {
  readonly endpoint: string;
  readonly customerMessage: string;

  constructor(endpoint: string, failureType: string, customerMessage = "") {
    const code =
      failureType === "2002"
        ? "sessionExpired"
        : failureType === "3076" || failureType === "3077"
          ? "regionUnavailable"
          : "unavailable";
    super(
      code,
      `ampapi.${endpoint}`,
      `Apple Music ${endpoint} rejected request (failureType ${failureType}${customerMessage ? `: ${customerMessage}` : ""})`,
      { failureType, retryable: false },
    );
    this.name = "PlaybackApiError";
    this.endpoint = endpoint;
    this.customerMessage = customerMessage;
  }

  get userTokenRejected(): boolean {
    return this.failureType === "2002";
  }

  get unavailableInRegion(): boolean {
    return this.failureType === "3076" || this.failureType === "3077";
  }
}

export function parseJwtExpiryMs(jwt: string): number | undefined {
  const parts = jwt.split(".");
  if (parts.length < 2) return undefined;
  try {
    const claims = JSON.parse(fromUtf8(fromB64(parts[1]!))) as { exp?: unknown };
    if (typeof claims.exp === "number" && Number.isFinite(claims.exp) && claims.exp > 0) {
      return Math.trunc(claims.exp * 1000);
    }
  } catch {
    // ignore malformed JWT
  }
  return undefined;
}

function jwtHasWebPlayKid(jwt: string): boolean {
  if (jwt.startsWith(WEB_PLAY_KID_PREFIX)) return true;
  const parts = jwt.split(".");
  if (parts.length < 2) return false;
  try {
    const hdr = JSON.parse(fromUtf8(fromB64(parts[0]!))) as { kid?: unknown };
    return hdr.kid === "WebPlayKid";
  } catch {
    return false;
  }
}

export function extractWebPlayerJwt(jsBody: string): string {
  const matches = jsBody.match(JWT_RE);
  if (!matches || matches.length === 0) return "";
  for (const cand of matches) {
    if (jwtHasWebPlayKid(cand)) return cand;
  }
  return matches[0]!;
}

function asObj(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
}

function asStr(v: unknown): string {
  return typeof v === "string" ? v : "";
}

function asNum(v: unknown): number | undefined {
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

function asStrArray(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

function parseArtwork(v: unknown): { url?: string; colors?: ArtworkColors } {
  const a = asObj(v);
  if (!a) return {};
  return {
    url: asStr(a.url) || undefined,
    colors: {
      bgColor: asStr(a.bgColor) || undefined,
      textColor1: asStr(a.textColor1) || undefined,
      textColor2: asStr(a.textColor2) || undefined,
      textColor3: asStr(a.textColor3) || undefined,
      textColor4: asStr(a.textColor4) || undefined,
    },
  };
}

function extractArtistCredits(data: unknown[]): ArtistCredit[] {
  const credits: ArtistCredit[] = [];
  for (const item of data) {
    const obj = asObj(item);
    const id = asStr(obj?.id).trim();
    const name = asStr(asObj(obj?.attributes)?.name).trim();
    if (name) credits.push({ id, name });
  }
  return credits;
}

function extractArtistNames(data: unknown[]): string[] {
  return extractArtistCredits(data).map((c) => c.name);
}

/** Derives per-disc track totals from an album's track list (aligned with AMDL `discTrackTotals`). */
export function discTrackTotals(tracks: readonly CatalogSong[]): Map<number, number> {
  const totals = new Map<number, number>();
  const counts = new Map<number, number>();
  for (const track of tracks) {
    const disc = Math.max(1, track.discNumber ?? 1);
    counts.set(disc, (counts.get(disc) ?? 0) + 1);
    const tn = track.trackNumber ?? 0;
    totals.set(disc, Math.max(totals.get(disc) ?? 0, tn));
  }
  for (const [disc, count] of counts) {
    totals.set(disc, Math.max(totals.get(disc) ?? 0, count));
  }
  return totals;
}

/** Returns the highest disc number present in `tracks`, or `1` when none carries one. */
export function maxDisc(tracks: readonly CatalogSong[]): number {
  let highest = 1;
  for (const track of tracks) {
    if ((track.discNumber ?? 0) > highest) highest = track.discNumber!;
  }
  return highest;
}

/** Reports the track total of the disc holding `discNumber` (aligned with AMDL `DiscTrackCount`). */
export function discTrackCount(tracks: readonly CatalogSong[], discNumber?: number): number {
  const totals = discTrackTotals(tracks);
  if (maxDisc(tracks) <= 1) {
    return Math.max(totals.get(1) ?? 0, tracks.length);
  }
  const disc = Math.max(1, discNumber ?? 1);
  return totals.get(disc) ?? tracks.length;
}

/**
 * Enriches a song with album-level fields from its full album collection
 * (aligned with AMDL `applemusic.EnrichWithAlbum`).
 */
export function enrichSongWithAlbum(song: CatalogSong, album: CatalogCollection): CatalogSong {
  const enriched: CatalogSong = {
    ...song,
    albumId: song.albumId || album.id || undefined,
    albumName: song.albumName || album.name,
    albumArtworkUrl: album.artworkUrl || song.albumArtworkUrl,
    albumArtist: album.artist || song.albumArtist,
    albumArtists: album.isCompilation ? undefined : album.artists ?? song.albumArtists,
    albumRelease: album.releaseDate || song.albumRelease,
    copyright: album.copyright || song.copyright,
    recordLabel: album.recordLabel || song.recordLabel,
    upc: album.upc || song.upc,
    isCompilation: album.isCompilation ?? song.isCompilation,
  };
  for (const track of album.tracks) {
    if (track.id === song.id) {
      if (track.trackCount && track.trackCount > 0) enriched.trackCount = track.trackCount;
      if (track.discCount && track.discCount > 0) enriched.discCount = track.discCount;
      break;
    }
  }
  if (!enriched.trackCount && album.tracks.length > 0) {
    enriched.trackCount = discTrackCount(album.tracks, enriched.discNumber);
  }
  if (!enriched.discCount && album.tracks.length > 0) {
    enriched.discCount = maxDisc(album.tracks);
  }
  return enriched;
}

export function normalizeSong(raw: unknown): CatalogSong | null {
  const obj = asObj(raw);
  if (!obj) return null;
  const id = asStr(obj.id);
  const attrs = asObj(obj.attributes);
  if (!id || !attrs) return null;
  const art = parseArtwork(attrs.artwork);
  const traits = asStrArray(attrs.audioTraits);
  const rels = asObj(obj.relationships);
  const albumsData = Array.isArray(asObj(rels?.albums)?.data) ? (asObj(rels?.albums)?.data as unknown[]) : [];
  const firstAlbum = asObj(albumsData[0]);
  const firstAlbumAttrs = asObj(firstAlbum?.attributes);
  const firstAlbumRels = asObj(firstAlbum?.relationships);
  const firstAlbumArtistsData = Array.isArray(asObj(firstAlbumRels?.artists)?.data)
    ? (asObj(firstAlbumRels?.artists)?.data as unknown[])
    : [];
  const isCompilation = firstAlbumAttrs?.isCompilation === true;
  const albumArtistCredits = !isCompilation ? extractArtistCredits(firstAlbumArtistsData) : [];
  const albumArtists = albumArtistCredits.map((c) => c.name);
  const firstAlbumArt = parseArtwork(firstAlbumAttrs?.artwork);
  const artistsData = Array.isArray(asObj(rels?.artists)?.data) ? (asObj(rels?.artists)?.data as unknown[]) : [];
  const firstArtist = asObj(artistsData[0]);
  const artistCredits = extractArtistCredits(artistsData);
  const artists = artistCredits.map((c) => c.name);
  const previews = Array.isArray(attrs.previews) ? (attrs.previews as unknown[]) : [];
  const previewUrl = asStr(asObj(previews[0])?.url) || undefined;

  return {
    id,
    name: asStr(attrs.name),
    artistName: asStr(attrs.artistName),
    artists: artists.length > 0 ? artists : undefined,
    artistCredits: artistCredits.length > 0 ? artistCredits : undefined,
    albumName: asStr(attrs.albumName) || asStr(firstAlbumAttrs?.name),
    composerName: asStr(attrs.composerName) || undefined,
    genreNames: asStrArray(attrs.genreNames),
    releaseDate: asStr(attrs.releaseDate) || undefined,
    albumRelease: asStr(firstAlbumAttrs?.releaseDate) || undefined,
    trackNumber: asNum(attrs.trackNumber),
    discNumber: asNum(attrs.discNumber),
    trackCount: asNum(firstAlbumAttrs?.trackCount),
    durationInMillis: asNum(attrs.durationInMillis),
    isrc: asStr(attrs.isrc) || undefined,
    contentRating: asStr(attrs.contentRating) || undefined,
    hasLyrics: attrs.hasLyrics === true || attrs.hasTimeSyncedLyrics === true,
    appleDigitalMaster: attrs.isAppleDigitalMaster === true,
    artworkUrl: art.url,
    albumArtworkUrl: firstAlbumArt.url,
    artworkColors: art.colors,
    enhancedHls: asStr(asObj(attrs.extendedAssetUrls)?.enhancedHls) || undefined,
    previewUrl,
    albumId: asStr(firstAlbum?.id) || undefined,
    albumArtist: asStr(firstAlbumAttrs?.artistName) || undefined,
    albumArtists: albumArtists.length > 0 ? albumArtists : undefined,
    albumArtistCredits: albumArtistCredits.length > 0 ? albumArtistCredits : undefined,
    artistId: asStr(firstArtist?.id) || undefined,
    copyright: asStr(firstAlbumAttrs?.copyright) || undefined,
    recordLabel: asStr(firstAlbumAttrs?.recordLabel) || undefined,
    upc: asStr(firstAlbumAttrs?.upc) || undefined,
    isCompilation: firstAlbumAttrs ? isCompilation : undefined,
    hiResLossless: traits.includes("hi-res-lossless"),
    audioTraits: traits,
    url: asStr(attrs.url) || undefined,
    kind: asStr(obj.type) === "music-videos" ? "music-videos" : "songs",
  };
}

/** Bounded in-memory LRU cache for cover artwork bytes with max/original fallback (Hiro 697784e). */
export class ArtworkCache {
  private readonly maxEntries: number;
  private readonly cache = new Map<string, { data: Uint8Array; mime: string }>();

  constructor(maxEntries = 128) {
    this.maxEntries = Math.max(1, maxEntries);
  }

  get size(): number {
    return this.cache.size;
  }

  clear(): void {
    this.cache.clear();
  }

  async fetch(
    template: string,
    opts: {
      http: HttpClient;
      directHttp?: HttpClient;
      size?: number | "max";
      variant?: "" | "max" | "original";
      fallbackSize?: number;
      signal?: AbortSignal;
      onTrace?: (entry: RouteTraceEntry) => void;
    },
  ): Promise<{ data: Uint8Array; mime: string } | undefined> {
    if (!template.trim()) return undefined;
    const primaryUrl = formatArtworkUrl(template, { size: opts.size ?? 5000, variant: opts.variant });
    const cacheKey = primaryUrl;
    const existing = this.cache.get(cacheKey);
    if (existing) {
      // refresh LRU position
      this.cache.delete(cacheKey);
      this.cache.set(cacheKey, existing);
      return existing;
    }

    const candidates: string[] = [];
    if (primaryUrl) candidates.push(primaryUrl);
    const fbUrl = formatArtworkUrl(template, { size: opts.fallbackSize ?? 1200 });
    if (fbUrl && !candidates.includes(fbUrl)) candidates.push(fbUrl);

    for (const url of candidates) {
      try {
        const resp = await fetchDirectWithFallback({
          label: "cover.jpg",
          url,
          directHttp: opts.directHttp,
          fallbackHttp: opts.http,
          fallbackHeaders: { Accept: "image/*" },
          signal: opts.signal,
          onTrace: opts.onTrace,
        });
        if (resp.body.byteLength === 0) continue;
        const rawMime = header(resp, "content-type").split(";")[0]?.trim().toLowerCase() ?? "";
        const isPng =
          resp.body.byteLength >= 4 &&
          resp.body[0] === 0x89 &&
          resp.body[1] === 0x50 &&
          resp.body[2] === 0x4e &&
          resp.body[3] === 0x47;
        const mime = rawMime || (isPng ? "image/png" : "image/jpeg");
        const entry = { data: resp.body, mime };
        this.cache.set(cacheKey, entry);
        if (this.cache.size > this.maxEntries) {
          const oldest = this.cache.keys().next().value;
          if (oldest !== undefined) this.cache.delete(oldest);
        }
        return entry;
      } catch {
        // try next fallback size
      }
    }
    return undefined;
  }
}

export class AmpApiClient {
  readonly http: HttpClient;
  readonly language: string;
  readonly gate: RequestGate;
  readonly apiBase: string;
  readonly edgeApiBase: string;
  readonly webPlayerBase: string;
  readonly webPlaybackUrl: string;
  readonly webPlaybackLicenseUrl: string;
  private readonly allowedHosts: string[];
  private readonly allowInsecureHttp: boolean;
  private readonly tokenTtlMs: number;
  private readonly devTokenProvider?: DeveloperTokenProvider;
  private readonly onMediaUserTokenRejected?: MediaUserTokenRefreshFn;

  private devToken = "";
  private devTokenUntilMs = 0;
  private devTokenFlight: Promise<string> | null = null;
  private readonly storefrontCache = new Map<string, string>();

  constructor(cfg: AmpApiConfig) {
    this.http = cfg.http;
    this.language = cfg.language?.trim() || "en-US";
    this.tokenTtlMs = cfg.tokenTtlMs && cfg.tokenTtlMs > 0 ? cfg.tokenTtlMs : 12 * 3600 * 1000;
    this.gate = cfg.gate ?? new RequestGate({ maxConcurrent: 4, requestsPerSecond: 8, burst: 8 });
    this.apiBase = (cfg.apiBase || DEFAULT_API_BASE).replace(/\/+$/, "");
    this.edgeApiBase =
      cfg.edgeApiBase !== undefined
        ? cfg.edgeApiBase.replace(/\/+$/, "")
        : this.apiBase === DEFAULT_API_BASE
          ? DEFAULT_EDGE_API_BASE
          : "";
    this.webPlayerBase = (cfg.webPlayerBase || DEFAULT_WEB_PLAYER_BASE).replace(/\/+$/, "");
    this.webPlaybackUrl = cfg.webPlaybackUrl || DEFAULT_WEB_PLAYBACK_URL;
    this.webPlaybackLicenseUrl = cfg.webPlaybackLicenseUrl || DEFAULT_WEB_PLAYBACK_LICENSE_URL;
    this.devTokenProvider = cfg.developerTokenProvider;
    this.onMediaUserTokenRejected = cfg.onMediaUserTokenRejected;
    this.allowInsecureHttp = cfg.allowInsecureHttp ?? false;

    const hosts = new Set<string>([".apple.com", ".itunes.apple.com", ".mzstatic.com"]);
    for (const h of cfg.allowedHosts ?? []) {
      const clean = h.trim().toLowerCase();
      if (clean) hosts.add(clean);
    }
    for (const raw of [this.apiBase, this.edgeApiBase, this.webPlaybackUrl, this.webPlaybackLicenseUrl]) {
      if (!raw) continue;
      try {
        hosts.add(new URL(raw).hostname.toLowerCase());
      } catch {
        // ignore
      }
    }
    this.allowedHosts = [...hosts];
  }

  private async scrapeWebDeveloperToken(signal?: AbortSignal): Promise<{ token: string; untilMs: number }> {
    const htmlResp = await this.http.do({
      method: "GET",
      url: `${this.webPlayerBase}/us/browse`,
      headers: { "User-Agent": DEFAULT_WEB_UA, Accept: "text/html" },
      signal,
    });
    if (htmlResp.status !== 200) {
      throw new Error(`ampapi: web player page HTTP ${htmlResp.status}`);
    }
    const html = fromUtf8(htmlResp.body);
    const jsMatch = INDEX_JS_RE.exec(html);
    if (!jsMatch) throw new Error("ampapi: could not find web player index JS bundle");
    const jsUrl = new URL(jsMatch[0], this.webPlayerBase).toString();
    const jsResp = await this.http.do({
      method: "GET",
      url: jsUrl,
      headers: { "User-Agent": DEFAULT_WEB_UA, Accept: "*/*" },
      signal,
    });
    if (jsResp.status !== 200) throw new Error(`ampapi: web player JS HTTP ${jsResp.status}`);
    const token = extractWebPlayerJwt(fromUtf8(jsResp.body));
    if (!token) throw new Error("ampapi: no developer JWT found in web player bundle");
    const exp = parseJwtExpiryMs(token);
    const maxUntil = Date.now() + this.tokenTtlMs;
    const untilMs = exp ? Math.min(exp - 300_000, maxUntil) : maxUntil;
    return { token, untilMs };
  }

  async refreshDeveloperToken(signal?: AbortSignal): Promise<string> {
    return this.getDeveloperToken(true, signal);
  }

  async getDeveloperToken(forceRefresh = false, signal?: AbortSignal): Promise<string> {
    if (!forceRefresh && this.devToken && Date.now() < this.devTokenUntilMs) {
      return this.devToken;
    }
    if (this.devTokenFlight) return this.devTokenFlight;
    this.devTokenFlight = (async () => {
      try {
        if (this.devTokenProvider) {
          const supplied = await this.devTokenProvider(forceRefresh, signal);
          if (supplied && supplied.token.trim()) {
            const tok = supplied.token.trim();
            const exp = supplied.expiresAtMs ?? parseJwtExpiryMs(tok);
            this.devToken = tok;
            this.devTokenUntilMs = exp ? Math.min(exp - 300_000, Date.now() + this.tokenTtlMs) : Date.now() + this.tokenTtlMs;
            return tok;
          }
        }
        const scraped = await this.scrapeWebDeveloperToken(signal);
        this.devToken = scraped.token;
        this.devTokenUntilMs = scraped.untilMs;
        return scraped.token;
      } finally {
        this.devTokenFlight = null;
      }
    })();
    return this.devTokenFlight;
  }

  /**
   * Executes an authenticated AMP API or play.* request with single-flight JWT,
   * RequestGate rate limiting, 429 cooldown retry, and 401/403 token refresh retry.
   */
  async requestJson<T = Record<string, unknown>>(opts: {
    method?: string;
    pathOrUrl: string;
    query?: Record<string, string | undefined>;
    mediaUserToken?: string;
    userTokenHeader?: string;
    body?: unknown;
    priority?: RequestPriority;
    signal?: AbortSignal;
  }): Promise<T> {
    const isRelative = !opts.pathOrUrl.startsWith("http://") && !opts.pathOrUrl.startsWith("https://");
    const method = (opts.method ?? "GET").toUpperCase();
    const useEdge = Boolean(isRelative && method === "GET" && this.edgeApiBase && this.edgeApiBase !== this.apiBase);
    const buildUrl = (base: string): string => {
      const raw = isRelative
        ? `${base}${opts.pathOrUrl.startsWith("/") ? "" : "/"}${opts.pathOrUrl}`
        : opts.pathOrUrl;
      const u = new URL(raw);
      if (opts.query) {
        for (const [k, v] of Object.entries(opts.query)) {
          if (v !== undefined && v !== "") u.searchParams.set(k, v);
        }
      }
      const built = u.toString();
      assertAllowedCredentialURL(built, this.allowedHosts, this.allowInsecureHttp);
      return built;
    };
    const primaryUrl = buildUrl(this.apiBase);
    const u = new URL(primaryUrl);
    const edgeUrl = useEdge ? buildUrl(this.edgeApiBase) : "";

    const userHdrName = opts.userTokenHeader ?? "Media-User-Token";
    let mut = opts.mediaUserToken?.trim() ?? "";
    const payload = opts.body !== undefined ? utf8(JSON.stringify(opts.body)) : undefined;

    for (let attempt = 0; attempt < 3; attempt++) {
      const devToken = await this.getDeveloperToken(attempt > 0, opts.signal);
      const headers: Record<string, string> = {
        Authorization: `Bearer ${devToken}`,
        Origin: this.webPlayerBase,
        Referer: `${this.webPlayerBase}/`,
        Accept: "application/json",
        "Accept-Language": this.language,
        "User-Agent": DEFAULT_WEB_UA,
      };
      if (mut) headers[userHdrName] = mut;
      if (payload) headers["Content-Type"] = "application/json";

      const doReq = async () => {
        if (edgeUrl) {
          try {
            const edgeResp = await this.http.do({ method, url: edgeUrl, headers, body: payload, signal: opts.signal });
            if (edgeResp.status < 500 && edgeResp.status !== 404) return edgeResp;
          } catch {
            // Fall back to primary API base on edge transport errors (Go #43/#49).
          }
        }
        return this.http.do({ method, url: primaryUrl, headers, body: payload, signal: opts.signal });
      };

      const resp = await this.gate.run(doReq, { priority: opts.priority ?? "data", signal: opts.signal });

      if (resp.status === 429 && attempt < 2) {
        const retryMs = RequestGate.parseRetryAfterMs(header(resp, "retry-after"));
        this.gate.noteRateLimit(retryMs);
        continue;
      }

      if ((resp.status === 401 || resp.status === 403) && attempt === 0) {
        if (this.devToken === devToken) {
          this.devToken = "";
          this.devTokenUntilMs = 0;
        }
        if (mut && this.onMediaUserTokenRejected) {
          const refreshed = await this.onMediaUserTokenRejected(mut, opts.signal);
          if (refreshed && refreshed.trim()) mut = refreshed.trim();
        }
        continue;
      }

      if (resp.status < 200 || resp.status >= 300) {
        throw new CoreError(
          resp.status === 401 || resp.status === 403
            ? "sessionExpired"
            : resp.status === 429
              ? "rateLimited"
              : "unavailable",
          `ampapi.${method}`,
          `ampapi HTTP ${resp.status} for ${u.pathname}`,
          { status: resp.status, retryable: resp.status === 429 || resp.status >= 500 },
        );
      }

      if (resp.body.byteLength === 0) return {} as T;
      return JSON.parse(fromUtf8(resp.body)) as T;
    }

    throw new CoreError("rateLimited", "ampapi", `ampapi exhausted retries for ${u.pathname}`, { retryable: true });
  }

  async getAccountStorefront(mediaUserToken: string, signal?: AbortSignal): Promise<string> {
    const key = toHex(sha256(utf8(mediaUserToken.trim())));
    const cached = this.storefrontCache.get(key);
    if (cached) return cached;
    const doc = await this.requestJson<{ data?: Array<{ id?: string }> }>({
      pathOrUrl: "/v1/me/storefront",
      mediaUserToken,
      signal,
    });
    const sf = doc.data?.[0]?.id?.trim().toLowerCase() ?? "";
    if (!sf) throw new Error("ampapi: /v1/me/storefront returned no storefront");
    this.storefrontCache.set(key, sf);
    return sf;
  }

  async getSong(
    storefront: string,
    id: string,
    opts?: { mediaUserToken?: string; signal?: AbortSignal },
  ): Promise<CatalogSong> {
    const doc = await this.requestJson<{ data?: unknown[] }>({
      pathOrUrl: `/v1/catalog/${encodeURIComponent(storefront)}/songs/${encodeURIComponent(id)}`,
      query: {
        l: this.language,
        include: "albums,artists",
        extend: "extendedAssetUrls",
      },
      mediaUserToken: opts?.mediaUserToken,
      signal: opts?.signal,
    });
    const song = normalizeSong(doc.data?.[0]);
    if (!song) throw new CoreError("unavailable", "ampapi.getSong", `song ${id} not found`);
    return song;
  }

  async getSongs(
    storefront: string,
    ids: string[],
    opts?: { mediaUserToken?: string; signal?: AbortSignal },
  ): Promise<CatalogSong[]> {
    const out: CatalogSong[] = [];
    for (let i = 0; i < ids.length; i += 300) {
      const batch = ids.slice(i, i + 300);
      const doc = await this.requestJson<{ data?: unknown[] }>({
        pathOrUrl: `/v1/catalog/${encodeURIComponent(storefront)}/songs`,
        query: {
          ids: batch.join(","),
          l: this.language,
          include: "albums,artists",
          extend: "extendedAssetUrls",
        },
        mediaUserToken: opts?.mediaUserToken,
        signal: opts?.signal,
      });
      for (const item of doc.data ?? []) {
        const s = normalizeSong(item);
        if (s) out.push(s);
      }
    }
    return out;
  }

  private nextTrackPageUrl(nextPath: string): string {
    const raw =
      nextPath.startsWith("http://") || nextPath.startsWith("https://")
        ? nextPath
        : `${this.apiBase}${nextPath.startsWith("/") ? "" : "/"}${nextPath}`;
    const u = new URL(raw);
    const ensureCsvToken = (key: string, token: string) => {
      const existing = u.searchParams.get(key)?.trim() ?? "";
      if (!existing) {
        u.searchParams.set(key, token);
        return;
      }
      const parts = existing.split(",").map((s) => s.trim()).filter(Boolean);
      if (!parts.includes(token)) {
        u.searchParams.set(key, `${existing},${token}`);
      }
    };
    ensureCsvToken("include", "artists");
    ensureCsvToken("extend", "extendedAssetUrls");
    if (!u.searchParams.has("l") && this.language) {
      u.searchParams.set("l", this.language);
    }
    return u.toString();
  }

  async getAlbum(
    storefront: string,
    id: string,
    opts?: { mediaUserToken?: string; signal?: AbortSignal },
  ): Promise<CatalogCollection> {
    const doc = await this.requestJson<{ data?: unknown[] }>({
      pathOrUrl: `/v1/catalog/${encodeURIComponent(storefront)}/albums/${encodeURIComponent(id)}`,
      query: {
        l: this.language,
        include: "tracks,artists",
        "include[songs]": "artists",
        "extend[songs]": "extendedAssetUrls",
      },
      mediaUserToken: opts?.mediaUserToken,
      signal: opts?.signal,
    });
    const obj = asObj(doc.data?.[0]);
    const attrs = asObj(obj?.attributes);
    if (!obj || !attrs) throw new CoreError("unavailable", "ampapi.getAlbum", `album ${id} not found`);
    const art = parseArtwork(attrs.artwork);
    const rels = asObj(obj.relationships);
    const tracksRel = asObj(rels?.tracks);
    const rawTracks: unknown[] = Array.isArray(tracksRel?.data) ? [...(tracksRel.data as unknown[])] : [];
    let nextPath = asStr(tracksRel?.next);
    while (nextPath) {
      const page = await this.requestJson<{ data?: unknown[]; next?: string }>({
        pathOrUrl: this.nextTrackPageUrl(nextPath),
        mediaUserToken: opts?.mediaUserToken,
        signal: opts?.signal,
      });
      if (Array.isArray(page.data)) rawTracks.push(...page.data);
      nextPath = asStr(page.next);
    }

    const albumId = asStr(obj.id);
    const albumName = asStr(attrs.name);
    const albumArtist = asStr(attrs.artistName) || undefined;
    const isCompilation = attrs.isCompilation === true;
    const albumArtistsData = Array.isArray(asObj(rels?.artists)?.data) ? (asObj(rels?.artists)?.data as unknown[]) : [];
    const albumArtistCredits = !isCompilation ? extractArtistCredits(albumArtistsData) : [];
    const albumArtists = albumArtistCredits.map((c) => c.name);
    const albumArtistId = asStr(asObj(albumArtistsData[0])?.id) || undefined;
    const albumRelease = asStr(attrs.releaseDate) || undefined;
    const copyright = asStr(attrs.copyright) || undefined;
    const recordLabel = asStr(attrs.recordLabel) || undefined;
    const upc = asStr(attrs.upc) || undefined;
    const albumTrackCount = asNum(attrs.trackCount);

    const tracks = rawTracks
      .map(normalizeSong)
      .filter((s): s is CatalogSong => s !== null)
      .map((s) => ({
        ...s,
        albumId: albumId || s.albumId,
        albumName: s.albumName || albumName,
        albumArtist: albumArtist || s.albumArtist,
        albumArtists: albumArtists.length > 0 ? albumArtists : undefined,
        albumArtworkUrl: art.url || s.albumArtworkUrl,
        albumRelease: albumRelease || s.albumRelease,
        copyright: copyright || s.copyright,
        recordLabel: recordLabel || s.recordLabel,
        upc: upc || s.upc,
        isCompilation,
        trackCount: albumTrackCount ?? s.trackCount,
      }));

    // Propagate discCount & per-disc trackCount on multi-disc releases (matching AMDL buildAlbumCollection).
    let highestDisc = 0;
    for (const t of tracks) {
      if ((t.discNumber ?? 0) > highestDisc) highestDisc = t.discNumber!;
    }
    if (highestDisc > 0) {
      for (const t of tracks) t.discCount = highestDisc;
    }
    if (highestDisc > 1) {
      const perDisc = discTrackTotals(tracks);
      for (const t of tracks) {
        const d = Math.max(1, t.discNumber ?? 1);
        const total = perDisc.get(d);
        if (total && total > 0) t.trackCount = total;
      }
    }

    return {
      id: albumId,
      type: "album",
      name: albumName,
      artist: albumArtist,
      artists: albumArtists.length > 0 ? albumArtists : undefined,
      artistCredits: albumArtistCredits.length > 0 ? albumArtistCredits : undefined,
      artworkUrl: art.url,
      artworkColors: art.colors,
      artistId: albumArtistId,
      releaseDate: albumRelease,
      genreNames: asStrArray(attrs.genreNames),
      contentRating: asStr(attrs.contentRating) || undefined,
      appleDigitalMaster: attrs.isAppleDigitalMaster === true || attrs.isMasteredForItunes === true,
      copyright,
      recordLabel,
      upc,
      isCompilation,
      url: asStr(attrs.url) || undefined,
      trackCount: albumTrackCount ?? tracks.length,
      audioTraits: asStrArray(attrs.audioTraits),
      isSingle: attrs.isSingle === true,
      tracks,
    };
  }

  async getPlaylist(
    storefront: string,
    id: string,
    opts?: { mediaUserToken?: string; signal?: AbortSignal },
  ): Promise<CatalogCollection> {
    const doc = await this.requestJson<{ data?: unknown[] }>({
      pathOrUrl: `/v1/catalog/${encodeURIComponent(storefront)}/playlists/${encodeURIComponent(id)}`,
      query: {
        l: this.language,
        include: "tracks",
        "include[songs]": "artists",
        "extend[songs]": "extendedAssetUrls",
      },
      mediaUserToken: opts?.mediaUserToken,
      signal: opts?.signal,
    });
    const obj = asObj(doc.data?.[0]);
    const attrs = asObj(obj?.attributes);
    if (!obj || !attrs) throw new CoreError("unavailable", "ampapi.getPlaylist", `playlist ${id} not found`);
    const art = parseArtwork(attrs.artwork);
    const rels = asObj(obj.relationships);
    const tracksRel = asObj(rels?.tracks);
    const tracks: CatalogSong[] = [];
    const pushRaw = (items: unknown[]) => {
      for (const item of items) {
        const s = normalizeSong(item);
        if (s) tracks.push(s);
      }
    };
    if (Array.isArray(tracksRel?.data)) pushRaw(tracksRel.data);

    let nextPath = asStr(tracksRel?.next);
    while (nextPath) {
      const page = await this.requestJson<{ data?: unknown[]; next?: string }>({
        pathOrUrl: this.nextTrackPageUrl(nextPath),
        mediaUserToken: opts?.mediaUserToken,
        signal: opts?.signal,
      });
      if (Array.isArray(page.data)) pushRaw(page.data);
      nextPath = asStr(page.next);
    }

    return {
      id: asStr(obj.id),
      type: "playlist",
      name: asStr(attrs.name),
      artist: asStr(attrs.curatorName) || undefined,
      artworkUrl: art.url,
      artworkColors: art.colors,
      genreNames: [],
      appleDigitalMaster: false,
      url: asStr(attrs.url) || undefined,
      trackCount: tracks.length,
      audioTraits: [],
      isSingle: false,
      tracks,
    };
  }

  async getArtist(
    storefront: string,
    id: string,
    opts?: { mediaUserToken?: string; signal?: AbortSignal },
  ): Promise<CatalogArtist> {
    const doc = await this.requestJson<{ data?: unknown[] }>({
      pathOrUrl: `/v1/catalog/${encodeURIComponent(storefront)}/artists/${encodeURIComponent(id)}`,
      query: { l: this.language },
      mediaUserToken: opts?.mediaUserToken,
      signal: opts?.signal,
    });
    const obj = asObj(doc.data?.[0]);
    const attrs = asObj(obj?.attributes);
    if (!obj || !attrs) throw new CoreError("unavailable", "ampapi.getArtist", `artist ${id} not found`);
    const art = parseArtwork(attrs.artwork);
    return {
      id: asStr(obj.id),
      name: asStr(attrs.name),
      url: asStr(attrs.url) || undefined,
      genreNames: asStrArray(attrs.genreNames),
      artworkUrl: art.url,
      artworkColors: art.colors,
    };
  }

  /** Lists catalog music videos for an artist (`/v1/catalog/{sf}/artists/{id}/music-videos`, Go #63). */
  async getArtistMusicVideos(
    storefront: string,
    artistId: string,
    opts?: { limit?: number; offset?: number; mediaUserToken?: string; signal?: AbortSignal },
  ): Promise<{ videos: CatalogSong[]; next?: string }> {
    const doc = await this.requestJson<{ data?: unknown[]; next?: string }>({
      pathOrUrl: `/v1/catalog/${encodeURIComponent(storefront)}/artists/${encodeURIComponent(artistId)}/music-videos`,
      query: {
        l: this.language,
        limit: String(opts?.limit ?? 25),
        offset: opts?.offset ? String(opts.offset) : undefined,
        include: "artists,albums",
      },
      mediaUserToken: opts?.mediaUserToken,
      signal: opts?.signal,
    });
    const videos: CatalogSong[] = [];
    for (const item of doc.data ?? []) {
      const s = normalizeSong(item);
      if (s) videos.push({ ...s, kind: "music-videos" });
    }
    return { videos, next: asStr(doc.next) || undefined };
  }

  async getMusicVideo(
    storefront: string,
    id: string,
    opts?: { mediaUserToken?: string; signal?: AbortSignal },
  ): Promise<CatalogSong> {
    const sf = storefrontCountryCode(storefront);
    const doc = await this.requestJson<{ data?: unknown[] }>({
      pathOrUrl: `/v1/catalog/${encodeURIComponent(sf)}/music-videos/${encodeURIComponent(id)}`,
      query: { l: this.language, include: "albums,artists" },
      mediaUserToken: opts?.mediaUserToken,
      signal: opts?.signal,
    });
    const mv = normalizeSong(doc.data?.[0]);
    if (!mv) throw new CoreError("unavailable", "ampapi.getMusicVideo", `music video ${id} not found`);
    return { ...mv, kind: "music-videos" };
  }

  /** Resolves songs matching an ISRC code via `/v1/catalog/{sf}/songs?filter[isrc]=...` (Hiro a46e638). */
  async getSongByIsrc(
    storefront: string,
    isrc: string,
    opts?: { mediaUserToken?: string; signal?: AbortSignal },
  ): Promise<CatalogCollection> {
    const sf = storefrontCountryCode(storefront);
    const code = isrc.trim().toUpperCase();
    const doc = await this.requestJson<{ data?: unknown[] }>({
      pathOrUrl: `/v1/catalog/${encodeURIComponent(sf)}/songs`,
      query: {
        "filter[isrc]": code,
        l: this.language,
        include: "albums,artists",
        extend: "extendedAssetUrls",
      },
      mediaUserToken: opts?.mediaUserToken,
      signal: opts?.signal,
    });
    const seen = new Set<string>();
    const tracks: CatalogSong[] = [];
    for (const item of doc.data ?? []) {
      const s = normalizeSong(item);
      if (s && !seen.has(s.id)) {
        seen.add(s.id);
        tracks.push(s);
      }
    }
    if (tracks.length === 0) {
      throw new CoreError("unavailable", "ampapi.getSongByIsrc", `no catalog result for ISRC ${code}`);
    }
    return {
      id: code,
      type: "isrc",
      name: `ISRC ${code}`,
      genreNames: [],
      appleDigitalMaster: false,
      trackCount: tracks.length,
      audioTraits: [],
      isSingle: false,
      tracks,
    };
  }

  /** Fetches all catalog tracks for an artist via paginated `/artists/{id}/songs` (Hiro a46e638). */
  async getArtistCollection(
    storefront: string,
    id: string,
    opts?: { mediaUserToken?: string; maxPages?: number; signal?: AbortSignal },
  ): Promise<CatalogCollection> {
    const sf = storefrontCountryCode(storefront);
    const maxPages = Math.max(1, opts?.maxPages ?? 50);
    const artist = await this.getArtist(sf, id, opts);
    const seen = new Set<string>();
    const tracks: CatalogSong[] = [];
    let nextPath: string | undefined = `/v1/catalog/${encodeURIComponent(sf)}/artists/${encodeURIComponent(id)}/songs`;
    let query: Record<string, string | undefined> | undefined = {
      l: this.language,
      limit: "100",
      include: "albums,artists",
    };

    for (let page = 0; page < maxPages && nextPath; page++) {
      const doc: { data?: unknown[]; next?: string } = await this.requestJson<{ data?: unknown[]; next?: string }>({
        pathOrUrl: nextPath,
        query,
        mediaUserToken: opts?.mediaUserToken,
        signal: opts?.signal,
      });
      for (const item of doc.data ?? []) {
        const s = normalizeSong(item);
        if (s && !seen.has(s.id)) {
          seen.add(s.id);
          tracks.push(s);
        }
      }
      nextPath = doc.next?.trim() || undefined;
      query = undefined;
    }

    if (tracks.length === 0) {
      throw new CoreError("unavailable", "ampapi.getArtistCollection", `artist ${id} returned no songs`);
    }
    return {
      id: artist.id,
      type: "artist",
      name: artist.name,
      artist: artist.name,
      artistId: artist.id,
      artworkUrl: artist.artworkUrl,
      artworkColors: artist.artworkColors,
      genreNames: artist.genreNames,
      appleDigitalMaster: false,
      url: artist.url,
      trackCount: tracks.length,
      audioTraits: [],
      isSingle: false,
      tracks,
    };
  }

  /** Public unauthenticated iTunes Lookup API fallback for album track listing (Hiro 4a0a053). */
  async getItunesLookupAlbum(
    albumId: string,
    storefront = "us",
    signal?: AbortSignal,
  ): Promise<CatalogCollection> {
    const sf = storefrontCountryCode(storefront);
    const url = `https://itunes.apple.com/lookup?id=${encodeURIComponent(albumId)}&entity=song&country=${encodeURIComponent(sf)}`;
    const resp = await this.http.do({
      method: "GET",
      url,
      headers: { Accept: "application/json" },
      signal,
    });
    if (resp.status !== 200) {
      throw new CoreError("unavailable", "ampapi.itunesLookup", `iTunes lookup HTTP ${resp.status}`);
    }
    const doc = JSON.parse(fromUtf8(resp.body)) as { results?: Array<Record<string, unknown>> };
    const results = Array.isArray(doc.results) ? doc.results : [];
    const collectionRow = results.find((r) => r.wrapperType === "collection");
    const tracks: CatalogSong[] = [];
    for (const r of results) {
      if (r.wrapperType !== "track" || !r.trackId) continue;
      const art = asStr(r.artworkUrl100) || asStr(r.artworkUrl60) || undefined;
      tracks.push({
        id: String(r.trackId),
        name: asStr(r.trackName),
        artistName: asStr(r.artistName),
        albumName: asStr(r.collectionName),
        genreNames: asStr(r.primaryGenreName) ? [asStr(r.primaryGenreName)] : [],
        releaseDate: asStr(r.releaseDate) ? asStr(r.releaseDate).slice(0, 10) : undefined,
        trackNumber: asNum(r.trackNumber),
        trackCount: asNum(r.trackCount),
        discNumber: asNum(r.discNumber),
        discCount: asNum(r.discCount),
        durationInMillis: asNum(r.trackTimeMillis),
        contentRating: asStr(r.trackExplicitness) === "explicit" ? "explicit" : asStr(r.trackExplicitness) === "cleaned" ? "clean" : undefined,
        hasLyrics: false,
        appleDigitalMaster: false,
        artworkUrl: art,
        albumId: r.collectionId ? String(r.collectionId) : albumId,
        albumArtist: asStr(collectionRow?.artistName) || asStr(r.artistName) || undefined,
        artistId: r.artistId ? String(r.artistId) : undefined,
        copyright: asStr(collectionRow?.copyright) || undefined,
        hiResLossless: false,
        audioTraits: [],
        url: asStr(r.trackViewUrl) || undefined,
        kind: asStr(r.kind) === "music-video" ? "music-videos" : "songs",
      });
    }
    if (tracks.length === 0) {
      throw new CoreError("unavailable", "ampapi.itunesLookup", `iTunes lookup returned no tracks for album ${albumId}`);
    }
    return {
      id: albumId,
      type: "album",
      name: asStr(collectionRow?.collectionName) || tracks[0]!.albumName,
      artist: asStr(collectionRow?.artistName) || tracks[0]!.artistName,
      artworkUrl: asStr(collectionRow?.artworkUrl100) || tracks[0]!.artworkUrl,
      releaseDate: asStr(collectionRow?.releaseDate) ? asStr(collectionRow?.releaseDate).slice(0, 10) : undefined,
      genreNames: asStr(collectionRow?.primaryGenreName) ? [asStr(collectionRow?.primaryGenreName)] : [],
      appleDigitalMaster: false,
      trackCount: asNum(collectionRow?.trackCount) ?? tracks.length,
      audioTraits: [],
      isSingle: false,
      tracks,
    };
  }

  /** Fetches album tracks via AMP catalog API, falling back to public iTunes Lookup on failure. */
  async getAlbumWithFallback(
    storefront: string,
    id: string,
    opts?: { mediaUserToken?: string; signal?: AbortSignal },
  ): Promise<CatalogCollection> {
    try {
      return await this.getAlbum(storefrontCountryCode(storefront), id, opts);
    } catch (ampErr) {
      try {
        return await this.getItunesLookupAlbum(id, storefront, opts?.signal);
      } catch {
        throw ampErr;
      }
    }
  }

  /** Fetches queued tracks for a dynamic tracks-based radio station (`/v1/me/stations/next-tracks/{id}`). */
  async getStationNextTracks(
    stationId: string,
    mediaUserToken: string,
    opts?: { limit?: number; signal?: AbortSignal },
  ): Promise<CatalogSong[]> {
    const limit = Math.max(1, Math.min(100, Math.trunc(opts?.limit ?? 10)));
    const collected: CatalogSong[] = [];
    const seen = new Set<string>();
    let emptyRounds = 0;

    while (collected.length < limit) {
      const batch = Math.min(10, limit - collected.length);
      const doc = await this.requestJson<{ data?: unknown[] }>({
        method: "POST",
        pathOrUrl: `/v1/me/stations/next-tracks/${encodeURIComponent(stationId)}`,
        query: { limit: String(batch) },
        mediaUserToken,
        signal: opts?.signal,
      });
      let added = 0;
      for (const item of doc.data ?? []) {
        const s = normalizeSong(item);
        if (s && !seen.has(s.id)) {
          seen.add(s.id);
          collected.push(s);
          added++;
          if (collected.length >= limit) break;
        }
      }
      if (added === 0) {
        emptyRounds++;
        if (emptyRounds >= 2) break;
      } else {
        emptyRounds = 0;
      }
    }
    if (collected.length === 0) {
      throw new CoreError("unavailable", "ampapi.getStationNextTracks", `station ${stationId} returned no playable tracks`);
    }
    return collected;
  }

  async getStation(
    storefront: string,
    id: string,
    opts?: { mediaUserToken?: string; signal?: AbortSignal },
  ): Promise<CatalogStation> {
    const doc = await this.requestJson<{ data?: unknown[] }>({
      pathOrUrl: `/v1/catalog/${encodeURIComponent(storefront)}/stations/${encodeURIComponent(id)}`,
      query: { l: this.language },
      mediaUserToken: opts?.mediaUserToken,
      signal: opts?.signal,
    });
    const obj = asObj(doc.data?.[0]);
    const attrs = asObj(obj?.attributes);
    if (!obj || !attrs) throw new CoreError("unavailable", "ampapi.getStation", `station ${id} not found`);
    const art = parseArtwork(attrs.artwork);
    return {
      id: asStr(obj.id),
      name: asStr(attrs.name),
      artworkUrl: art.url,
      artworkColors: art.colors,
      format: asStr(asObj(attrs.playParams)?.format) || undefined,
      isLive: attrs.isLive === true,
      playParams: asObj(attrs.playParams),
    };
  }

  async getMotionArtwork(
    storefront: string,
    albumId: string,
    opts?: { mediaUserToken?: string; signal?: AbortSignal },
  ): Promise<MotionArtwork> {
    const doc = await this.requestJson<{ data?: unknown[] }>({
      pathOrUrl: `/v1/catalog/${encodeURIComponent(storefront)}/albums/${encodeURIComponent(albumId)}`,
      query: { l: this.language, extend: "editorialVideo" },
      mediaUserToken: opts?.mediaUserToken,
      signal: opts?.signal,
    });
    const attrs = asObj(asObj(doc.data?.[0])?.attributes);
    const ev = asObj(attrs?.editorialVideo);
    const sq = asObj(ev?.motionDetailSquare) ?? asObj(ev?.motionSquareVideo1x1);
    const tall = asObj(ev?.motionDetailTall) ?? asObj(ev?.motionTallVideo3x4);
    return {
      square: asStr(sq?.video) || undefined,
      tall: asStr(tall?.video) || undefined,
      squareColors: parseArtwork(sq?.previewFrame).colors,
      tallColors: parseArtwork(tall?.previewFrame).colors,
    };
  }

  /**
   * Fetches TTML lyrics from `/syllable-lyrics` with automatic fallback to `/lyrics`.
   */
  async getSongLyrics(
    mediaUserToken: string,
    storefront: string,
    songId: string,
    opts?: LyricsFetchOptions,
  ): Promise<string> {
    const lang = opts?.language?.trim() || "en";
    const query: Record<string, string | undefined> = {
      "l[lyrics]": lang,
      extend: "ttmlLocalizations",
      "l[script]": opts?.script?.trim() || undefined,
    };
    const tryEndpoint = async (suffix: string): Promise<string> => {
      try {
        const doc = await this.requestJson<{ data?: Array<{ attributes?: { ttml?: string; ttmlLocalizations?: string } }> }>({
          pathOrUrl: `/v1/catalog/${encodeURIComponent(storefront)}/songs/${encodeURIComponent(songId)}/${suffix}`,
          query,
          mediaUserToken,
          signal: opts?.signal,
        });
        const attrs = doc.data?.[0]?.attributes;
        return (attrs?.ttmlLocalizations || attrs?.ttml || "").trim();
      } catch (err) {
        if (err instanceof CoreError && err.status === 404) return "";
        throw err;
      }
    };
    const syllable = await tryEndpoint("syllable-lyrics");
    if (syllable) return syllable;
    const plain = await tryEndpoint("lyrics");
    if (plain) return plain;
    throw new CoreError("unavailable", "ampapi.getSongLyrics", "Apple Music returned no lyrics");
  }

  /**
   * Resolves the unencrypted presigned blobstore M4A URL for an uploaded iCloud Music Library track.
   */
  async getUploadAsset(mediaUserToken: string, libraryId: string, signal?: AbortSignal): Promise<string> {
    const doc = await this.requestJson<{
      failureType?: string | number;
      customerMessage?: string;
      songList?: Array<{ assets?: Array<{ URL?: string; metadata?: { fileExtension?: string } }> }>;
    }>({
      method: "POST",
      pathOrUrl: this.webPlaybackUrl,
      mediaUserToken,
      userTokenHeader: "X-Apple-Music-User-Token",
      body: {
        universalLibraryId: libraryId,
        isLibrary: true,
        language: this.language,
      },
      priority: "playback",
      signal,
    });
    if (doc.failureType !== undefined && doc.failureType !== null && String(doc.failureType).trim() !== "") {
      throw new PlaybackApiError("webPlayback", String(doc.failureType).trim(), doc.customerMessage?.trim());
    }
    for (const song of doc.songList ?? []) {
      for (const asset of song.assets ?? []) {
        if (asset.metadata?.fileExtension !== "m4a" || !asset.URL) continue;
        try {
          const u = new URL(asset.URL);
          const host = u.hostname.toLowerCase();
          if (
            u.protocol === "https:" &&
            (host.endsWith(".blobstore.apple.com") || host.endsWith("-blobstore.apple.com"))
          ) {
            return asset.URL;
          }
        } catch {
          // ignore malformed URL
        }
      }
    }
    throw new CoreError(
      "unavailable",
      "ampapi.getUploadAsset",
      "Apple Music webPlayback returned no unencrypted upload asset",
    );
  }

  /**
   * Resolves Apple Music webPlayback manifest metadata for a catalog song or music video.
   * Prefers `hls-playlist-url` (music video master HLS) and falls back to `28:ctrp256`
   * (legacy Widevine AAC-LC), matching wrapper-lite / native-lite `/webplayback` semantics.
   */
  async getWebPlayback(
    mediaUserToken: string,
    adamId: string,
    signal?: AbortSignal,
  ): Promise<WebPlaybackResult> {
    const cleanId = adamId.trim();
    if (!cleanId) {
      throw new CoreError("unsupported", "ampapi.getWebPlayback", "adamId is required");
    }
    const doc = await this.requestJson<{
      failureType?: string | number;
      customerMessage?: string;
      errors?: Array<{ detail?: string; title?: string }>;
      songList?: Array<{
        "hls-playlist-url"?: string;
        "hls-key-server-url"?: string;
        "hls-key-cert-url"?: string;
        assets?: Array<{ flavor?: string; URL?: string }>;
      }>;
    }>({
      method: "POST",
      pathOrUrl: this.webPlaybackUrl,
      mediaUserToken,
      userTokenHeader: "X-Apple-Music-User-Token",
      body: {
        salableAdamId: cleanId,
      },
      priority: "playback",
      signal,
    });
    if (doc.failureType !== undefined && doc.failureType !== null && String(doc.failureType).trim() !== "") {
      throw new PlaybackApiError("webPlayback", String(doc.failureType).trim(), doc.customerMessage?.trim());
    }
    if (Array.isArray(doc.errors) && doc.errors.length > 0) {
      const firstErr = doc.errors[0];
      throw new CoreError(
        "unavailable",
        "ampapi.getWebPlayback",
        String(firstErr?.detail || firstErr?.title || "Apple Music webPlayback returned API errors"),
      );
    }
    const first = Array.isArray(doc.songList) && doc.songList.length > 0 ? doc.songList[0] : undefined;
    if (!first) {
      throw new CoreError("unavailable", "ampapi.getWebPlayback", "Apple Music webPlayback returned empty songList");
    }
    const hlsPlaylistUrl = typeof first["hls-playlist-url"] === "string" ? first["hls-playlist-url"].trim() : "";
    const keyServerUrl = typeof first["hls-key-server-url"] === "string" ? first["hls-key-server-url"].trim() : "";
    const keyCertUrl = typeof first["hls-key-cert-url"] === "string" ? first["hls-key-cert-url"].trim() : "";
    let m3u8 = hlsPlaylistUrl;
    if (!m3u8 && Array.isArray(first.assets)) {
      for (const asset of first.assets) {
        const flavor = typeof asset?.flavor === "string" ? asset.flavor.trim() : "";
        const rawUrl = typeof asset?.URL === "string" ? asset.URL.trim() : "";
        if (flavor === "28:ctrp256" && rawUrl) {
          m3u8 = rawUrl;
          break;
        }
      }
      if (!m3u8) {
        for (const asset of first.assets) {
          const rawUrl = typeof asset?.URL === "string" ? asset.URL.trim() : "";
          if (rawUrl && /\.m3u8?(?:$|[?#])/i.test(rawUrl)) {
            m3u8 = rawUrl;
            break;
          }
        }
      }
    }
    if (!m3u8) {
      throw new CoreError("unavailable", "ampapi.getWebPlayback", "Apple Music webPlayback returned no HLS playlist");
    }
    return {
      adamId: cleanId,
      m3u8,
      ...(hlsPlaylistUrl ? { hlsPlaylistUrl } : {}),
      ...(keyServerUrl ? { keyServerUrl } : {}),
      ...(keyCertUrl ? { keyCertUrl } : {}),
    };
  }

  /**
   * Exchanges a Widevine, PlayReady, or FairPlay challenge against Apple's
   * `acquireWebPlaybackLicense` endpoint.
   */
  async acquireWebPlaybackLicense(
    mediaUserToken: string,
    opts: {
      adamId: string;
      keySystem: string;
      keyUri: string;
      challenge: Uint8Array | string;
      isLibrary?: boolean;
      userInitiated?: boolean;
      signal?: AbortSignal;
    },
  ): Promise<WebPlaybackLicenseResult> {
    const cleanId = opts.adamId.trim();
    const keySystem = opts.keySystem.trim();
    const keyUri = opts.keyUri.trim();
    const challengeB64 =
      typeof opts.challenge === "string" ? opts.challenge.trim() : toB64(opts.challenge);
    if (!cleanId || !keySystem || !keyUri || !challengeB64) {
      throw new CoreError(
        "unsupported",
        "ampapi.acquireWebPlaybackLicense",
        "acquireWebPlaybackLicense requires adamId, keySystem, keyUri, and challenge",
      );
    }
    const doc = await this.requestJson<{
      status?: number;
      errorCode?: string | number;
      license?: string;
      "renew-after"?: number;
      failureType?: string | number;
      customerMessage?: string;
      errors?: Array<{ detail?: string; title?: string }>;
    }>({
      method: "POST",
      pathOrUrl: this.webPlaybackLicenseUrl,
      mediaUserToken,
      userTokenHeader: "X-Apple-Music-User-Token",
      body: {
        adamId: cleanId,
        challenge: challengeB64,
        isLibrary: opts.isLibrary ?? false,
        "key-system": keySystem,
        uri: keyUri,
        "user-initiated": opts.userInitiated ?? true,
      },
      priority: "playback",
      signal: opts.signal,
    });

    const msg = typeof doc.customerMessage === "string" ? doc.customerMessage.trim() : "";
    if (doc.failureType !== undefined && doc.failureType !== null && String(doc.failureType).trim() !== "") {
      throw new PlaybackApiError("acquireWebPlaybackLicense", String(doc.failureType).trim(), msg);
    }
    if (Array.isArray(doc.errors) && doc.errors.length > 0) {
      const firstErr = doc.errors[0];
      throw new CoreError(
        "unavailable",
        "ampapi.acquireWebPlaybackLicense",
        String(firstErr?.detail || firstErr?.title || "Apple Music acquireWebPlaybackLicense returned API errors"),
      );
    }
    const status = typeof doc.status === "number" && Number.isFinite(doc.status) ? doc.status : 0;
    const rawErrCode =
      doc.errorCode !== undefined && doc.errorCode !== null ? String(doc.errorCode).trim() : "";
    const errCode = rawErrCode === "0" ? "" : rawErrCode;
    const classifyRejection = (st: number, code: string): Error => {
      if (st === 2002 || code === "2002") {
        return new PlaybackApiError("acquireWebPlaybackLicense", "2002", msg);
      }
      if (st === 3076 || st === 3077 || code === "3076" || code === "3077") {
        return new PlaybackApiError(
          "acquireWebPlaybackLicense",
          st === 3076 || st === 3077 ? String(st) : code,
          msg,
        );
      }
      return new CoreError(
        "unavailable",
        "ampapi.acquireWebPlaybackLicense",
        `Apple Music acquireWebPlaybackLicense rejected ${keySystem} (status=${st}${code ? ` errorCode=${code}` : ""}${msg ? `: ${msg}` : ""})`,
      );
    };
    if (status !== 0) {
      throw classifyRejection(status, errCode);
    }
    const licB64 = typeof doc.license === "string" ? doc.license.trim() : "";
    if (!licB64) {
      if (errCode) throw classifyRejection(status, errCode);
      throw new CoreError(
        "unavailable",
        "ampapi.acquireWebPlaybackLicense",
        "Apple Music acquireWebPlaybackLicense returned no license",
      );
    }
    const license = fromB64(licB64);
    const renewAfter =
      typeof doc["renew-after"] === "number" && Number.isFinite(doc["renew-after"]) && doc["renew-after"] > 0
        ? Math.floor(doc["renew-after"])
        : 0;
    return {
      license,
      licenseBase64: licB64,
      renewAfter,
    };
  }
}
