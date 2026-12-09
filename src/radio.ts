// Apple Music radio protocol primitives for all station kinds:
// live linear broadcasts, VOD episodes, next-tracks queues, and video streams
// (aligned with Hiro hiro/radio.py & amcore-hiro-go/radio.go).

import type { MP4TrackTags } from "./mp4/tags.js";
import { fromB64, fromHex, toB64 } from "./util/bytes.js";

export const RADIO_KEY_URI_PREFIX = "skd://linear/";
export const RADIO_FPS_URL = "https://linear.tv.apple.com/v1/radio/streaming-key-delivery";
export const RADIO_PLAY_ASSETS_URL = "https://amp-api.music.apple.com/v1/play/assets";
export const RADIO_NEXT_TRACKS_URL_PREFIX = "https://amp-api.music.apple.com/v1/me/stations/next-tracks/";
export const RADIO_KEY_SYSTEM = "com.apple.fps";
export const RADIO_DEFAULT_EVENT = "beats1";
export const RADIO_PLAY_KEY_FORMAT = "web";
export const DEFAULT_RADIO_TRACK_LIMIT = 10;
export const MAX_RADIO_TRACK_LIMIT = 100;

export const RADIO_LICENSE_ALLOWED_PATHS: readonly string[] = [
  "/WebObjects/MZPlay.woa/wa/acquireWebPlaybackLicense",
  "/WebObjects/MZPlay.woa/web/radio/versions/1/license",
  "/v1/radio/streaming-key-delivery",
  "/v1/hls/streaming-key-delivery",
  "/v1/hls/anonymous/streaming-key-delivery",
  "/WebObjects/MZPlay.woa/wa/fpsRequest",
  "/WebObjects/MZPlayLocal.woa/wa/fpsRequest",
  "/WebObjects/MZPlay.woa/podcast/hls/license/streaming/start",
];

export const RADIO_CERT_ALLOWED_DOMAINS: readonly string[] = [
  "apple.com",
  "mzstatic.com",
  "applemusic.com",
];

const TRACKS_STATION_KINDS = new Set([
  "editorial",
  "artistseeded",
  "query",
  "user",
  "algorithmic",
]);

export type RadioStationType = "tracks" | "live" | "episode" | "stream";
export type RadioLicenseFormat = "radio" | "streaming" | "podcast";

export interface RadioStationInfo {
  stationId: string;
  name: string;
  storefront: string;
  isLive: boolean;
  kind: string;
  playParams: Record<string, unknown>;
  url?: string;
  providerName?: string;
  artworkUrl?: string;
  supportedDrms?: string[];
  streamingRadioSubtype?: string;
  mediaKind?: string;
  durationMs?: number;
  airTimeStart?: string;
  airTimeEnd?: string;
  showName?: string;
  showHost?: string;
  episodeNumber?: number;
  requiresSubscription?: boolean;
}

export interface RadioAsset {
  hlsUrl: string;
  keyServerUrl: string;
  certUrl: string;
  /** False for unencrypted / clear radio streams (defaults to true when omitted). */
  hasDrm?: boolean;
  keyServerQueryParameters?: Record<string, unknown>;
  raw?: Record<string, unknown>;
}

export function isRadioKeyUri(keyUri: string): boolean {
  return keyUri.startsWith(RADIO_KEY_URI_PREFIX);
}

/**
 * Classifies an Apple Music radio station into `{ stationType, isVideo }` matching MusicKit/Hiro semantics:
 * - `"tracks"`: dynamic track-queue station (personal, editorial, artist-seeded, query)
 * - `"live"`: continuous linear broadcast (`isLive === true`)
 * - `"episode"`: on-demand radio show episode (`streamingRadioSubtype === "Episode"`)
 * - `"stream"`: generic HLS stream (VOD vs live determined from `#EXT-X-ENDLIST`)
 */
export function classifyStation(info: RadioStationInfo): { stationType: RadioStationType; isVideo: boolean } {
  const pp = info.playParams ?? {};
  const rawMediaType = pp.mediaType;
  const isVideo =
    (info.mediaKind ?? "").trim().toLowerCase() === "video" ||
    (typeof rawMediaType === "number" && rawMediaType === 1);
  const fmt = typeof pp.format === "string" ? pp.format.trim().toLowerCase() : "";
  if (fmt === "tracks") return { stationType: "tracks", isVideo: false };
  if (info.isLive) return { stationType: "live", isVideo };
  if ((info.streamingRadioSubtype ?? "").trim().toLowerCase() === "episode") {
    return { stationType: "episode", isVideo };
  }
  if (fmt === "stream") return { stationType: "stream", isVideo };
  if (TRACKS_STATION_KINDS.has((info.kind ?? "").trim().toLowerCase())) {
    return { stationType: "tracks", isVideo: false };
  }
  return { stationType: "stream", isVideo };
}

/** Validates that `url` is an allowed Apple HTTPS radio/VOD FairPlay license endpoint. */
export function isAllowedRadioKeyServer(url: string, allowedKeyServers?: readonly string[]): boolean {
  const trimmed = (url ?? "").trim();
  if (!trimmed) return false;
  if (allowedKeyServers && allowedKeyServers.length > 0) {
    return allowedKeyServers.includes(trimmed);
  }
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    return false;
  }
  if (u.protocol !== "https:") return false;
  if (u.username || u.password) return false;
  if (u.port && u.port !== "443") return false;
  const host = u.hostname.toLowerCase();
  if (host !== "apple.com" && !host.endsWith(".apple.com")) return false;
  const path = u.pathname || "";
  if (path.split("/").includes("..") || path.toLowerCase().includes("%2e")) return false;
  return RADIO_LICENSE_ALLOWED_PATHS.includes(path);
}

/** Validates that `url` is an allowed Apple HTTPS FPS certificate endpoint (Hiro 41c0815). */
export function isAllowedRadioCertUrl(url: string): boolean {
  const trimmed = (url ?? "").trim();
  if (!trimmed) return false;
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    return false;
  }
  if (u.protocol !== "https:") return false;
  if (u.username || u.password) return false;
  if (u.port && u.port !== "443") return false;
  const host = u.hostname.toLowerCase();
  if (!host) return false;
  return RADIO_CERT_ALLOWED_DOMAINS.some((dom) => host === dom || host.endsWith(`.${dom}`));
}

/** Returns the MusicKit license payload dialect (`"radio"`, `"streaming"`, or `"podcast"`). */
export function radioLicenseFormat(keyServerUrl: string): RadioLicenseFormat {
  let path = "";
  try {
    path = new URL(keyServerUrl).pathname;
  } catch {
    path = keyServerUrl;
  }
  if (path.endsWith("/podcast/hls/license/streaming/start")) return "podcast";
  if (
    path.endsWith("/fpsRequest") ||
    path.endsWith("/v1/hls/streaming-key-delivery") ||
    path.endsWith("/v1/hls/anonymous/streaming-key-delivery")
  ) {
    return "streaming";
  }
  return "radio";
}

/** Builds the JSON request body matching the target Apple license server dialect. */
export function buildRadioLicensePayload(
  spcBytes: Uint8Array,
  keyUri: string,
  opts: {
    keyServerUrl?: string;
    event?: string;
    keySystem?: string;
    stationId?: string;
    queryParameters?: Record<string, unknown>;
  } = {},
): string {
  if (spcBytes.byteLength === 0) throw new Error("radio: SPC payload must not be empty");
  if (!keyUri.startsWith("skd://")) throw new Error(`radio: key URI must start with skd://`);
  const keyServerUrl = opts.keyServerUrl?.trim() || RADIO_FPS_URL;
  const keySystem = opts.keySystem?.trim() || RADIO_KEY_SYSTEM;
  const fmt = radioLicenseFormat(keyServerUrl);
  const challenge = toB64(spcBytes);

  if (fmt === "streaming") {
    const entry: Record<string, unknown> = {
      "lease-action": "start",
      id: 1,
      challenge,
      uri: keyUri,
      "key-system": keySystem,
    };
    if (opts.queryParameters) {
      for (const [k, v] of Object.entries(opts.queryParameters)) {
        if (!(k in entry) && v !== null && v !== undefined) entry[k] = v;
      }
    }
    return JSON.stringify({
      "streaming-request": {
        version: 1,
        "streaming-keys": [entry],
      },
    });
  }

  if (fmt === "podcast") {
    return JSON.stringify({
      version: 1,
      "license-requests": [
        {
          id: 1,
          "adam-id": opts.stationId ?? "",
          challenge,
          uri: keyUri,
          "key-system": keySystem,
        },
      ],
    });
  }

  let path = "";
  try {
    path = new URL(keyServerUrl).pathname;
  } catch {
    path = keyServerUrl;
  }
  if (path.endsWith("/v1/radio/streaming-key-delivery")) {
    return JSON.stringify({
      challenge,
      uri: keyUri,
      "key-system": keySystem,
      event: opts.event?.trim() || RADIO_DEFAULT_EVENT,
    });
  }

  const payload: Record<string, unknown> = {
    challenge,
    uri: keyUri,
    "key-system": keySystem,
    isLibrary: false,
    "user-initiated": true,
  };
  if (opts.stationId) payload.adamId = opts.stationId;
  return JSON.stringify(payload);
}

/** Extracts raw CKC bytes from any Apple radio/streaming/podcast license JSON response. */
export function extractRadioLicenseCkc(reply: Record<string, unknown>, fmt: RadioLicenseFormat): Uint8Array {
  let entry: Record<string, unknown> | undefined = reply;
  if (fmt === "streaming") {
    const sr = reply["streaming-response"] as Record<string, unknown> | undefined;
    const keys = Array.isArray(sr?.["streaming-keys"]) ? sr!["streaming-keys"] : [];
    entry = keys[0] as Record<string, unknown> | undefined;
  } else if (fmt === "podcast") {
    const resps = Array.isArray(reply["license-responses"]) ? reply["license-responses"] : [];
    entry = resps[0] as Record<string, unknown> | undefined;
  }
  if (!entry || typeof entry !== "object") {
    throw new Error("radio: license response missing entry");
  }
  if (typeof entry.status === "number" && entry.status !== 0) {
    throw new Error(`radio: license server rejected SPC (status=${entry.status} errorCode=${String(entry.errorCode)})`);
  }
  const encoded = (typeof entry.license === "string" ? entry.license : typeof entry.ckc === "string" ? entry.ckc : "").trim();
  if (!encoded) throw new Error("radio: license response missing CKC");
  return fromB64(encoded);
}

/** Returns true when an Apple event CDN playlist URL points to a `/nogeo/` geoblocked slate (Hiro 4e50ded). */
export function isGeoblockedRadioUrl(url: string): boolean {
  if (!url) return false;
  try {
    const u = new URL(url);
    return u.hostname.toLowerCase().endsWith(".applemusic.com") && u.pathname.toLowerCase().includes("/nogeo/");
  } catch {
    return false;
  }
}

export function isMasterPlaylistText(text: string): boolean {
  return text.split(/\r?\n/).some((l) => l.trim().startsWith("#EXT-X-STREAM-INF:"));
}

export function parseHexIv(ivText?: string): Uint8Array | null {
  if (!ivText) return null;
  let raw = ivText.trim();
  if (raw.toLowerCase().startsWith("0x")) raw = raw.slice(2);
  if (!raw || raw.length > 32 || !/^[0-9a-fA-F]+$/.test(raw)) return null;
  return fromHex(raw.padStart(32, "0"));
}

export function validateRadioDuration(durationSec: number): number {
  if (typeof durationSec !== "number" || !Number.isFinite(durationSec) || durationSec <= 0) {
    throw new Error(`radio: duration must be a finite positive number, got ${String(durationSec)}`);
  }
  return durationSec;
}

export function validateRadioTrackLimit(limit: number): number {
  if (!Number.isInteger(limit) || limit < 1 || limit > MAX_RADIO_TRACK_LIMIT) {
    throw new Error(`radio: track limit must be an integer between 1 and ${MAX_RADIO_TRACK_LIMIT}, got ${String(limit)}`);
  }
  return limit;
}

/** Converts RadioStationInfo into MP4TrackTags for recorded radio audio/episode files. */
export function radioStationToTags(info: RadioStationInfo, cover?: Uint8Array): MP4TrackTags {
  const { stationType } = classifyStation(info);
  if (stationType === "episode" || info.showName) {
    const owner = info.showName || info.providerName || "Apple Music";
    const date = info.airTimeStart && info.airTimeStart.length >= 10 ? info.airTimeStart.slice(0, 10) : undefined;
    return {
      title: info.name || info.stationId,
      artist: info.showHost || owner,
      album: owner,
      albumArtist: owner,
      date,
      trackNumber: info.episodeNumber,
      cover,
    };
  }
  return {
    title: info.name || info.stationId,
    artist: info.providerName || "Apple Music Radio",
    album: info.name || info.stationId,
    cover,
  };
}

/**
 * Normalizes an Apple Music station URL, ra.* ID, or bare numeric ID into (stationId, optionalStorefront).
 */
export function normalizeStationId(raw: string): { stationId: string; storefront: string } {
  const s = raw.trim();
  if (!s) throw new Error("radio: empty station identifier");

  if (s.includes("://")) {
    const u = new URL(s);
    const segs = u.pathname.split("/").filter(Boolean);
    const idx = segs.indexOf("station");
    if (idx < 0 || idx + 1 >= segs.length) {
      throw new Error(`radio: URL "${raw}" is not a station link`);
    }
    const storefront = idx > 0 && segs[idx - 1]!.length === 2 ? segs[idx - 1]!.toLowerCase() : "";
    const { stationId } = normalizeStationId(segs[segs.length - 1]!);
    return { stationId, storefront };
  }

  if (/^\d+$/.test(s)) {
    return { stationId: `ra.${s}`, storefront: "" };
  }
  if (/^ra\.[A-Za-z0-9._-]+$/.test(s)) {
    return { stationId: s, storefront: "" };
  }
  throw new Error(`radio: invalid station identifier "${raw}"`);
}

export function encodeRadioPlayParams(
  playParams: Record<string, unknown>,
  keyFormat = RADIO_PLAY_KEY_FORMAT,
): string {
  const keys = Object.keys(playParams)
    .filter((k) => !(k === "keyFormat" && keyFormat !== ""))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const params = new URLSearchParams();
  for (const k of keys) {
    const v = playParams[k];
    if (v === null || v === undefined) continue;
    params.set(k, typeof v === "boolean" ? (v ? "true" : "false") : String(v));
  }
  if (keyFormat) params.set("keyFormat", keyFormat);
  return params.toString();
}

export function extractRadioCertUrl(asset: Record<string, unknown>): string {
  if (typeof asset.fairPlayKeyCertificateUrl === "string" && asset.fairPlayKeyCertificateUrl.trim()) {
    return asset.fairPlayKeyCertificateUrl.trim();
  }
  for (const [k, v] of Object.entries(asset)) {
    if (typeof v !== "string") continue;
    const low = k.toLowerCase();
    if (
      low.includes("cert") &&
      (low.includes("fairplay") ||
        low.includes("fps") ||
        low.includes("skd") ||
        low === "certurl" ||
        low === "certificateurl" ||
        low === "keycertificateurl") &&
      !low.includes("widevine") &&
      !low.includes("playready")
    ) {
      const trimmed = v.trim();
      if (isAllowedRadioCertUrl(trimmed)) return trimmed;
    }
  }
  return "";
}
