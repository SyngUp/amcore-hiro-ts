// Pure-TS port of amcore-hiro-go/hls/video.go (animated-cover video master & media playlists).

import {
  EncryptedStreamError,
  NoSegmentsError,
  NoVariantsError,
  atoi,
  firstNonEmpty,
  parseAttrs,
  parseByteRange,
  resolveURL,
  splitLines,
} from "./audio.js";

export interface VideoVariant {
  uri: string;
  width: number;
  height: number;
  codecs: string;
  bandwidth: number;
  frameRate: number;
}

export interface VideoPiece {
  uri: string;
  offset: number;
  /** -1 indicates the entire file should be fetched. */
  length: number;
}

export interface VideoMediaPlaylist {
  pieces: VideoPiece[];
  files: string[];
}

function parseResolution(s: string | undefined): [number, number] {
  const clean = (s ?? "").trim().toLowerCase();
  const idx = clean.indexOf("x");
  if (idx < 0) return [0, 0];
  return [atoi(clean.slice(0, idx)), atoi(clean.slice(idx + 1))];
}

export function parseVideoMaster(body: string, baseURL: string): VideoVariant[] {
  const out: VideoVariant[] = [];
  let pending: VideoVariant | null = null;
  for (const line of splitLines(body)) {
    if (line.startsWith("#EXT-X-STREAM-INF:")) {
      const attrs = parseAttrs(line.slice("#EXT-X-STREAM-INF:".length));
      const [width, height] = parseResolution(attrs["RESOLUTION"]);
      const bandwidth = atoi(firstNonEmpty(attrs["AVERAGE-BANDWIDTH"], attrs["BANDWIDTH"]));
      const fpsRaw = Number(attrs["FRAME-RATE"] ?? "0");
      pending = {
        uri: "",
        width,
        height,
        codecs: attrs["CODECS"] ?? "",
        bandwidth,
        frameRate: Number.isFinite(fpsRaw) ? fpsRaw : 0,
      };
    } else if (line === "" || line.startsWith("#")) {
      continue;
    } else if (pending) {
      pending.uri = resolveURL(baseURL, line);
      out.push(pending);
      pending = null;
    }
  }
  if (out.length === 0) throw new NoVariantsError();
  return out;
}

export function pickVideoByShortSide(variants: VideoVariant[], minShortPx: number): VideoVariant | undefined {
  const avc = variants.filter((v) => v.codecs.startsWith("avc1"));
  const candidates = avc.length > 0 ? avc : variants;
  const short = (v: VideoVariant) => Math.min(v.width, v.height);

  let best: VideoVariant | undefined;
  for (const v of candidates) {
    if (short(v) < minShortPx) continue;
    if (!best || short(v) < short(best) || (short(v) === short(best) && v.bandwidth > best.bandwidth)) {
      best = v;
    }
  }
  if (best) return best;

  for (const v of candidates) {
    if (!best || short(v) > short(best) || (short(v) === short(best) && v.bandwidth > best.bandwidth)) {
      best = v;
    }
  }
  return best;
}

export function pickVideoByBounds(
  variants: VideoVariant[],
  targetW: number,
  targetH: number,
  maxW: number,
  maxH: number,
): VideoVariant | undefined {
  const fits: VideoVariant[] = [];
  const under: VideoVariant[] = [];
  for (const v of variants) {
    if (!v.codecs.startsWith("avc1") || v.width <= 0 || v.height <= 0) continue;
    if ((maxW > 0 && v.width > maxW) || (maxH > 0 && v.height > maxH)) continue;
    if (v.width >= targetW && v.height >= targetH) fits.push(v);
    else under.push(v);
  }
  const pick = (list: VideoVariant[], smaller: boolean): VideoVariant | undefined => {
    if (list.length === 0) return undefined;
    let best = list[0]!;
    for (let i = 1; i < list.length; i++) {
      const v = list[i]!;
      const pa = v.width * v.height;
      const pb = best.width * best.height;
      const better = pa !== pb ? (pa < pb) === smaller : v.bandwidth < best.bandwidth;
      if (better) best = v;
    }
    return best;
  };
  return pick(fits, true) ?? pick(under, false);
}

export function parseVideoMedia(body: string, baseURL: string): VideoMediaPlaylist {
  const out: VideoMediaPlaylist = { pieces: [], files: [] };

  const add = (ref: string, rawRange: string): void => {
    const uri = resolveURL(baseURL, ref);
    if (!out.files.includes(uri)) out.files.push(uri);
    const p: VideoPiece = { uri, offset: 0, length: -1 };
    if (rawRange !== "") {
      const br = parseByteRange(rawRange);
      p.length = br.length;
      if (br.hasOffset) {
        p.offset = br.offset;
      } else {
        const last = out.pieces[out.pieces.length - 1];
        if (last && last.uri === uri && last.length >= 0) {
          p.offset = last.offset + last.length;
        }
      }
    }
    const last = out.pieces[out.pieces.length - 1];
    if (last && last.uri === p.uri && last.length >= 0 && p.length >= 0 && last.offset + last.length === p.offset) {
      last.length += p.length;
      return;
    }
    out.pieces.push(p);
  };

  let pendingRange = "";
  for (const line of splitLines(body)) {
    if (line.startsWith("#EXT-X-KEY:")) {
      const attrs = parseAttrs(line.slice("#EXT-X-KEY:".length));
      if ((attrs["METHOD"] ?? "").toUpperCase() !== "NONE") {
        throw new EncryptedStreamError();
      }
    } else if (line.startsWith("#EXT-X-MAP:")) {
      const attrs = parseAttrs(line.slice("#EXT-X-MAP:".length));
      if (attrs["URI"]) add(attrs["URI"], attrs["BYTERANGE"] ?? "");
    } else if (line.startsWith("#EXT-X-BYTERANGE:")) {
      pendingRange = line.slice("#EXT-X-BYTERANGE:".length);
    } else if (line === "" || line.startsWith("#")) {
      continue;
    } else {
      add(line, pendingRange);
      pendingRange = "";
    }
  }

  if (out.pieces.length === 0) throw new NoSegmentsError();
  return out;
}

// --- Dual-Track HLS Master & Music Video / Radio Video Variant Selection (Hiro a2081c7 / m3u8.py) ---

export const VIDEO_QUALITIES = ["best", "4k", "2160p", "1080p", "720p", "480p", "sd"] as const;
export type VideoQualityTier = (typeof VIDEO_QUALITIES)[number];

const VIDEO_QUALITY_ALIASES: Record<string, VideoQualityTier> = {
  best: "best",
  highest: "best",
  auto: "best",
  "4k": "2160p",
  uhd: "2160p",
  "2160": "2160p",
  "2160p": "2160p",
  fhd: "1080p",
  "1080": "1080p",
  "1080p": "1080p",
  hd: "720p",
  "720": "720p",
  "720p": "720p",
  "480": "480p",
  "480p": "480p",
  sd: "sd",
};

const VIDEO_HEIGHT_CEILING: Record<VideoQualityTier, number> = {
  best: Infinity,
  "4k": 2160,
  "2160p": 2160,
  "1080p": 1080,
  "720p": 720,
  "480p": 480,
  sd: 480,
};

export function normalizeVideoQuality(raw = "best"): VideoQualityTier {
  const key = raw.trim().toLowerCase();
  const mapped = VIDEO_QUALITY_ALIASES[key];
  if (!mapped) {
    throw new Error(`hls: unsupported video quality "${raw}" (expected: ${VIDEO_QUALITIES.join(", ")})`);
  }
  return mapped;
}

export interface MediaRendition {
  type: "AUDIO" | "SUBTITLES" | "CLOSED-CAPTIONS" | "VIDEO" | string;
  groupId: string;
  name: string;
  uri: string;
  language: string;
  channels: string;
  default: boolean;
  autoselect: boolean;
  characteristics: string;
  stableId: string;
}

export interface DualTrackVideoVariant extends VideoVariant {
  audioGroup: string;
  subtitlesGroup: string;
  hdcpLevel: string;
  allowedCpc: string;
  videoRange: string;
  averageBandwidth: number;
  isHevc: boolean;
  isAvc: boolean;
  isVideo: boolean;
}

export interface DualTrackMasterPlaylist {
  variants: DualTrackVideoVariant[];
  media: MediaRendition[];
}

/**
 * Parses a full HLS master playlist containing both `#EXT-X-STREAM-INF` stream variants
 * (video + audio + metadata attributes) and `#EXT-X-MEDIA` independent audio/subtitle renditions.
 */
export function parseDualTrackMaster(body: string, baseURL: string): DualTrackMasterPlaylist {
  const variants: DualTrackVideoVariant[] = [];
  const media: MediaRendition[] = [];
  let pending: Record<string, string> | null = null;

  for (const line of splitLines(body)) {
    if (!line) continue;
    if (line.startsWith("#EXT-X-MEDIA:")) {
      const attrs = parseAttrs(line.slice("#EXT-X-MEDIA:".length));
      media.push({
        type: (attrs["TYPE"] ?? "").toUpperCase(),
        groupId: attrs["GROUP-ID"] ?? "",
        name: attrs["NAME"] ?? "",
        uri: attrs["URI"] ? resolveURL(baseURL, attrs["URI"]) : "",
        language: attrs["LANGUAGE"] ?? "",
        channels: attrs["CHANNELS"] ?? "",
        default: (attrs["DEFAULT"] ?? "").toUpperCase() === "YES",
        autoselect: (attrs["AUTOSELECT"] ?? "").toUpperCase() === "YES",
        characteristics: attrs["CHARACTERISTICS"] ?? "",
        stableId: attrs["STABLE-RENDITION-ID"] ?? "",
      });
    } else if (line.startsWith("#EXT-X-STREAM-INF:")) {
      pending = parseAttrs(line.slice("#EXT-X-STREAM-INF:".length));
    } else if (line.startsWith("#")) {
      continue;
    } else if (pending) {
      const [width, height] = parseResolution(pending["RESOLUTION"]);
      const codecs = pending["CODECS"] ?? "";
      const lowCodecs = codecs.toLowerCase();
      const bandwidth = atoi(pending["BANDWIDTH"]);
      const averageBandwidth = atoi(pending["AVERAGE-BANDWIDTH"]);
      const fpsRaw = Number(pending["FRAME-RATE"] ?? "0");
      const isHevc = lowCodecs.includes("hvc1") || lowCodecs.includes("hev1") || lowCodecs.includes("dvh1");
      const isAvc = lowCodecs.includes("avc1");
      variants.push({
        uri: resolveURL(baseURL, line),
        width,
        height,
        codecs,
        bandwidth: averageBandwidth || bandwidth,
        averageBandwidth,
        frameRate: Number.isFinite(fpsRaw) ? fpsRaw : 0,
        audioGroup: pending["AUDIO"] ?? "",
        subtitlesGroup: pending["SUBTITLES"] ?? "",
        hdcpLevel: pending["HDCP-LEVEL"] ?? "",
        allowedCpc: pending["ALLOWED-CPC"] ?? "",
        videoRange: pending["VIDEO-RANGE"] ?? "",
        isHevc,
        isAvc,
        isVideo: height > 0 || isHevc || isAvc,
      });
      pending = null;
    }
  }
  if (variants.length === 0) throw new NoVariantsError();
  return { variants, media };
}

export interface SelectVideoOptions {
  /** Prefer AVC (H.264) over HEVC/Dolby Vision for broader browser/player compatibility. Default true. */
  preferAvc?: boolean;
  /** Prefer SDR over HDR/PQ/HLG when tied. Default true. */
  preferSdr?: boolean;
}

/** Selects the best video variant matching `videoQuality` ("best", "4k", "1080p", "720p", "480p", "sd"). */
export function selectVideoVariant(
  master: DualTrackMasterPlaylist,
  videoQuality = "best",
  opts: SelectVideoOptions = {},
): DualTrackVideoVariant {
  const tier = normalizeVideoQuality(videoQuality);
  const ceiling = VIDEO_HEIGHT_CEILING[tier];
  const preferAvc = opts.preferAvc ?? true;
  const preferSdr = opts.preferSdr ?? true;

  const videoOnly = master.variants.filter((v) => v.isVideo);
  if (videoOnly.length === 0) throw new NoVariantsError();

  let pool = videoOnly.filter((v) => v.height <= ceiling || ceiling === Infinity);
  if (pool.length === 0) pool = videoOnly;

  if (preferAvc) {
    const avc = pool.filter((v) => v.isAvc);
    if (avc.length > 0) pool = avc;
  }
  if (preferSdr) {
    const sdr = pool.filter((v) => !v.videoRange || v.videoRange.toUpperCase() === "SDR");
    if (sdr.length > 0) pool = sdr;
  }

  return [...pool].sort((a, b) => {
    const hDiff = b.height - a.height;
    if (hDiff !== 0) return hDiff;
    const wDiff = b.width - a.width;
    if (wDiff !== 0) return wDiff;
    return b.bandwidth - a.bandwidth;
  })[0]!;
}

function renditionBitrateHint(groupId: string): number {
  const parts = groupId.split("-");
  for (let i = parts.length - 1; i >= 0; i--) {
    const p = parts[i]!;
    if (/^\d+$/.test(p)) return Number(p);
  }
  return 0;
}

/**
 * Selects the matching independent `#EXT-X-MEDIA` audio rendition for a video variant
 * (supports optional preferred audio group or highest-bitrate default rendition).
 */
export function selectAudioRenditionForVideo(
  master: DualTrackMasterPlaylist,
  variant: DualTrackVideoVariant,
  preferredAudioGroup?: string,
): MediaRendition | undefined {
  const audios = master.media.filter((m) => m.type === "AUDIO" && m.uri);
  if (audios.length === 0) return undefined;

  if (preferredAudioGroup) {
    const exact = audios.find((a) => a.groupId === preferredAudioGroup);
    if (exact) return exact;
  }
  if (variant.audioGroup) {
    const bound = audios.filter((a) => a.groupId === variant.audioGroup);
    if (bound.length > 0) {
      return bound.find((a) => a.default) ?? bound.find((a) => a.autoselect) ?? bound[0];
    }
  }
  return [...audios].sort((a, b) => {
    if (a.default !== b.default) return a.default ? -1 : 1;
    return renditionBitrateHint(b.groupId) - renditionBitrateHint(a.groupId);
  })[0];
}
