// Pure-TS port of amcore-hiro-go/hls (audio master + FairPlay & live-radio CMAF media playlists).

export const PREFETCH_KEY = "skd://itunes.apple.com/P000000000/s1/e1";
export const FAIRPLAY_KEY_FORMAT = "com.apple.streamingkeydelivery";

export const Codec = {
  ALAC: "alac",
  AAC: "aac",
  HE: "he",
  XHE: "xhe",
  AACBinaural: "aac-binaural",
  AACDownmix: "aac-downmix",
  HEBinaural: "he-binaural",
  HEDownmix: "he-downmix",
  EC3: "ec3",
  AC3: "ac3",
} as const;

export class CodecNotFoundError extends Error {
  readonly nonRetryable = true;
  readonly codec: string;
  constructor(codec: string) {
    super(`codec ${codec} not found in manifest`);
    this.name = "CodecNotFoundError";
    this.codec = codec;
  }
}

export class NoMediaURIError extends Error {
  constructor() {
    super("hls: manifest has no EXT-X-MAP media URI");
    this.name = "NoMediaURIError";
  }
}

export class NoVariantsError extends Error {
  constructor() {
    super("hls: master playlist has no variants");
    this.name = "NoVariantsError";
  }
}

export class EncryptedStreamError extends Error {
  constructor() {
    super("hls: video playlist is encrypted");
    this.name = "EncryptedStreamError";
  }
}

export class NoSegmentsError extends Error {
  constructor() {
    super("hls: media playlist has no segments");
    this.name = "NoSegmentsError";
  }
}

export interface ByteRange {
  length: number;
  offset: number;
  hasOffset: boolean;
}

export interface Segment {
  uri: string;
  keyURI: string;
  keyIV?: string;
  mapURI: string;
  mapRange: ByteRange | null;
  byteRange: ByteRange | null;
  duration: number;
  mediaSequence: number;
  programDateTime: string;
  discontinuity: boolean;
}

export interface AudioVariant {
  uri: string;
  audio: string;
  codecs: string;
  bandwidth: number;
  bitDepth: number;
  sampleRate: number;
  channels: string;
}

export interface SelectOptions {
  maxSampleRate?: number;
  maxBitDepth?: number;
}

export interface MediaPlaylist {
  mediaURI: string;
  mapRange: ByteRange | null;
  headLen: number;
  keys: string[];
  duration: number;
  targetDuration: number;
  mediaSequence: number;
  endList: boolean;
  segments: Segment[];
}

export function parseAttrs(v: string): Record<string, string> {
  const out: Record<string, string> = {};
  let key = "";
  let val = "";
  let inKey = true;
  let inQuote = false;
  const flush = () => {
    const k = key.trim();
    const value = val.trim().replace(/^"+|"+$/g, "");
    if (k !== "") out[k] = value;
    key = "";
    val = "";
    inKey = true;
  };
  for (const r of v) {
    if (inKey && r === "=") inKey = false;
    else if (!inKey && r === '"') {
      inQuote = !inQuote;
      val += r;
    } else if (!inKey && r === "," && !inQuote) flush();
    else if (inKey) key += r;
    else val += r;
  }
  flush();
  return out;
}

export function resolveURL(base: string, ref: string): string {
  try {
    return new URL(ref, base).toString();
  } catch {
    return ref;
  }
}

export function parseByteRange(raw: string): ByteRange {
  raw = raw.trim();
  if (raw === "") throw new Error("hls: empty byte range");
  const at = raw.indexOf("@");
  const lenStr = at >= 0 ? raw.slice(0, at) : raw;
  const length = /^\s*\d+\s*$/.test(lenStr) ? Number(lenStr.trim()) : NaN;
  if (!Number.isSafeInteger(length)) throw new Error(`hls: invalid byte range "${raw}"`);
  const br: ByteRange = { length, offset: 0, hasOffset: at >= 0 };
  if (at >= 0) {
    const offStr = raw.slice(at + 1);
    const offset = /^\s*\d+\s*$/.test(offStr) ? Number(offStr.trim()) : NaN;
    if (!Number.isSafeInteger(offset)) throw new Error(`hls: invalid byte range offset in "${raw}"`);
    br.offset = offset;
  }
  return br;
}

export const atoi = (s: string | undefined): number => {
  const t = (s ?? "").trim();
  return /^[+-]?\d+$/.test(t) ? parseInt(t, 10) : 0;
};

export const firstNonEmpty = (...vals: (string | undefined)[]): string => vals.find((v) => v) ?? "";

const alacGroupPattern = /^audio-alac-(?:stereo|mono)-(\d{5,6})-(\d{2})$/;
const STRICT_ALAC_GROUP_RE = /^audio-alac-(?:(?:stereo|mono)-)?(\d+(?:\.\d+)?)-(16|20|24|32)$/i;

export const AUDIO_GROUP_PREFIX = "audio-";
const AUDIO_KEYWORD_TOKENS = new Set([
  "alac", "aac", "he", "he2", "heaac", "xhe", "usac", "atmos", "ac3", "ec3", "eac3",
  "mp3", "opus", "flac", "lpcm", "pcm", "dolby",
  "mono", "stereo", "binaural", "downmix", "2ch", "6ch", "8ch", "5.1", "7.1",
]);
const AUDIO_DEPTH_TOKENS = new Set([16, 20, 24, 32]);
const AUDIO_KHZ_RATES = new Set([32, 44, 44.1, 48, 88, 96, 176, 192]);

/**
 * Parses an `audio-alac-*` HLS group into `{ sampleRate, bitDepth }`.
 * Supports both kHz tokens (`44`/`44.1`/`48`/`96`) and full Hz (`44100`..`192000`),
 * enforcing 8 kHz–384 kHz and bit depth in {16, 20, 24, 32} (Hiro b116b0d).
 */
export function parseAlacAudioGroup(audioGroup: string): { sampleRate: number; bitDepth: number } | null {
  if (typeof audioGroup !== "string") return null;
  const m = STRICT_ALAC_GROUP_RE.exec(audioGroup.trim());
  if (!m) return null;
  let num = Number.parseFloat(m[1]!);
  if (!Number.isFinite(num)) return null;
  if (num === 44) num = 44.1;
  const sampleRate = num < 1000 ? Math.round(num * 1000) : Math.trunc(num);
  if (sampleRate < 8000 || sampleRate > 384000) return null;
  return { sampleRate, bitDepth: Number.parseInt(m[2]!, 10) };
}

/** Returns true when `value` is a concrete `audio-*` HLS GROUP-ID rather than a tier alias. */
export function isAudioGroupQuality(value: string): boolean {
  return typeof value === "string" && value.trim().toLowerCase().startsWith(AUDIO_GROUP_PREFIX);
}

/**
 * Validates an HLS `audio-*` GROUP-ID string (Hiro 808076c), returning the trimmed name
 * or throwing an Error if malformed or out of range.
 */
export function validateAudioGroupName(group: string): string {
  if (typeof group !== "string" || !group.trim()) {
    throw new Error("hls: empty audio group name");
  }
  const name = group.trim();
  const low = name.toLowerCase();
  if (!low.startsWith(AUDIO_GROUP_PREFIX)) {
    throw new Error(`hls: audio group name must start with "audio-": "${name}"`);
  }
  if (low.startsWith("audio-alac")) {
    if (!parseAlacAudioGroup(name)) {
      throw new Error(`hls: invalid ALAC audio group "${name}" (expected audio-alac-(stereo-)?<rate>-<16|20|24|32>)`);
    }
    return name;
  }
  const body = name.slice(AUDIO_GROUP_PREFIX.length);
  const tokens = body.split("-");
  if (!body || tokens.some((t) => !t)) {
    throw new Error(`hls: invalid audio group syntax "${name}"`);
  }
  let sawNumeric = false;
  let sawRate = false;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]!;
    if (AUDIO_KEYWORD_TOKENS.has(token.toLowerCase())) continue;
    const num = Number(token);
    if (!Number.isFinite(num)) {
      throw new Error(`hls: unknown audio group token "${token}" in "${name}"`);
    }
    sawNumeric = true;
    if (sawRate && AUDIO_DEPTH_TOKENS.has(num)) continue;
    if (num >= 1000) {
      if (num < 8000 || num > 384000) {
        throw new Error(`hls: audio group sample rate out of range (8-384 kHz): ${num}`);
      }
      sawRate = true;
      continue;
    }
    const hasLaterDepth = tokens.slice(i + 1).some((t) => AUDIO_DEPTH_TOKENS.has(Number(t)));
    if (AUDIO_KHZ_RATES.has(num) && hasLaterDepth) {
      if (num * 1000 < 8000 || num * 1000 > 384000) {
        throw new Error(`hls: audio group sample rate out of range (8-384 kHz): ${num}`);
      }
      sawRate = true;
      continue;
    }
    if (sawRate) {
      throw new Error(`hls: audio group bit depth must be 16/20/24/32, got ${num}`);
    }
    if (num < 8 || num > 1536) {
      throw new Error(`hls: audio group bitrate out of range (8-1536 kbps): ${num}`);
    }
  }
  if (!sawNumeric) {
    throw new Error(`hls: audio group name "${name}" must carry a rate/bitrate/depth token`);
  }
  return name;
}

const KNOWN_QUALITY_TIERS = new Set([
  "auto",
  "alac",
  "hi-res",
  "hires",
  "lossless",
  "high",
  "efficient",
  "atmos",
  "atmos-headphones",
  "atmos-speakers",
  "ec3",
  "ac3",
  "aac",
  "he",
  "he-aac",
  "heaac",
  "xhe",
  "xhe-aac",
  "xheaac",
  "usac",
  "binaural",
  "downmix",
  "aac-binaural",
  "aac-downmix",
  "he-binaural",
  "he-downmix",
]);

/**
 * Validates a comma/whitespace-separated or array quality priority fallback chain
 * (supports tier aliases and exact `audio-*` HLS group IDs; deduplicates in order).
 */
export function validateQualityPriority(spec: string | readonly string[] | undefined | null): string[] {
  if (!spec) return [];
  const rawParts = Array.isArray(spec)
    ? spec.map((p) => String(p).trim())
    : String(spec)
        .trim()
        .split(/[,\s]+/);
  const out: string[] = [];
  for (const part of rawParts) {
    if (!part) continue;
    let entry: string;
    if (isAudioGroupQuality(part)) {
      entry = validateAudioGroupName(part);
    } else {
      const low = part.toLowerCase();
      const base = low.split("+")[0]!;
      if (!KNOWN_QUALITY_TIERS.has(low) && !KNOWN_QUALITY_TIERS.has(base)) {
        throw new Error(`hls: unknown quality tier "${part}"`);
      }
      entry = low;
    }
    if (!out.includes(entry)) out.push(entry);
  }
  return out;
}

const codecGroupPatterns: Record<string, RegExp[]> = {
  [Codec.ALAC]: [/^audio-alac-(?:stereo|mono)-\d{5,6}-\d{2}$/],
  [Codec.AAC]: [/^audio-(?:stereo|mono)-\d{2,3}$/],
  [Codec.HE]: [/^audio-HE-(?:stereo|mono)-\d{2,3}$/, /^audio-(?:stereo|mono)-64$/],
  [Codec.XHE]: [/^audio-(?:xhe|usac)-(?:stereo|mono)-\d{2,3}$/],
  [Codec.AACBinaural]: [/^audio-(?:stereo|mono)-\d{2,3}-binaural$/, /^audio-HE-(?:stereo|mono)-\d{2,3}-binaural$/],
  [Codec.AACDownmix]: [/^audio-(?:stereo|mono)-\d{2,3}-downmix$/, /^audio-HE-(?:stereo|mono)-\d{2,3}-downmix$/],
  [Codec.HEBinaural]: [/^audio-HE-(?:stereo|mono)-\d{2,3}-binaural$/],
  [Codec.HEDownmix]: [/^audio-HE-(?:stereo|mono)-\d{2,3}-downmix$/],
  [Codec.EC3]: [/^audio-(?:atmos|ec3)-\d{3,4}$/],
  [Codec.AC3]: [/^audio-ac3-\d{3}$/],
};

export function normalizeAudioCodec(codec: string): string {
  const c = codec.trim().toLowerCase();
  switch (c) {
    case "binaural":
      return Codec.AACBinaural;
    case "downmix":
      return Codec.AACDownmix;
    case "atmos":
      return Codec.EC3;
    case "he-aac":
    case "heaac":
      return Codec.HE;
    case "xhe-aac":
    case "xheaac":
    case "usac":
      return Codec.XHE;
    default:
      return c;
  }
}

export function splitLines(body: string): string[] {
  return body.split(/\r?\n/).map((l) => l.trim());
}

export function parseAudioMaster(body: string, baseURL: string): AudioVariant[] {
  const out: AudioVariant[] = [];
  let pending: Record<string, string> | null = null;
  const mediaExtras = new Map<string, Record<string, string>>();
  for (const line of splitLines(body)) {
    if (line.startsWith("#EXT-X-MEDIA:")) {
      const attrs = parseAttrs(line.slice("#EXT-X-MEDIA:".length));
      if (attrs["GROUP-ID"]) mediaExtras.set(attrs["GROUP-ID"], attrs);
    } else if (line.startsWith("#EXT-X-STREAM-INF:")) {
      pending = parseAttrs(line.slice("#EXT-X-STREAM-INF:".length));
    } else if (pending && line !== "" && !line.startsWith("#")) {
      const audio = pending["AUDIO"] ?? "";
      const extras = mediaExtras.get(audio) ?? {};
      let sampleRate = atoi(firstNonEmpty(extras["SAMPLE-RATE"], extras["sample_rate"], pending["SAMPLE-RATE"]));
      let bitDepth = atoi(firstNonEmpty(extras["BIT-DEPTH"], extras["bit_depth"], pending["BIT-DEPTH"]));
      if (sampleRate === 0 || bitDepth === 0) {
        const parsed = parseAlacAudioGroup(audio);
        if (parsed) {
          if (sampleRate === 0) sampleRate = parsed.sampleRate;
          if (bitDepth === 0) bitDepth = parsed.bitDepth;
        } else {
          const m = alacGroupPattern.exec(audio);
          if (m) {
            if (sampleRate === 0) sampleRate = atoi(m[1]);
            if (bitDepth === 0) bitDepth = atoi(m[2]);
          }
        }
      }
      out.push({
        uri: resolveURL(baseURL, line),
        audio,
        codecs: pending["CODECS"] ?? "",
        bandwidth: atoi(firstNonEmpty(pending["AVERAGE-BANDWIDTH"], pending["BANDWIDTH"])),
        bitDepth,
        sampleRate,
        channels: extras["CHANNELS"] ?? "",
      });
      pending = null;
    }
  }
  return out;
}

/**
 * Exact-matches an HLS audio variant by its `AUDIO` GROUP-ID (Hiro 808076c).
 * Throws CodecNotFoundError with available groups if absent (no silent fallback).
 */
export function selectAudioGroup(variants: AudioVariant[], groupId: string): AudioVariant {
  const target = validateAudioGroupName(groupId);
  const matches = variants.filter((v) => v.audio === target);
  if (matches.length === 0) {
    const available = [...new Set(variants.map((v) => v.audio).filter(Boolean))];
    throw new CodecNotFoundError(`${target} (available: ${available.join(", ") || "none"})`);
  }
  return [...matches].sort((a, b) => b.bandwidth - a.bandwidth || b.sampleRate - a.sampleRate)[0]!;
}

export function selectAudioVariant(variants: AudioVariant[], codec: string, opts: SelectOptions = {}): AudioVariant {
  if (isAudioGroupQuality(codec)) {
    return selectAudioGroup(variants, codec);
  }
  const canonical = normalizeAudioCodec(codec);
  const patterns = codecGroupPatterns[canonical];
  if (!patterns) throw new CodecNotFoundError(codec);
  const byBandwidth = (a: AudioVariant, b: AudioVariant) => b.bandwidth - a.bandwidth;
  for (const pat of patterns) {
    const filtered = variants.filter((v) => {
      if (!pat.test(v.audio)) return false;
      if (canonical === Codec.ALAC) {
        if (opts.maxSampleRate && v.sampleRate > opts.maxSampleRate) return false;
        if (opts.maxBitDepth && v.bitDepth > opts.maxBitDepth) return false;
      }
      return true;
    });
    if (filtered.length > 0) return filtered.sort(byBandwidth)[0]!;
  }
  if (canonical === Codec.XHE) {
    const filtered = variants.filter((v) => v.codecs.toLowerCase().includes("mp4a.40.42"));
    if (filtered.length > 0) return filtered.sort(byBandwidth)[0]!;
  }
  throw new CodecNotFoundError(codec);
}

function isFairPlayKey(attrs: Record<string, string>): boolean {
  const uri = attrs["URI"] ?? "";
  if (!uri.startsWith("skd://")) return false;
  const format = attrs["KEYFORMAT"] ?? "";
  if (format !== "" && format.toLowerCase() !== FAIRPLAY_KEY_FORMAT) return false;
  const method = attrs["METHOD"] ?? "";
  if (method !== "" && method.toUpperCase() !== "SAMPLE-AES") return false;
  return true;
}

function positiveFinite(raw: string): number | null {
  const f = Number(raw.trim());
  return raw.trim() !== "" && Number.isFinite(f) && f > 0 ? f : null;
}

export function parseMediaPlaylist(body: string, baseURL: string): MediaPlaylist {
  const out: MediaPlaylist = {
    mediaURI: "",
    mapRange: null,
    headLen: 0,
    keys: [PREFETCH_KEY],
    duration: 0,
    targetDuration: 0,
    mediaSequence: 0,
    endList: false,
    segments: [],
  };
  let currentKey = "";
  let currentKeyIV = "";
  let currentMapURI = "";
  let currentMapRange: ByteRange | null = null;
  let pendingDur = 0;
  let pendingRange: ByteRange | null = null;
  let pendingPDT = "";
  let pendingDiscont = false;
  let seqOffset = 0;

  for (const line of splitLines(body)) {
    if (line === "") continue;
    if (line.startsWith("#EXT-X-TARGETDURATION:")) {
      const f = positiveFinite(line.slice("#EXT-X-TARGETDURATION:".length));
      if (f !== null) out.targetDuration = f;
    } else if (line.startsWith("#EXT-X-MEDIA-SEQUENCE:")) {
      const raw = line.slice("#EXT-X-MEDIA-SEQUENCE:".length).trim();
      if (/^\d+$/.test(raw)) out.mediaSequence = Number(raw);
    } else if (line === "#EXT-X-ENDLIST") {
      out.endList = true;
    } else if (line === "#EXT-X-DISCONTINUITY") {
      pendingDiscont = true;
    } else if (line.startsWith("#EXT-X-PROGRAM-DATE-TIME:")) {
      pendingPDT = line.slice("#EXT-X-PROGRAM-DATE-TIME:".length).trim();
    } else if (line.startsWith("#EXT-X-KEY:")) {
      const attrs = parseAttrs(line.slice("#EXT-X-KEY:".length));
      if ((attrs["METHOD"] ?? "").toUpperCase() === "NONE") {
        currentKey = "";
        currentKeyIV = "";
        continue;
      }
      if (isFairPlayKey(attrs)) {
        const uri = attrs["URI"]!;
        currentKey = uri;
        currentKeyIV = attrs["IV"] ?? "";
        if (!out.keys.includes(uri)) out.keys.push(uri);
      }
    } else if (line.startsWith("#EXT-X-MAP:")) {
      const attrs = parseAttrs(line.slice("#EXT-X-MAP:".length));
      let br: ByteRange | null = null;
      if (attrs["BYTERANGE"]) {
        try {
          br = parseByteRange(attrs["BYTERANGE"]);
        } catch {
          br = null;
        }
      }
      if (attrs["URI"]) {
        const resolved = resolveURL(baseURL, attrs["URI"]);
        currentMapURI = resolved;
        currentMapRange = br;
        if (out.mediaURI === "") {
          out.mediaURI = resolved;
          out.mapRange = br;
          if (br && (!br.hasOffset || br.offset === 0)) out.headLen = br.length;
        }
      }
    } else if (line.startsWith("#EXTINF:")) {
      const raw = line.slice("#EXTINF:".length).split(",")[0] ?? "";
      const f = positiveFinite(raw);
      if (f !== null) {
        pendingDur = f;
        out.duration += f;
      }
    } else if (line.startsWith("#EXT-X-BYTERANGE:")) {
      try {
        pendingRange = parseByteRange(line.slice("#EXT-X-BYTERANGE:".length));
      } catch {
        pendingRange = null;
      }
    } else if (line.startsWith("#")) {
      continue;
    } else {
      const segURI = resolveURL(baseURL, line);
      if (pendingRange && !pendingRange.hasOffset) {
        let resolved = false;
        for (let i = out.segments.length - 1; i >= 0; i--) {
          const s = out.segments[i]!;
          if (s.uri === segURI) {
            if (s.byteRange) pendingRange.offset = s.byteRange.offset + s.byteRange.length;
            resolved = true;
            break;
          }
        }
        if (!resolved && currentMapRange && currentMapURI === segURI) {
          pendingRange.offset = currentMapRange.offset + currentMapRange.length;
        }
      }
      out.segments.push({
        uri: segURI,
        keyURI: currentKey,
        ...(currentKeyIV ? { keyIV: currentKeyIV } : {}),
        mapURI: currentMapURI,
        mapRange: currentMapRange,
        byteRange: pendingRange,
        duration: pendingDur,
        mediaSequence: out.mediaSequence + seqOffset,
        programDateTime: pendingPDT,
        discontinuity: pendingDiscont,
      });
      seqOffset++;
      pendingDur = 0;
      pendingRange = null;
      pendingPDT = "";
      pendingDiscont = false;
    }
  }
  if (out.mediaURI === "") throw new NoMediaURIError();
  return out;
}

export function isContiguousSingleFile(media: MediaPlaylist): boolean {
  if (!media.mediaURI || !media.mapRange || media.segments.length === 0) return false;
  if (media.mapRange.hasOffset && media.mapRange.offset !== 0) return false;
  let expected = media.mapRange.length;
  for (const seg of media.segments) {
    if (seg.uri !== media.mediaURI || !seg.byteRange) return false;
    if (seg.byteRange.hasOffset && seg.byteRange.offset !== expected) return false;
    expected += seg.byteRange.length;
  }
  return true;
}
