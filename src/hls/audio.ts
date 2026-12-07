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
        const m = alacGroupPattern.exec(audio);
        if (m) {
          if (sampleRate === 0) sampleRate = atoi(m[1]);
          if (bitDepth === 0) bitDepth = atoi(m[2]);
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

export function selectAudioVariant(variants: AudioVariant[], codec: string, opts: SelectOptions = {}): AudioVariant {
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
        continue;
      }
      if (isFairPlayKey(attrs)) {
        const uri = attrs["URI"]!;
        currentKey = uri;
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
