// Pure-TS HLS WebVTT subtitle parser, X-TIMESTAMP-MAP 90kHz rebaser,
// segment fetcher/merger, and SRT/WebVTT formatter
// (1:1 parity with amcore-hiro-go/subtitles/types.go + webvtt_fetch.go and Hiro #3).

import { fromUtf8 } from "../util/bytes.js";
import type { HttpClient } from "../net/http.js";
import { resolveURL, type ByteRange } from "./audio.js";
import type { DualTrackMasterPlaylist, MediaRendition } from "./video.js";

export type SubtitleKind = "cc" | "clcp" | "webvtt" | "tx3g";

export interface SubtitleCue {
  startMs: number;
  endMs: number;
  text: string;
}

export interface SubtitleTrack {
  language?: string;
  name?: string;
  kind?: SubtitleKind;
  forced?: boolean;
  cues: SubtitleCue[];
}

export interface WebVttOptions {
  /**
   * Paired media stream's initial presentation timestamp in milliseconds
   * (e.g. fMP4 tfdt=10000ms). Segments carrying RFC 8216 `X-TIMESTAMP-MAP`
   * are rebased via 90 kHz MPEG-TS ticks onto the 0-based output timeline.
   */
  mediaOriginMs?: number | null;
  /** Optional max duration in milliseconds to clamp cues to [0, maxDurationMs]. */
  maxDurationMs?: number;
}

interface VttTimestampMap {
  localMs: number;
  mpegts: bigint;
}

const MPEGTS_CLOCK = 90000;
const MPEGTS_MOD = 1n << 33n;
const MPEGTS_HALF = MPEGTS_MOD >> 1n;

function pad2(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

function pad3(n: number): string {
  if (n < 10) return `00${n}`;
  if (n < 100) return `0${n}`;
  return String(n);
}

function normalizeCueText(s: string): string {
  return s
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .join("\n");
}

function cleanVttLine(line: string): string {
  return line
    .replace(/<[^>]+>/g, "")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&nbsp;/g, " ")
    .replace(/&lrm;/g, "")
    .replace(/&rlm;/g, "")
    .trim();
}

export function normalizeSubtitleCues(input: readonly SubtitleCue[]): SubtitleCue[] {
  if (input.length === 0) return [];
  const cues: SubtitleCue[] = [];
  for (const raw of input) {
    const text = normalizeCueText(raw.text);
    if (!text) continue;
    const startMs = Math.max(0, Math.trunc(raw.startMs));
    const endMs = raw.endMs <= startMs ? startMs + 2000 : Math.trunc(raw.endMs);
    cues.push({ startMs, endMs, text });
  }
  cues.sort((a, b) => (a.startMs !== b.startMs ? a.startMs - b.startMs : a.endMs - b.endMs));

  const out: SubtitleCue[] = [];
  for (const c of cues) {
    if (out.length > 0) {
      const last = out[out.length - 1]!;
      if (last.text === c.text && c.startMs <= last.endMs + 50) {
        if (c.endMs > last.endMs) last.endMs = c.endMs;
        continue;
      }
      if (last.endMs > c.startMs && c.startMs > last.startMs) {
        last.endMs = c.startMs;
      }
    }
    out.push(c);
  }
  return out;
}

export function formatSubtitleSrt(cues: readonly SubtitleCue[]): string {
  const clean = normalizeSubtitleCues(cues);
  if (clean.length === 0) return "";
  const fmt = (ms: number): string => {
    let rem = Math.max(0, Math.trunc(ms));
    const h = Math.floor(rem / 3_600_000);
    rem %= 3_600_000;
    const m = Math.floor(rem / 60_000);
    rem %= 60_000;
    const s = Math.floor(rem / 1000);
    rem %= 1000;
    return `${pad2(h)}:${pad2(m)}:${pad2(s)},${pad3(rem)}`;
  };
  return clean.map((c, i) => `${i + 1}\n${fmt(c.startMs)} --> ${fmt(c.endMs)}\n${c.text}\n`).join("\n") + "\n";
}

export function formatSubtitleVtt(cues: readonly SubtitleCue[]): string {
  const clean = normalizeSubtitleCues(cues);
  if (clean.length === 0) return "";
  const fmt = (ms: number): string => {
    let rem = Math.max(0, Math.trunc(ms));
    const h = Math.floor(rem / 3_600_000);
    rem %= 3_600_000;
    const m = Math.floor(rem / 60_000);
    rem %= 60_000;
    const s = Math.floor(rem / 1000);
    rem %= 1000;
    return `${pad2(h)}:${pad2(m)}:${pad2(s)}.${pad3(rem)}`;
  };
  return "WEBVTT\n\n" + clean.map((c) => `${fmt(c.startMs)} --> ${fmt(c.endMs)}\n${c.text}\n`).join("\n") + "\n";
}

function parseVttTimestampMs(raw: string): number | null {
  const clean = raw.trim().replace(",", ".");
  const parts = clean.split(":");
  if (parts.length < 2 || parts.length > 3) return null;
  let h = 0;
  let m = 0;
  if (parts.length === 3) {
    if (!/^\d+$/.test(parts[0]!) || !/^\d+$/.test(parts[1]!)) return null;
    h = Number(parts[0]);
    m = Number(parts[1]);
  } else {
    if (!/^\d+$/.test(parts[0]!)) return null;
    m = Number(parts[0]);
  }
  const secPart = parts[parts.length - 1]!;
  const dot = secPart.indexOf(".");
  const secStr = dot >= 0 ? secPart.slice(0, dot) : secPart;
  if (!/^\d+$/.test(secStr)) return null;
  const sec = Number(secStr);
  let ms = 0;
  if (dot >= 0) {
    let frac = secPart.slice(dot + 1);
    if (!/^\d*$/.test(frac)) return null;
    frac = frac.padEnd(3, "0").slice(0, 3);
    ms = frac ? Number(frac) : 0;
  }
  return h * 3_600_000 + m * 60_000 + sec * 1000 + ms;
}

function parseVttTimingLine(line: string): { startMs: number; endMs: number } | null {
  const arrow = line.indexOf("-->");
  if (arrow < 0) return null;
  const startMs = parseVttTimestampMs(line.slice(0, arrow));
  if (startMs === null) return null;
  const rightFields = line.slice(arrow + 3).trim().split(/\s+/);
  if (rightFields.length === 0 || !rightFields[0]) return null;
  const endMs = parseVttTimestampMs(rightFields[0]);
  if (endMs === null) return null;
  return { startMs, endMs };
}

function parseXTimestampMap(line: string): VttTimestampMap | null {
  const eq = line.indexOf("=");
  if (eq < 0) return null;
  let localMs: number | null = null;
  let mpegts: bigint | null = null;
  for (const part of line.slice(eq + 1).trim().split(",")) {
    const colon = part.indexOf(":");
    if (colon < 0) continue;
    const key = part.slice(0, colon).trim().toUpperCase();
    const val = part.slice(colon + 1).trim();
    if (key === "LOCAL") {
      localMs = parseVttTimestampMs(val);
    } else if (key === "MPEGTS" && /^-?\d+$/.test(val)) {
      mpegts = BigInt(val);
    }
  }
  if (localMs === null || mpegts === null) return null;
  return { localMs, mpegts };
}

function msToMpegts90k(ms: number): bigint {
  const ticks = BigInt(Math.round((ms / 1000) * MPEGTS_CLOCK));
  return ((ticks % MPEGTS_MOD) + MPEGTS_MOD) % MPEGTS_MOD;
}

function rebaseVttMs(cueMs: number, tsMap: VttTimestampMap, mediaBase90k: bigint): number {
  const cuePts = (((tsMap.mpegts + BigInt(cueMs - tsMap.localMs) * 90n) % MPEGTS_MOD) + MPEGTS_MOD) % MPEGTS_MOD;
  let delta = ((cuePts - mediaBase90k) % MPEGTS_MOD + MPEGTS_MOD) % MPEGTS_MOD;
  if (delta >= MPEGTS_HALF) delta -= MPEGTS_MOD;
  return Math.round(Number(delta) / 90);
}

function isVttBlockStart(lines: string[], idx: number): boolean {
  if (idx < 0 || idx >= lines.length) return false;
  const trimmed = lines[idx]!.trim();
  if (!trimmed) return false;
  if (parseVttTimingLine(trimmed)) return true;
  if (trimmed.startsWith("STYLE") || trimmed.startsWith("REGION") || trimmed.startsWith("NOTE")) {
    return true;
  }
  if (idx + 1 < lines.length && parseVttTimingLine(lines[idx + 1]!.trim())) {
    return true;
  }
  return false;
}

/**
 * Parses a WebVTT document (including HLS segmented WebVTT files with
 * `X-TIMESTAMP-MAP` headers and Apple's occasional blank line after cue timing)
 * into normalized cues.
 */
export function parseWebVtt(body: string, opts: WebVttOptions = {}): SubtitleCue[] {
  const clean = body.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = clean.split("\n");
  const hasBase90k = opts.mediaOriginMs !== undefined && opts.mediaOriginMs !== null;
  const base90k = hasBase90k ? msToMpegts90k(opts.mediaOriginMs!) : 0n;
  const maxMs = opts.maxDurationMs && opts.maxDurationMs > 0 ? Math.trunc(opts.maxDurationMs) : 0;

  let tsMap: VttTimestampMap | null = null;
  const cues: SubtitleCue[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!.trim();
    if (
      !line ||
      line === "WEBVTT" ||
      line.startsWith("WEBVTT ") ||
      line.startsWith("WEBVTT\t") ||
      line.startsWith("Kind:") ||
      line.startsWith("Language:")
    ) {
      continue;
    }
    if (line.startsWith("X-TIMESTAMP-MAP")) {
      const parsed = parseXTimestampMap(line);
      if (parsed) tsMap = parsed;
      continue;
    }
    if (line.startsWith("NOTE") || line.startsWith("STYLE") || line.startsWith("REGION")) {
      while (i + 1 < lines.length && lines[i + 1]!.trim() !== "") i++;
      continue;
    }

    let timing = parseVttTimingLine(line);
    if (!timing && i + 1 < lines.length) {
      const nextTiming = parseVttTimingLine(lines[i + 1]!.trim());
      if (nextTiming) {
        timing = nextTiming;
        i++;
      }
    }
    if (!timing) continue;

    // Apple's CEA-608 WebVTT packager occasionally inserts one blank line
    // between a cue timing line and its payload text.
    if (
      i + 2 < lines.length &&
      lines[i + 1]!.trim() === "" &&
      lines[i + 2]!.trim() !== "" &&
      !isVttBlockStart(lines, i + 2)
    ) {
      i++;
    }

    const textLines: string[] = [];
    while (i + 1 < lines.length) {
      const next = lines[i + 1]!;
      if (next.trim() === "") {
        i++;
        break;
      }
      const cleaned = cleanVttLine(next);
      if (cleaned) textLines.push(cleaned);
      i++;
    }
    if (textLines.length === 0) continue;

    let startMs = timing.startMs;
    let endMs = timing.endMs;
    if (tsMap && hasBase90k) {
      startMs = rebaseVttMs(startMs, tsMap, base90k);
      endMs = rebaseVttMs(endMs, tsMap, base90k);
    }
    if (endMs <= 0) continue;
    if (startMs < 0) startMs = 0;
    if (maxMs > 0) {
      if (startMs >= maxMs) continue;
      if (endMs > maxMs) endMs = maxMs;
    }
    if (endMs <= startMs) continue;

    cues.push({ startMs, endMs, text: textLines.join("\n") });
  }
  return normalizeSubtitleCues(cues);
}

/** Parses, optionally rebases via `X-TIMESTAMP-MAP`, and deduplicates cues across HLS WebVTT segments. */
export function mergeWebVttSegments(segments: readonly string[], opts: WebVttOptions = {}): SubtitleCue[] {
  const all: SubtitleCue[] = [];
  for (const seg of segments) {
    all.push(...parseWebVtt(seg, opts));
  }
  return normalizeSubtitleCues(all);
}

/**
 * Resolves a playlist resource URL relative to `playlistURL`, inheriting signed
 * query parameters ONLY when the resolved URL shares the exact same origin
 * (prevents cross-host query/token leakage, Go #50 `9aaa466`).
 */
export function resolveSignedResourceURL(playlistURL: string, ref: string): string {
  const resolved = resolveURL(playlistURL, ref);
  try {
    const base = new URL(playlistURL);
    const target = new URL(resolved);
    if (base.search && !target.search && base.origin === target.origin) {
      target.search = base.search;
      return target.toString();
    }
  } catch {
    // Non-standard URL: keep resolved verbatim.
  }
  return resolved;
}

/** Selects the best `#EXT-X-MEDIA TYPE=SUBTITLES` rendition matching `subtitlesGroup` and optional language. */
export function selectSubtitleRendition(
  master: DualTrackMasterPlaylist,
  subtitlesGroup?: string,
  preferredLanguage?: string,
): MediaRendition | undefined {
  let subs = master.media.filter((m) => m.type === "SUBTITLES" && m.uri);
  if (subs.length === 0) return undefined;
  if (subtitlesGroup) {
    const bound = subs.filter((s) => s.groupId === subtitlesGroup);
    if (bound.length > 0) subs = bound;
  }
  const wantLang = (preferredLanguage ?? "").trim().toLowerCase();
  if (wantLang) {
    const exact = subs.find((s) => s.language.trim().toLowerCase() === wantLang);
    if (exact) return exact;
    const base = wantLang.split("-")[0]!;
    const prefix = subs.find((s) => {
      const l = s.language.trim().toLowerCase();
      return l === base || l.startsWith(`${base}-`);
    });
    if (prefix) return prefix;
  }
  return subs.find((s) => s.default) ?? subs.find((s) => s.autoselect) ?? subs[0];
}

export interface FetchWebVttOptions {
  http: HttpClient;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  /** Cap on VOD segments fetched per subtitle rendition (default 600, Hiro #3). */
  maxSegments?: number;
  webVtt?: WebVttOptions;
}

const CROSS_ORIGIN_SAFE_HEADERS = new Set([
  "user-agent",
  "accept",
  "accept-language",
]);

function sanitizeUrlForError(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    u.search = "";
    u.hash = "";
    return u.toString();
  } catch {
    return rawUrl.split(/[?#]/, 1)[0] ?? rawUrl;
  }
}

function filterHeadersForTarget(
  baseUrl: string,
  targetUrl: string,
  headers?: Record<string, string>,
): Record<string, string> {
  if (!headers) return {};
  let sameOrigin = false;
  try {
    sameOrigin = new URL(baseUrl).origin === new URL(targetUrl).origin;
  } catch {
    sameOrigin = false;
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lk = k.toLowerCase();
    if (lk === "range") continue;
    if (sameOrigin || CROSS_ORIGIN_SAFE_HEADERS.has(lk)) {
      out[k] = v;
    }
  }
  return out;
}

function parseAttrList(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  const re = /([A-Z0-9-]+)=("(?:[^"\\]|\\.)*"|[^,]*)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(raw)) !== null) {
    const k = m[1]!;
    let v = m[2]!.trim();
    if (v.startsWith('"') && v.endsWith('"')) v = v.slice(1, -1);
    out[k] = v;
  }
  return out;
}

function parseByteRangeToken(raw: string, prevEnd: number): ByteRange | null {
  const parts = raw.trim().split("@");
  const length = Number.parseInt(parts[0] ?? "", 10);
  if (!Number.isFinite(length) || length <= 0) return null;
  const offset = parts.length > 1 ? Number.parseInt(parts[1]!, 10) : prevEnd;
  if (!Number.isFinite(offset) || offset < 0) return null;
  return { offset, length, hasOffset: parts.length > 1 };
}

interface SubtitleSegmentEntry {
  uri: string;
  byteRange: ByteRange | null;
  mapURI?: string;
  mapRange: ByteRange | null;
}

/** Parses an HLS WebVTT media playlist where `#EXT-X-MAP` is optional. */
function parseSubtitleMediaPlaylist(text: string): SubtitleSegmentEntry[] {
  const lines = text.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  const out: SubtitleSegmentEntry[] = [];
  let curMapUri: string | undefined;
  let curMapRange: ByteRange | null = null;
  let pendingRange: ByteRange | null = null;
  let lastRangeEnd = 0;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith("#EXT-X-MAP:")) {
      const attrs = parseAttrList(line.slice("#EXT-X-MAP:".length));
      curMapUri = attrs.URI || undefined;
      curMapRange = attrs.BYTERANGE ? parseByteRangeToken(attrs.BYTERANGE, 0) : null;
      continue;
    }
    if (line.startsWith("#EXT-X-BYTERANGE:")) {
      pendingRange = parseByteRangeToken(line.slice("#EXT-X-BYTERANGE:".length), lastRangeEnd);
      if (pendingRange) lastRangeEnd = pendingRange.offset + pendingRange.length;
      continue;
    }
    if (line.startsWith("#")) continue;
    out.push({
      uri: line,
      byteRange: pendingRange,
      mapURI: curMapUri,
      mapRange: curMapRange,
    });
    pendingRange = null;
  }
  return out;
}

async function fetchResourceBytes(
  http: HttpClient,
  baseUrl: string,
  url: string,
  range: ByteRange | null,
  headers?: Record<string, string>,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  const reqHeaders = filterHeadersForTarget(baseUrl, url, headers);
  if (range) {
    reqHeaders["Range"] = `bytes=${range.offset}-${range.offset + range.length - 1}`;
  }
  const resp = await http.do({ method: "GET", url, headers: reqHeaders, signal });
  if (resp.status < 200 || resp.status >= 300) {
    throw new Error(`hls: subtitle fetch HTTP ${resp.status} for ${sanitizeUrlForError(url)}`);
  }
  return resp.body;
}

/** Downloads raw WebVTT segment text(s) for an HLS subtitle playlist or direct `.vtt` URL. */
export async function fetchHlsWebVttSegments(
  playlistURL: string,
  opts: FetchWebVttOptions,
): Promise<string[]> {
  const cleanUrl = playlistURL.trim();
  if (!cleanUrl) return [];
  const rawBody = fromUtf8(
    await fetchResourceBytes(opts.http, cleanUrl, cleanUrl, null, opts.headers, opts.signal),
  );
  if (rawBody.replace(/^\uFEFF/, "").trimStart().startsWith("WEBVTT")) {
    return [rawBody];
  }
  const allSegs = parseSubtitleMediaPlaylist(rawBody);
  if (allSegs.length === 0) return [];

  const maxSegments = Math.max(1, opts.maxSegments ?? 600);
  const segs = allSegs.slice(0, maxSegments);
  const mapCache = new Map<string, string>();
  const out: string[] = [];

  for (const seg of segs) {
    let headerText = "";
    if (seg.mapURI) {
      const mapUrl = resolveSignedResourceURL(cleanUrl, seg.mapURI);
      const cacheKey = seg.mapRange ? `${mapUrl}@${seg.mapRange.offset}:${seg.mapRange.length}` : mapUrl;
      const cached = mapCache.get(cacheKey);
      if (cached !== undefined) {
        headerText = cached;
      } else {
        const mb = await fetchResourceBytes(opts.http, cleanUrl, mapUrl, seg.mapRange, opts.headers, opts.signal);
        headerText = fromUtf8(mb).replace(/^\uFEFF/, "").replace(/[\r\n]+$/, "");
        mapCache.set(cacheKey, headerText);
      }
    }
    const segUrl = resolveSignedResourceURL(cleanUrl, seg.uri);
    const sb = await fetchResourceBytes(opts.http, cleanUrl, segUrl, seg.byteRange, opts.headers, opts.signal);
    if (sb.byteLength === 0 && headerText && !seg.byteRange) continue;
    const text = fromUtf8(sb).replace(/^\uFEFF/, "");
    out.push(headerText ? `${headerText}\n\n${text}` : text);
  }
  return out;
}

/** Downloads, optionally rebases via `X-TIMESTAMP-MAP`, and merges an HLS WebVTT rendition. */
export async function fetchHlsWebVtt(
  playlistURL: string,
  opts: FetchWebVttOptions,
): Promise<SubtitleCue[]> {
  const segments = await fetchHlsWebVttSegments(playlistURL, opts);
  if (segments.length === 0) return [];
  return mergeWebVttSegments(segments, opts.webVtt);
}
