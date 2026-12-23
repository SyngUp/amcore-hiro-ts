// LRC, Enhanced LRC (ELRC), SRT, and plain-text converters (1:1 parity with amcore-hiro-go/lyrics/lrc.go).

import { collapseSpace, parseTTML, parseTimestampMs } from "./ttml.js";
import {
  EmptyLyricsError,
  NoSyncLyricsError,
  type LRCOptions,
  type LocalizedTrack,
  type LyricsDocument,
  type TextSegment,
} from "./types.js";

function pad2(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

function pad3(n: number): string {
  if (n < 10) return `00${n}`;
  if (n < 100) return `0${n}`;
  return String(n);
}

/** Formats milliseconds as LRC "MM:SS.cc" (centiseconds truncated, matching Apple Music / amdl). */
export function formatLrcTime(ms: number): string {
  const clamped = Math.max(0, Math.trunc(ms));
  const totalSec = Math.floor(clamped / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  const cs = Math.floor((clamped % 1000) / 10);
  return `${pad2(mins)}:${pad2(secs)}.${pad2(cs)}`;
}

export function formatLrcTimeRaw(raw: string): string {
  return formatLrcTime(parseTimestampMs(raw));
}

export function formatLineStamp(ms: number): string {
  return `[${formatLrcTime(ms)}]`;
}

export function formatSrtTime(ms: number): string {
  const clamped = Math.max(0, Math.trunc(ms));
  const hours = Math.floor(clamped / 3_600_000);
  const mins = Math.floor((clamped % 3_600_000) / 60_000);
  const secs = Math.floor((clamped % 60_000) / 1000);
  const remMs = clamped % 1000;
  return `${pad2(hours)}:${pad2(mins)}:${pad2(secs)},${pad3(remMs)}`;
}

export function selectLocalizedTrack(
  tracks: LocalizedTrack[],
  langPrefix?: string,
): LocalizedTrack | undefined {
  if (tracks.length === 0) return undefined;
  const prefix = (langPrefix ?? "").trim().toLowerCase();
  if (!prefix) return tracks[0];

  for (const t of tracks) {
    const lang = t.lang.trim().toLowerCase();
    if (lang === prefix || lang.startsWith(`${prefix}-`)) return t;
  }
  const dash = prefix.indexOf("-");
  if (dash > 0) {
    const base = prefix.slice(0, dash);
    for (const t of tracks) {
      const lang = t.lang.trim().toLowerCase();
      if (lang === base || lang.startsWith(`${base}-`)) return t;
    }
  }
  return undefined;
}

function formatSegments(fallbackText: string, segments: TextSegment[], wordTiming: boolean): string {
  if (!wordTiming || !segments.some((s) => s.hasBegin)) {
    return fallbackText;
  }
  let lastTimedIdx = -1;
  for (let i = 0; i < segments.length; i++) {
    if (segments[i]!.hasBegin) lastTimedIdx = i;
  }
  let headRaw = "";
  let tailRaw = "";
  let lastStart = 0;
  let maxEnd = 0;
  let hasStart = false;
  let hasEnd = false;

  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!;
    if (i > lastTimedIdx) {
      tailRaw += seg.text;
      continue;
    }
    if (!seg.hasBegin) {
      headRaw += seg.text;
      continue;
    }
    // Keep inline ELRC timestamps monotonically non-decreasing even when
    // overlapping background vocals (x-bg) start earlier than preceding main vocals.
    let emittedStart = seg.startMs;
    if (hasStart && emittedStart < lastStart) {
      emittedStart = lastStart;
    }
    lastStart = emittedStart;
    hasStart = true;

    headRaw += `<${formatLrcTime(emittedStart)}>${seg.text}`;
    if (seg.hasEnd) {
      const end = Math.max(seg.endMs, emittedStart);
      if (!hasEnd || end > maxEnd) {
        maxEnd = end;
        hasEnd = true;
      }
    }
  }

  let line = collapseSpace(headRaw);
  if (hasEnd) {
    if (hasStart && maxEnd < lastStart) maxEnd = lastStart;
    line += `<${formatLrcTime(maxEnd)}>`;
  }
  const tailClean = collapseSpace(tailRaw);
  if (tailClean) {
    const headEndsSpace = headRaw.length > 0 && /\s$/.test(headRaw);
    const tailStartsSpace = /^\s/.test(tailRaw);
    line += headEndsSpace || tailStartsSpace ? ` ${tailClean}` : tailClean;
  }
  return line;
}

export function formatLRC(doc: LyricsDocument | null, opts: LRCOptions = {}): string {
  if (!doc) throw new EmptyLyricsError();
  if (doc.plainText) return doc.rawPlainText;
  if (doc.timing === "none") {
    return doc.lines
      .map((l) => l.fullText || l.text)
      .filter((t) => t !== "")
      .join("\n");
  }

  const replacementTrack = opts.applyReplacements
    ? selectLocalizedTrack(doc.replacements, opts.language)
    : undefined;
  const translationTrack = opts.translation
    ? selectLocalizedTrack(doc.translations, opts.language)
    : undefined;
  const pronunciationTrack = opts.pronunciation
    ? selectLocalizedTrack(doc.transliterations, opts.scriptLanguage)
    : undefined;

  const sortedLines = [...doc.lines].sort((a, b) => a.startMs - b.startMs);

  const out: string[] = [];
  for (const l of sortedLines) {
    let fullText = l.fullText;
    let segments = l.segments;
    if (replacementTrack && l.key) {
      const rep = replacementTrack.lines.get(l.key);
      if (rep && rep.text) {
        fullText = rep.text;
        segments = rep.segments;
      }
    }
    if (!fullText) continue;
    if (!l.hasBegin) throw new NoSyncLyricsError();

    const prefix = `[${formatLrcTime(l.startMs)}]`;
    out.push(prefix + formatSegments(fullText, segments, Boolean(opts.wordTiming)));

    if (opts.translation) {
      let tr = "";
      if (translationTrack && l.key) {
        tr = translationTrack.lines.get(l.key)?.text ?? "";
      }
      if (!tr) tr = l.inlineTranslation;
      if (tr && tr.toLowerCase() !== fullText.toLowerCase()) {
        out.push(prefix + tr);
      }
    }

    if (opts.pronunciation && pronunciationTrack && l.key) {
      const rom = pronunciationTrack.lines.get(l.key);
      if (rom && rom.text && rom.text.toLowerCase() !== fullText.toLowerCase()) {
        out.push(prefix + formatSegments(rom.text, rom.segments, Boolean(opts.wordTiming)));
      }
    }
  }

  return out.join("\n");
}

export function toLRC(raw: string, opts: LRCOptions = {}): string {
  return formatLRC(parseTTML(raw), opts);
}

export function formatSRT(doc: LyricsDocument | null, opts: Pick<LRCOptions, "language" | "translation" | "applyReplacements"> = {}): string {
  if (!doc) throw new EmptyLyricsError();
  const replacementTrack = opts.applyReplacements
    ? selectLocalizedTrack(doc.replacements, opts.language)
    : undefined;
  const translationTrack = opts.translation
    ? selectLocalizedTrack(doc.translations, opts.language)
    : undefined;

  const entries: string[] = [];
  const timed = doc.lines.filter((l) => (l.fullText || l.text) && l.hasBegin);
  for (let i = 0; i < timed.length; i++) {
    const l = timed[i]!;
    let text = l.fullText || l.text;
    if (replacementTrack && l.key) {
      const rep = replacementTrack.lines.get(l.key);
      if (rep?.text) text = rep.text;
    }
    const endMs =
      l.hasEnd && l.endMs > l.startMs
        ? l.endMs
        : i + 1 < timed.length
          ? Math.min(l.startMs + 6000, timed[i + 1]!.startMs)
          : l.startMs + 6000;

    let body = text;
    if (opts.translation) {
      const tr = (translationTrack && l.key ? translationTrack.lines.get(l.key)?.text : "") || l.inlineTranslation;
      if (tr && tr.toLowerCase() !== text.toLowerCase()) body += `\n${tr}`;
    }
    entries.push(`${entries.length + 1}\n${formatSrtTime(l.startMs)} --> ${formatSrtTime(endMs)}\n${body}`);
  }
  return entries.join("\n\n");
}

export function toSRT(raw: string, opts?: Pick<LRCOptions, "language" | "translation" | "applyReplacements">): string {
  return formatSRT(parseTTML(raw), opts);
}

export function formatPlainText(doc: LyricsDocument | null): string {
  if (!doc) return "";
  if (doc.plainText) return doc.rawPlainText;
  return doc.lines
    .map((l) => l.fullText || l.text)
    .filter((t) => t !== "")
    .join("\n");
}

export const LYRICS_FORMATS = ["plain", "txt", "lrc", "elrc", "karaoke", "srt", "ttml"] as const;
export type LyricsFormat = (typeof LYRICS_FORMATS)[number];

/**
 * Convenience renderer matching Hiro's `render_lyrics`: converts raw TTML into
 * `plain`/`txt`, `lrc`, `elrc`/`karaoke`, `srt`, or passthrough `ttml`.
 */
export function renderLyrics(rawTtml: string, format: LyricsFormat = "plain", opts: LRCOptions = {}): string {
  const req = format.trim().toLowerCase() as LyricsFormat;
  if (!(LYRICS_FORMATS as readonly string[]).includes(req)) {
    throw new Error(`lyrics: unsupported format "${format}"`);
  }
  if (req === "ttml") return rawTtml;
  const doc = parseTTML(rawTtml);
  if (req === "plain" || req === "txt") return formatPlainText(doc);
  if (req === "srt") return formatSRT(doc, opts);
  if (req === "elrc" || req === "karaoke") return formatLRC(doc, { ...opts, wordTiming: true });
  return formatLRC(doc, { ...opts, wordTiming: false });
}

/** Returns the sidecar filename corresponding to `audioPath` and `format` (Hiro `lyrics_sidecar_name`). */
export function lyricsSidecarName(audioPath: string, format: LyricsFormat = "lrc"): string {
  const req = format.trim().toLowerCase() as LyricsFormat;
  const extMap: Record<LyricsFormat, string> = {
    plain: ".txt",
    txt: ".txt",
    lrc: ".lrc",
    elrc: ".lrc",
    karaoke: ".lrc",
    srt: ".srt",
    ttml: ".ttml",
  };
  const ext = extMap[req];
  if (!ext) throw new Error(`lyrics: unsupported format "${format}"`);
  const clean = audioPath.trim();
  if (!clean) return `lyrics${ext}`;
  const lastSlash = Math.max(clean.lastIndexOf("/"), clean.lastIndexOf("\\"));
  const dot = clean.lastIndexOf(".");
  const stem = dot > lastSlash ? clean.slice(0, dot) : clean;
  return `${stem || "lyrics"}${ext}`;
}
