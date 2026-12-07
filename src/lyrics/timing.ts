// Player-side lyrics resolution, CJK-aware SpreadWords, language detection, and lookup
// (1:1 port of amcore-hiro-go/lyrics/timing.go).

import { selectLocalizedTrack } from "./lrc.js";
import type { LyricsDocument, ResolvedLine, Word } from "./types.js";

const CJK_RE = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}]/u;
const KANA_RE = /[\p{Script=Hiragana}\p{Script=Katakana}]/u;

export function spreadWords(text: string, startMs: number, endMs: number): Word[] {
  const tokens: string[] = [];
  let cur = "";
  const flush = (): void => {
    if (cur.length > 0) {
      tokens.push(cur);
      cur = "";
    }
  };
  for (const ch of text) {
    if (/\s/.test(ch)) {
      if (cur.length > 0) {
        cur += " ";
        flush();
      }
    } else if (CJK_RE.test(ch)) {
      flush();
      tokens.push(ch);
    } else {
      cur += ch;
    }
  }
  flush();
  if (tokens.length === 0) return [];

  let total = 0;
  const counts = tokens.map((tok) => {
    const n = [...tok.trim()].length;
    total += n;
    return n;
  });
  const denom = Math.max(total, 1);
  const span = Math.trunc((endMs - startMs) * 0.85);
  const out: Word[] = [];
  let at = startMs;
  for (let i = 0; i < tokens.length; i++) {
    const d = Math.trunc((span * counts[i]!) / denom);
    out.push({ text: tokens[i]!, startMs: at, endMs: at + d });
    at += d;
  }
  return out;
}

export function resolveLines(doc: LyricsDocument | null, language = ""): ResolvedLine[] {
  if (!doc || doc.lines.length === 0) return [];

  const replacements = selectLocalizedTrack(doc.replacements, language);
  const translations = selectLocalizedTrack(doc.translations, language);
  const transliterations = doc.transliterations[0];

  const out: ResolvedLine[] = [];
  for (const l of doc.lines) {
    let text = l.text;
    let words = l.words;
    let behind = l.background;

    if (replacements && l.key) {
      const rep = replacements.lines.get(l.key);
      if (rep && rep.mainText) {
        text = rep.mainText;
        words = rep.words;
        behind = rep.background;
      }
    }

    text = text.trim();
    if (!text) {
      text = words.map((w) => w.text).join("").trim();
    }
    if (!text) continue;

    let tr = "";
    if (translations && l.key) {
      tr = translations.lines.get(l.key)?.text ?? "";
    }
    if (!tr) tr = l.inlineTranslation;
    if (tr.toLowerCase() === text.toLowerCase()) tr = "";

    let pronunciation = "";
    let pronounced: Word[] = [];
    if (transliterations && l.key) {
      const entry = transliterations.lines.get(l.key);
      const cand = entry?.mainText.trim() ?? "";
      if (cand && cand.toLowerCase() !== text.toLowerCase()) {
        pronunciation = cand;
        if (entry && entry.words.length > 0) {
          pronounced = entry.words.map((w) => ({ ...w }));
        }
      }
    }

    const behindCopy = behind.map((b) =>
      b.startMs === 0 && b.endMs === 0 ? { ...b, startMs: l.startMs, endMs: l.endMs } : { ...b },
    );

    out.push({
      key: l.key,
      agent: l.agent,
      other: l.other,
      atMs: l.startMs,
      endMs: l.endMs,
      text,
      translation: tr,
      pronunciation,
      words: words.map((w) => ({ ...w })),
      pronounced,
      behind: behindCopy,
      sung: words.length > 0,
    });
  }

  out.sort((a, b) => a.atMs - b.atMs);

  for (let i = 0; i < out.length; i++) {
    const rl = out[i]!;
    if (rl.endMs <= rl.atMs) {
      rl.endMs = rl.atMs + 6000;
      if (i + 1 < out.length) {
        rl.endMs = Math.min(rl.endMs, out[i + 1]!.atMs);
      }
    }
    if (rl.words.length === 0) {
      rl.words = spreadWords(rl.text, rl.atMs, rl.endMs);
    }
    if (rl.pronounced.length === 0 && rl.pronunciation) {
      rl.pronounced = spreadWords(rl.pronunciation, rl.atMs, rl.endMs);
    }
  }
  return out;
}

export function detectLanguage(lines: ResolvedLine[]): string {
  for (const l of lines) {
    for (const ch of l.text) {
      if (KANA_RE.test(ch) && ch !== "\u30FC" && ch !== "\u30FB") return "ja";
    }
  }
  return "";
}

export function isStill(lines: ResolvedLine[]): boolean {
  return lines.length > 1 && lines[lines.length - 1]!.atMs === 0;
}

export function indexAt(lines: ResolvedLine[], posMs: number): number {
  let lo = 0;
  let hi = lines.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (lines[mid]!.atMs > posMs) hi = mid;
    else lo = mid + 1;
  }
  return lo - 1;
}
