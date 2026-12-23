// Structured Apple Music TTML & plain-text lyrics AST (aligned with amcore-hiro-go/lyrics).
// All timestamps are in milliseconds (non-negative numbers).

export type TimingMode = "word" | "line" | "none";

export class EmptyLyricsError extends Error {
  constructor() {
    super("lyrics: empty document");
    this.name = "EmptyLyricsError";
  }
}

export class NoSyncLyricsError extends Error {
  constructor() {
    super("no synchronised lyrics");
    this.name = "NoSyncLyricsError";
  }
}

export interface Agent {
  id: string;
  type: string;
}

export interface Word {
  startMs: number;
  endMs: number;
  text: string;
}

export interface TextSegment {
  text: string;
  startMs: number;
  endMs: number;
  hasBegin: boolean;
  hasEnd: boolean;
  background: boolean;
}

export interface LocalizedLine {
  text: string;
  mainText: string;
  words: Word[];
  background: Word[];
  segments: TextSegment[];
}

export interface LocalizedTrack {
  lang: string;
  type: string;
  lines: Map<string, LocalizedLine>;
}

export interface LyricLine {
  key: string;
  agent: string;
  other: boolean;
  startMs: number;
  endMs: number;
  hasBegin: boolean;
  hasEnd: boolean;
  text: string;
  fullText: string;
  words: Word[];
  sung: boolean;
  background: Word[];
  inlineTranslation: string;
  segments: TextSegment[];
}

export interface LyricsDocument {
  /** Local name of the XML root element (e.g. "tt"), empty for plain-text documents. */
  rootTag?: string;
  timing: TimingMode;
  language: string;
  agents: Agent[];
  songwriters: string[];
  lines: LyricLine[];
  translations: LocalizedTrack[];
  replacements: LocalizedTrack[];
  transliterations: LocalizedTrack[];
  plainText: boolean;
  rawPlainText: string;
}

export interface ResolvedLine {
  key: string;
  agent: string;
  other: boolean;
  atMs: number;
  endMs: number;
  text: string;
  translation: string;
  pronunciation: string;
  words: Word[];
  pronounced: Word[];
  behind: Word[];
  sung: boolean;
}

export interface LRCOptions {
  wordTiming?: boolean;
  translation?: boolean;
  pronunciation?: boolean;
  language?: string;
  scriptLanguage?: string;
  applyReplacements?: boolean;
}
