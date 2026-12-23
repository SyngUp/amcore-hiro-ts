// Pure-TS zero-DOM Apple Music TTML parser (1:1 semantics with amcore-hiro-go/lyrics/ttml.go).

import {
  EmptyLyricsError,
  type Agent,
  type LocalizedLine,
  type LocalizedTrack,
  type LyricLine,
  type LyricsDocument,
  type TextSegment,
  type TimingMode,
  type Word,
} from "./types.js";

const APPLE_LYRICS_NS = "http://music.apple.com/lyric-ttml-internal";
const TTML_META_NS = "http://www.w3.org/ns/ttml#metadata";
const XML_NS = "http://www.w3.org/XML/1998/namespace";

export function isTTML(raw: string): boolean {
  return raw.trimStart().startsWith("<");
}

export function ttmlSidecar(raw: string): string {
  if (!isTTML(raw)) return "";
  try {
    const doc = parseTTML(raw);
    if (doc.rootTag !== "tt" || doc.timing === "none" || !doc.lines.some((l) => l.hasBegin)) {
      return "";
    }
    return raw;
  } catch {
    return "";
  }
}

function parseNonNegInt(raw: string): number {
  const s = raw.trim();
  if (!/^\d+$/.test(s)) throw new Error(`lyrics: invalid integer "${raw}"`);
  return Number(s);
}

function parseScaledDecimalMs(raw: string, unitMs: number): number {
  const s = raw.trim();
  if (!s) throw new Error("lyrics: empty decimal");
  const dot = s.indexOf(".");
  const intPart = dot >= 0 ? s.slice(0, dot) : s;
  const fracPart = dot >= 0 ? s.slice(dot + 1) : "";
  const whole = intPart ? parseNonNegInt(intPart) : 0;
  if (!intPart && dot < 0) throw new Error("lyrics: empty decimal");
  let fracMs = 0;
  if (fracPart) {
    if (!/^\d+$/.test(fracPart)) throw new Error(`lyrics: invalid fractional digits "${fracPart}"`);
    let scale = unitMs;
    for (let i = 0; i < fracPart.length && scale >= 1; i++) {
      scale /= 10;
      fracMs += (fracPart.charCodeAt(i) - 48) * scale;
    }
  }
  return Math.trunc(whole * unitMs + fracMs);
}

/**
 * Parses a TTML timestamp ("1.5", "1.5s", "1500ms", "01:02.25", "01:02:03.456")
 * into exact milliseconds without float drift.
 */
export function parseTimestampMs(raw: string): number {
  let s = raw.trim();
  if (!s) throw new Error("lyrics: empty timestamp");
  if (s.endsWith("ms")) {
    return parseScaledDecimalMs(s.slice(0, -2), 1);
  }
  if (s.endsWith("h")) {
    return parseScaledDecimalMs(s.slice(0, -1), 3_600_000);
  }
  if (s.endsWith("m")) {
    return parseScaledDecimalMs(s.slice(0, -1), 60_000);
  }
  if (s.endsWith("s")) s = s.slice(0, -1);
  const parts = s.split(":");
  if (parts.length > 3) throw new Error(`lyrics: invalid timestamp "${raw}"`);
  let hours = 0;
  let minutes = 0;
  if (parts.length === 3) {
    hours = parseNonNegInt(parts[0]!);
    minutes = parseNonNegInt(parts[1]!);
  } else if (parts.length === 2) {
    minutes = parseNonNegInt(parts[0]!);
  }
  const secMs = parseScaledDecimalMs(parts[parts.length - 1]!, 1000);
  return hours * 3_600_000 + minutes * 60_000 + secMs;
}

// --- Zero-DOM strict XML parser ---

interface XmlContent {
  text?: string;
  node?: XmlNode;
}

interface XmlNode {
  tag: string; // local tag name
  attrs: Map<string, string>; // both prefixed ("itunes:timing") and namespace-expanded ("http://...:timing")
  content: XmlContent[];
  children: XmlNode[];
}

function decodeXmlEntities(s: string): string {
  return s.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos);/g, (_m, e: string) => {
    switch (e) {
      case "amp":
        return "&";
      case "lt":
        return "<";
      case "gt":
        return ">";
      case "quot":
        return '"';
      case "apos":
        return "'";
    }
    const cp = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
    return Number.isFinite(cp) ? String.fromCodePoint(cp) : "";
  });
}

function localName(raw: string): string {
  const colon = raw.indexOf(":");
  return colon >= 0 ? raw.slice(colon + 1) : raw;
}

function parseAttributes(
  raw: string,
  nsScopes: Map<string, string>[],
): { attrs: Map<string, string>; scope: Map<string, string> } {
  const scope = new Map<string, string>(nsScopes[nsScopes.length - 1]);
  const rawPairs: [string, string][] = [];
  const attrRe = /([^\s=/>]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m: RegExpExecArray | null;
  while ((m = attrRe.exec(raw)) !== null) {
    const k = m[1]!;
    const v = decodeXmlEntities(m[2] ?? m[3] ?? "");
    rawPairs.push([k, v]);
    if (k === "xmlns") scope.set("", v);
    else if (k.startsWith("xmlns:")) scope.set(k.slice(6), v);
  }
  const attrs = new Map<string, string>();
  for (const [k, v] of rawPairs) {
    if (k === "xmlns" || k.startsWith("xmlns:")) continue;
    attrs.set(k, v);
    const colon = k.indexOf(":");
    if (colon > 0) {
      const prefix = k.slice(0, colon);
      const local = k.slice(colon + 1);
      const ns = prefix === "xml" ? XML_NS : scope.get(prefix);
      if (ns) attrs.set(`${ns}:${local}`, v);
    }
  }
  return { attrs, scope };
}

function parseXmlTree(src: string): XmlNode | null {
  const stack: XmlNode[] = [];
  const nsScopes: Map<string, string>[] = [new Map([["xml", XML_NS]])];
  let root: XmlNode | null = null;
  let i = 0;
  const n = src.length;

  while (i < n) {
    const lt = src.indexOf("<", i);
    if (lt < 0) {
      const txt = decodeXmlEntities(src.slice(i));
      if (stack.length > 0 && txt) stack[stack.length - 1]!.content.push({ text: txt });
      else if (txt.trim() !== "") throw new Error("lyrics: unexpected text outside root XML element");
      break;
    }
    if (lt > i) {
      const txt = decodeXmlEntities(src.slice(i, lt));
      if (stack.length > 0 && txt) stack[stack.length - 1]!.content.push({ text: txt });
      else if (txt.trim() !== "") throw new Error("lyrics: unexpected text outside root XML element");
    }

    if (src.startsWith("<!--", lt)) {
      const end = src.indexOf("-->", lt + 4);
      if (end < 0) throw new Error("lyrics: unterminated XML comment");
      i = end + 3;
      continue;
    }
    if (src.startsWith("<![CDATA[", lt)) {
      const end = src.indexOf("]]>", lt + 9);
      if (end < 0) throw new Error("lyrics: unterminated CDATA");
      if (stack.length > 0) stack[stack.length - 1]!.content.push({ text: src.slice(lt + 9, end) });
      i = end + 3;
      continue;
    }
    if (src.startsWith("<?", lt)) {
      const end = src.indexOf("?>", lt + 2);
      if (end < 0) throw new Error("lyrics: unterminated XML declaration");
      i = end + 2;
      continue;
    }
    if (src.startsWith("<!", lt)) {
      const end = src.indexOf(">", lt + 2);
      if (end < 0) throw new Error("lyrics: unterminated DOCTYPE");
      i = end + 1;
      continue;
    }

    // Find closing '>' outside quoted attribute values.
    let gt = -1;
    let quote = "";
    for (let j = lt + 1; j < n; j++) {
      const ch = src[j]!;
      if (quote) {
        if (ch === quote) quote = "";
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === ">") {
        gt = j;
        break;
      }
    }
    if (gt < 0) throw new Error("lyrics: unterminated XML tag");

    const inner = src.slice(lt + 1, gt).trim();
    i = gt + 1;

    if (inner.startsWith("/")) {
      const closeTag = localName(inner.slice(1).trim());
      if (stack.length === 0 || stack[stack.length - 1]!.tag !== closeTag) {
        throw new Error(`lyrics: mismatched closing tag </${closeTag}>`);
      }
      stack.pop();
      nsScopes.pop();
      continue;
    }

    const selfClose = inner.endsWith("/");
    const body = selfClose ? inner.slice(0, -1).trim() : inner;
    const sp = body.search(/\s/);
    const rawTag = sp < 0 ? body : body.slice(0, sp);
    const attrStr = sp < 0 ? "" : body.slice(sp + 1);
    const { attrs, scope } = parseAttributes(attrStr, nsScopes);

    const node: XmlNode = {
      tag: localName(rawTag),
      attrs,
      content: [],
      children: [],
    };
    if (stack.length === 0) {
      if (root !== null) throw new Error("lyrics: multiple root XML elements");
      root = node;
    } else {
      const parent = stack[stack.length - 1]!;
      parent.children.push(node);
      parent.content.push({ node });
    }
    if (!selfClose) {
      stack.push(node);
      nsScopes.push(scope);
    }
  }

  if (stack.length !== 0) {
    throw new Error(`lyrics: unclosed XML element <${stack[stack.length - 1]!.tag}>`);
  }
  return root;
}

function xmlAttr(node: XmlNode | null, ...names: string[]): string {
  if (!node) return "";
  for (const name of names) {
    const direct = node.attrs.get(name);
    if (direct !== undefined) return direct;
    if (name.startsWith("itunes:")) {
      const v = node.attrs.get(`${APPLE_LYRICS_NS}:${name.slice(7)}`);
      if (v !== undefined) return v;
    } else if (name.startsWith("ttm:")) {
      const v = node.attrs.get(`${TTML_META_NS}:${name.slice(4)}`);
      if (v !== undefined) return v;
    } else if (name.startsWith("xml:")) {
      const v = node.attrs.get(`${XML_NS}:${name.slice(4)}`);
      if (v !== undefined) return v;
    }
  }
  return "";
}

function findXmlNodes(root: XmlNode | null, tag: string): XmlNode[] {
  const out: XmlNode[] = [];
  const walk = (n: XmlNode | null): void => {
    if (!n) return;
    if (n.tag === tag) out.push(n);
    for (const c of n.children) walk(c);
  };
  walk(root);
  return out;
}

function bodyParagraphs(root: XmlNode | null): XmlNode[] {
  const out: XmlNode[] = [];
  const walk = (n: XmlNode | null, inBody: boolean): void => {
    if (!n) return;
    const nextInBody = inBody || n.tag === "body";
    if (nextInBody && n.tag === "p") {
      out.push(n);
      return;
    }
    for (const c of n.children) walk(c, nextInBody);
  };
  walk(root, false);
  return out;
}

function nodeRawText(node: XmlNode | null): string {
  if (!node) return "";
  let s = "";
  const walk = (n: XmlNode): void => {
    for (const item of n.content) {
      if (item.node) walk(item.node);
      else if (item.text) s += item.text;
    }
  };
  walk(node);
  return s;
}

function preferredXmlText(node: XmlNode): string {
  const t = xmlAttr(node, "text");
  return t !== "" ? t : nodeRawText(node);
}

export function collapseSpace(s: string): string {
  return s.trim().replace(/\s+/g, " ");
}

function hasWhitespace(s: string): boolean {
  return /[\s]/.test(s);
}

function hasTimedChildSpan(node: XmlNode): boolean {
  for (const child of node.children) {
    if (child.tag === "span" && xmlAttr(child, "begin") !== "") return true;
    if (hasTimedChildSpan(child)) return true;
  }
  return false;
}

function trimTrailingWordSpace(words: Word[]): void {
  if (words.length === 0) return;
  const last = words[words.length - 1]!;
  last.text = last.text.replace(/[ \t\r\n]+$/, "");
}

function unbracketWords(words: Word[]): Word[] {
  if (words.length === 0) return [];
  const out = words.map((w) => ({ ...w }));
  out[0]!.text = out[0]!.text.replace(/^[(\uFF08]+/, "");
  out[out.length - 1]!.text = out[out.length - 1]!.text.replace(/[)\uFF09]+$/, "");
  return out;
}

interface InlineResult {
  mainText: string;
  fullText: string;
  words: Word[];
  background: Word[];
  inlineTranslation: string;
  segments: TextSegment[];
}

function extractInlineContent(node: XmlNode): InlineResult {
  const textAttr = xmlAttr(node, "text");
  if (textAttr !== "") {
    const collapsed = collapseSpace(textAttr);
    return {
      mainText: collapsed,
      fullText: collapsed,
      words: [],
      background: [],
      inlineTranslation: "",
      segments: [{ text: textAttr, startMs: 0, endMs: 0, hasBegin: false, hasEnd: false, background: false }],
    };
  }

  let mainBuf = "";
  let fullBuf = "";
  const mainWords: Word[] = [];
  const bgWords: Word[] = [];
  const segments: TextSegment[] = [];
  let inlineTranslation = "";

  const appendSpaceToLast = (words: Word[], s: string): void => {
    if (words.length > 0 && hasWhitespace(s) && !words[words.length - 1]!.text.endsWith(" ")) {
      words[words.length - 1]!.text += " ";
    }
  };

  const walk = (n: XmlNode, inBg: boolean): void => {
    for (const item of n.content) {
      if (!item.node) {
        const txt = item.text ?? "";
        if (inBg) {
          fullBuf += txt;
          appendSpaceToLast(bgWords, txt);
        } else {
          mainBuf += txt;
          fullBuf += txt;
          appendSpaceToLast(mainWords, txt);
        }
        segments.push({ text: txt, startMs: 0, endMs: 0, hasBegin: false, hasEnd: false, background: inBg });
        continue;
      }

      const child = item.node;
      const role = xmlAttr(child, "ttm:role", "role").toLowerCase();
      if (role === "x-translation") {
        const tr = collapseSpace(preferredXmlText(child));
        if (tr) inlineTranslation = inlineTranslation ? `${inlineTranslation} ${tr}` : tr;
        continue;
      }

      const childBg = inBg || role === "x-bg";
      const beginStr = xmlAttr(child, "begin");
      if (child.tag === "span" && beginStr !== "" && !hasTimedChildSpan(child)) {
        const startMs = parseTimestampMs(beginStr);
        const endStr = xmlAttr(child, "end");
        const hasEnd = endStr !== "";
        const endMs = hasEnd ? parseTimestampMs(endStr) : 0;
        const txt = preferredXmlText(child);
        fullBuf += txt;
        if (childBg) {
          bgWords.push({ startMs, endMs, text: txt });
        } else {
          mainBuf += txt;
          mainWords.push({ startMs, endMs, text: txt });
        }
        segments.push({ text: txt, startMs, endMs, hasBegin: true, hasEnd, background: childBg });
        continue;
      }

      if (role === "x-bg" && !hasTimedChildSpan(child)) {
        const txt = preferredXmlText(child);
        fullBuf += txt;
        const clean = collapseSpace(txt);
        if (clean) bgWords.push({ startMs: 0, endMs: 0, text: clean });
        segments.push({ text: txt, startMs: 0, endMs: 0, hasBegin: false, hasEnd: false, background: true });
        continue;
      }

      walk(child, childBg);
    }
  };

  walk(node, false);
  trimTrailingWordSpace(mainWords);
  trimTrailingWordSpace(bgWords);

  const fullText = collapseSpace(fullBuf);
  const mainCollapsed = collapseSpace(mainBuf);
  if (!mainCollapsed) {
    return {
      mainText: fullText,
      fullText,
      words: bgWords,
      background: [],
      inlineTranslation,
      segments,
    };
  }
  return {
    mainText: mainCollapsed,
    fullText,
    words: mainWords,
    background: unbracketWords(bgWords),
    inlineTranslation,
    segments,
  };
}

class SingerTracker {
  private first = "";
  private readonly groups = new Set<string>();

  constructor(agents: Agent[]) {
    for (const a of agents) {
      if (!a.id) continue;
      if (a.type.toLowerCase() !== "person") this.groups.add(a.id);
      else if (!this.first) this.first = a.id;
    }
  }

  isOther(agent: string): boolean {
    if (!this.first && agent) this.first = agent;
    return Boolean(agent && this.first && agent !== this.first && !this.groups.has(agent));
  }
}

function parseLocalizedTrack(node: XmlNode): LocalizedTrack {
  const lines = new Map<string, LocalizedLine>();
  for (const textNode of findXmlNodes(node, "text")) {
    const key = xmlAttr(textNode, "for", "itunes:for");
    if (!key || lines.has(key)) continue;
    const parsed = extractInlineContent(textNode);
    lines.set(key, {
      text: parsed.fullText,
      mainText: parsed.mainText,
      words: parsed.words,
      background: parsed.background,
      segments: parsed.segments,
    });
  }
  return {
    lang: xmlAttr(node, "xml:lang", "lang"),
    type: xmlAttr(node, "type"),
    lines,
  };
}

function parseTimingMode(v: string): TimingMode | "" {
  switch (v.trim().toLowerCase()) {
    case "word":
      return "word";
    case "line":
      return "line";
    case "none":
      return "none";
    default:
      return "";
  }
}

export function parseTTML(raw: string): LyricsDocument {
  if (!isTTML(raw)) {
    const trimmed = raw.trim();
    const lines: LyricLine[] = [];
    if (trimmed) {
      for (const l of trimmed.replace(/\r\n/g, "\n").split("\n")) {
        const t = l.trim();
        if (t) {
          lines.push({
            key: "",
            agent: "",
            other: false,
            startMs: 0,
            endMs: 0,
            hasBegin: false,
            hasEnd: false,
            text: t,
            fullText: t,
            words: [],
            sung: false,
            background: [],
            inlineTranslation: "",
            segments: [],
          });
        }
      }
    }
    return {
      timing: "none",
      language: "",
      agents: [],
      songwriters: [],
      lines,
      translations: [],
      replacements: [],
      transliterations: [],
      plainText: true,
      rawPlainText: trimmed,
    };
  }

  const root = parseXmlTree(raw);
  if (!root) throw new EmptyLyricsError();

  let timing = parseTimingMode(xmlAttr(root, "itunes:timing", "timing"));
  const language = xmlAttr(root, "xml:lang", "lang");
  const agents: Agent[] = [];
  for (const a of findXmlNodes(root, "agent")) {
    const id = xmlAttr(a, "xml:id", "id");
    if (id) agents.push({ id, type: xmlAttr(a, "type") });
  }
  const songwriters: string[] = [];
  for (const sw of findXmlNodes(root, "songwriter")) {
    const name = collapseSpace(nodeRawText(sw));
    if (name) songwriters.push(name);
  }

  const translations: LocalizedTrack[] = [];
  const replacements: LocalizedTrack[] = [];
  for (const trGroup of findXmlNodes(root, "translations")) {
    for (const trNode of findXmlNodes(trGroup, "translation")) {
      const track = parseLocalizedTrack(trNode);
      if (track.lines.size === 0) continue;
      if (track.type.toLowerCase() === "replacement") replacements.push(track);
      else translations.push(track);
    }
  }

  const transliterations: LocalizedTrack[] = [];
  for (const tlGroup of findXmlNodes(root, "transliterations")) {
    for (const tlNode of findXmlNodes(tlGroup, "transliteration")) {
      const track = parseLocalizedTrack(tlNode);
      if (track.lines.size > 0) transliterations.push(track);
    }
  }

  const singers = new SingerTracker(agents);
  const lines: LyricLine[] = [];
  let anyWordTimed = false;

  for (const p of bodyParagraphs(root)) {
    const parsed = extractInlineContent(p);
    if (!parsed.fullText && !parsed.mainText && parsed.words.length === 0) continue;

    const agent = xmlAttr(p, "ttm:agent", "agent");
    let startMs = 0;
    let hasBegin = false;
    const beginStr = xmlAttr(p, "begin");
    if (beginStr) {
      startMs = parseTimestampMs(beginStr);
      hasBegin = true;
    } else {
      for (const seg of parsed.segments) {
        if (seg.hasBegin) {
          startMs = seg.startMs;
          hasBegin = true;
          break;
        }
      }
    }

    const endStr = xmlAttr(p, "end");
    const hasEnd = endStr !== "";
    const endMs = hasEnd ? parseTimestampMs(endStr) : 0;

    for (const bg of parsed.background) {
      if (bg.startMs === 0 && bg.endMs === 0) {
        bg.startMs = startMs;
        bg.endMs = endMs;
      }
    }

    const sung = parsed.words.length > 0;
    if (sung) anyWordTimed = true;

    lines.push({
      key: xmlAttr(p, "itunes:key", "key"),
      agent,
      other: singers.isOther(agent),
      startMs,
      endMs,
      hasBegin,
      hasEnd,
      text: parsed.mainText,
      fullText: parsed.fullText,
      words: parsed.words,
      sung,
      background: parsed.background,
      inlineTranslation: parsed.inlineTranslation,
      segments: parsed.segments,
    });
  }

  if (!timing) {
    timing = anyWordTimed ? "word" : "line";
  }

  return {
    rootTag: root.tag,
    timing,
    language,
    agents,
    songwriters,
    lines,
    translations,
    replacements,
    transliterations,
    plainText: false,
    rawPlainText: "",
  };
}
