// Apple XML plist 1.0 encoder/decoder, byte-compatible with amcore-hiro-go/internal/plist.
// Zero DOMParser dependency (runs identically in Web Workers, Service Workers, and Node).

import { fromB64, toB64 } from "./bytes.js";

export class PlistReal {
  readonly value: number;
  constructor(value: number) {
    this.value = value;
  }
}

export type PlistValue =
  | string
  | number
  | bigint
  | boolean
  | Uint8Array
  | Date
  | PlistReal
  | PlistValue[]
  | PlistDict;

export interface PlistDict {
  [key: string]: PlistValue;
}

const XML_HEADER = '<?xml version="1.0" encoding="UTF-8"?>\n';
const PLIST_HEADER =
  '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n';

function escapeText(s: string): string {
  let out = "";
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    switch (ch) {
      case '"':
        out += "&#34;";
        continue;
      case "'":
        out += "&#39;";
        continue;
      case "&":
        out += "&amp;";
        continue;
      case "<":
        out += "&lt;";
        continue;
      case ">":
        out += "&gt;";
        continue;
      case "\t":
        out += "&#x9;";
        continue;
      case "\n":
        out += "&#xA;";
        continue;
      case "\r":
        out += "&#xD;";
        continue;
    }
    const valid =
      c === 0x09 ||
      c === 0x0a ||
      c === 0x0d ||
      (c >= 0x20 && c <= 0xd7ff) ||
      (c >= 0xe000 && c <= 0xfffd) ||
      (c >= 0x10000 && c <= 0x10ffff);
    out += valid ? ch : "\uFFFD";
  }
  return out;
}

function formatFloat(x: number): string {
  if (Number.isNaN(x)) return "NaN";
  if (!Number.isFinite(x)) return x > 0 ? "+Inf" : "-Inf";
  if (x === 0) return Object.is(x, -0) ? "-0" : "0";
  const exp = Math.floor(Math.log10(Math.abs(x)));
  if (exp < -4 || exp >= 21) {
    const [m, e] = x.toExponential().split("e");
    const en = Number(e);
    const sign = en < 0 ? "-" : "+";
    const digits = String(Math.abs(en)).padStart(2, "0");
    return `${m}e${sign}${digits}`;
  }
  return String(x);
}

function encodeValue(out: string[], v: PlistValue, depth: number): void {
  const ind = "\t".repeat(depth);
  if (typeof v === "string") {
    out.push(`${ind}<string>${escapeText(v)}</string>\n`);
  } else if (typeof v === "boolean") {
    out.push(`${ind}${v ? "<true/>" : "<false/>"}\n`);
  } else if (typeof v === "bigint") {
    out.push(`${ind}<integer>${v.toString()}</integer>\n`);
  } else if (typeof v === "number") {
    if (Number.isInteger(v)) out.push(`${ind}<integer>${v}</integer>\n`);
    else out.push(`${ind}<real>${formatFloat(v)}</real>\n`);
  } else if (v instanceof PlistReal) {
    out.push(`${ind}<real>${formatFloat(v.value)}</real>\n`);
  } else if (v instanceof Uint8Array) {
    out.push(`${ind}<data>\n`);
    const enc = toB64(v);
    for (let i = 0; i < enc.length; i += 76) out.push(`${ind}${enc.slice(i, i + 76)}\n`);
    out.push(`${ind}</data>\n`);
  } else if (v instanceof Date) {
    out.push(`${ind}<date>${v.toISOString().replace(/\.\d{3}Z$/, "Z")}</date>\n`);
  } else if (Array.isArray(v)) {
    if (v.length === 0) {
      out.push(`${ind}<array/>\n`);
      return;
    }
    out.push(`${ind}<array>\n`);
    for (const e of v) encodeValue(out, e, depth + 1);
    out.push(`${ind}</array>\n`);
  } else if (v && typeof v === "object") {
    const keys = Object.keys(v).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    if (keys.length === 0) {
      out.push(`${ind}<dict/>\n`);
      return;
    }
    out.push(`${ind}<dict>\n`);
    for (const k of keys) {
      out.push(`${ind}\t<key>${escapeText(k)}</key>\n`);
      encodeValue(out, v[k]!, depth + 1);
    }
    out.push(`${ind}</dict>\n`);
  } else {
    throw new Error(`plist: unsupported value ${String(v)}`);
  }
}

export function plistEncode(v: PlistValue): string {
  const out: string[] = [XML_HEADER, PLIST_HEADER, '<plist version="1.0">\n'];
  encodeValue(out, v, 0);
  out.push("</plist>\n");
  return out.join("");
}

type Tok =
  | { k: "open"; name: string; selfClose: boolean }
  | { k: "close"; name: string }
  | { k: "text"; text: string };

function decodeEntities(s: string): string {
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
    const cp = e[1] === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
    return String.fromCodePoint(cp);
  });
}

function* tokenize(src: string): Generator<Tok> {
  let i = 0;
  const n = src.length;
  while (i < n) {
    const lt = src.indexOf("<", i);
    if (lt < 0) {
      yield { k: "text", text: decodeEntities(src.slice(i)) };
      return;
    }
    if (lt > i) yield { k: "text", text: decodeEntities(src.slice(i, lt)) };
    if (src.startsWith("<!--", lt)) {
      const e = src.indexOf("-->", lt + 4);
      if (e < 0) throw new Error("plist: unterminated comment");
      i = e + 3;
    } else if (src.startsWith("<![CDATA[", lt)) {
      const e = src.indexOf("]]>", lt + 9);
      if (e < 0) throw new Error("plist: unterminated CDATA");
      yield { k: "text", text: src.slice(lt + 9, e) };
      i = e + 3;
    } else if (src.startsWith("<?", lt)) {
      const e = src.indexOf("?>", lt + 2);
      if (e < 0) throw new Error("plist: unterminated processing instruction");
      i = e + 2;
    } else if (src.startsWith("<!", lt)) {
      let depth = 0;
      let j = lt + 2;
      for (; j < n; j++) {
        const c = src[j];
        if (c === "[") depth++;
        else if (c === "]") depth--;
        else if (c === ">" && depth <= 0) break;
      }
      i = j + 1;
    } else {
      const gt = src.indexOf(">", lt + 1);
      if (gt < 0) throw new Error("plist: unterminated tag");
      let body = src.slice(lt + 1, gt).trim();
      if (body.startsWith("/")) {
        yield { k: "close", name: body.slice(1).trim() };
      } else {
        const selfClose = body.endsWith("/");
        if (selfClose) body = body.slice(0, -1).trim();
        const sp = body.search(/\s/);
        yield { k: "open", name: sp < 0 ? body : body.slice(0, sp), selfClose };
      }
      i = gt + 1;
    }
  }
}

class Parser {
  private it: Generator<Tok>;
  private peeked: Tok | undefined;

  constructor(src: string) {
    this.it = tokenize(src);
  }

  next(): Tok | undefined {
    if (this.peeked) {
      const t = this.peeked;
      this.peeked = undefined;
      return t;
    }
    const r = this.it.next();
    return r.done ? undefined : r.value;
  }

  nextOpen(): Extract<Tok, { k: "open" }> | Extract<Tok, { k: "close" }> {
    for (;;) {
      const t = this.next();
      if (!t) throw new Error("plist: unexpected EOF");
      if (t.k === "text") continue;
      return t;
    }
  }

  text(tag: string, selfClose: boolean): string {
    if (selfClose) return "";
    let s = "";
    for (;;) {
      const t = this.next();
      if (!t) throw new Error(`plist: unexpected EOF in <${tag}>`);
      if (t.k === "text") s += t.text;
      else if (t.k === "close" && t.name === tag) return s;
    }
  }

  element(tag: string, selfClose: boolean): PlistValue {
    switch (tag) {
      case "dict": {
        const out: PlistDict = {};
        if (selfClose) return out;
        for (;;) {
          const t = this.nextOpen();
          if (t.k === "close") {
            if (t.name === "dict") return out;
            continue;
          }
          if (t.name !== "key") throw new Error(`plist: expected <key> in <dict>, got <${t.name}>`);
          const key = this.text("key", t.selfClose);
          const v = this.nextOpen();
          if (v.k === "close") throw new Error(`plist: missing value for key ${key}`);
          out[key] = this.element(v.name, v.selfClose);
        }
      }
      case "array": {
        const out: PlistValue[] = [];
        if (selfClose) return out;
        for (;;) {
          const t = this.nextOpen();
          if (t.k === "close") {
            if (t.name === "array") return out;
            continue;
          }
          out.push(this.element(t.name, t.selfClose));
        }
      }
      case "string":
        return this.text("string", selfClose);
      case "integer": {
        const s = this.text("integer", selfClose).trim();
        if (!/^[+-]?(0x[0-9a-fA-F]+|\d+)$/.test(s)) throw new Error(`plist: invalid integer ${s}`);
        const neg = s.startsWith("-");
        const big = BigInt(s.replace(/^[+-]/, ""));
        const v = neg ? -big : big;
        return v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)
          ? Number(v)
          : v;
      }
      case "real": {
        const s = this.text("real", selfClose).trim();
        const f = Number(s);
        if (Number.isNaN(f) && s !== "NaN") throw new Error(`plist: invalid real ${s}`);
        return new PlistReal(f);
      }
      case "true":
        if (!selfClose) this.text("true", false);
        return true;
      case "false":
        if (!selfClose) this.text("false", false);
        return false;
      case "data":
        return fromB64(this.text("data", selfClose));
      case "date": {
        const d = new Date(this.text("date", selfClose).trim());
        if (Number.isNaN(d.getTime())) throw new Error("plist: invalid date");
        return d;
      }
      default:
        throw new Error(`plist: unknown element <${tag}>`);
    }
  }
}

export function plistDecode(xml: string | Uint8Array): PlistValue {
  const src = typeof xml === "string" ? xml : new TextDecoder().decode(xml);
  const p = new Parser(src);
  for (;;) {
    const t = p.next();
    if (!t) throw new Error("plist: empty document");
    if (t.k !== "open") continue;
    if (t.name === "plist") {
      const c = p.nextOpen();
      if (c.k === "close") throw new Error("plist: empty <plist>");
      return p.element(c.name, c.selfClose);
    }
    return p.element(t.name, t.selfClose);
  }
}

export function plistDecodeDict(xml: string | Uint8Array): PlistDict {
  const v = plistDecode(xml);
  if (
    !v ||
    typeof v !== "object" ||
    Array.isArray(v) ||
    v instanceof Uint8Array ||
    v instanceof Date ||
    v instanceof PlistReal
  ) {
    throw new Error("plist: expected root dict");
  }
  return v as PlistDict;
}

export function plistNumber(v: PlistValue | undefined): number | undefined {
  if (typeof v === "number") return v;
  if (typeof v === "bigint") return Number(v);
  if (v instanceof PlistReal) return v.value;
  if (typeof v === "string" && v.trim() !== "" && !Number.isNaN(Number(v))) return Number(v);
  return undefined;
}
