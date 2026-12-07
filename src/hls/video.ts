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
