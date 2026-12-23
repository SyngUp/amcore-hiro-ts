// Pure-TS Apple Music URL, ISRC, batch manifest, storefront & artwork URL helpers
// (aligned with amcore-hiro-go/ampapi/url.go and Hiro hiro/urls.py + hiro/live.py).

export type AppleMusicUrlType = "song" | "album" | "playlist" | "artist" | "music-video" | "station" | "isrc";

export interface ParsedAppleMusicUrl {
  raw: string;
  storefront: string;
  type: AppleMusicUrlType;
  id: string;
  /** The ?i= song ID of an album link, regardless of albumTrackUrlMode. */
  trackId?: string;
}

const STOREFRONT_RE = /^[a-z]{2}$/;
const ISRC_RE = /^[A-Z]{2}[A-Z0-9]{3}[0-9]{7}$/;
const ALLOWED_HOSTS = new Set([
  "music.apple.com",
  "beta.music.apple.com",
  "classical.music.apple.com",
]);
const VALID_TYPES = new Set<AppleMusicUrlType>([
  "song",
  "album",
  "playlist",
  "artist",
  "music-video",
  "station",
]);

export function parseAppleMusicUrl(
  raw: string,
  albumTrackUrlMode: "song" | "album" = "song",
): ParsedAppleMusicUrl {
  if (albumTrackUrlMode !== "song" && albumTrackUrlMode !== "album") {
    throw new Error(`invalid albumTrackUrlMode "${albumTrackUrlMode}" (expected "song" or "album")`);
  }
  const trimmed = raw.trim();
  if (trimmed.toLowerCase().startsWith("isrc:")) {
    const code = trimmed.slice(5).trim().toUpperCase();
    if (!ISRC_RE.test(code)) {
      throw new Error(`invalid ISRC code "${code}"`);
    }
    return { raw, storefront: "", type: "isrc", id: code };
  }

  const u = new URL(trimmed);
  const host = u.hostname.toLowerCase();
  if (!ALLOWED_HOSTS.has(host)) {
    throw new Error(`unsupported Apple Music host "${u.hostname}"`);
  }
  const parts = u.pathname.replace(/^\/+|\/+$/g, "").split("/");
  if (parts.length < 3) {
    throw new Error("invalid Apple Music URL");
  }
  const storefront = parts[0]!.toLowerCase();
  if (!STOREFRONT_RE.test(storefront)) {
    throw new Error(`invalid storefront "${storefront}"`);
  }
  const kind = parts[1]! as AppleMusicUrlType;
  if (!VALID_TYPES.has(kind)) {
    throw new Error(`unsupported Apple Music URL type "${parts[1]!}"`);
  }
  if (host === "classical.music.apple.com" && (kind === "music-video" || kind === "station")) {
    throw new Error(`unsupported Apple Music Classical URL type "${kind}"`);
  }
  const id = parts[parts.length - 1]!;
  if (kind === "album") {
    const songId = u.searchParams.get("i") ?? "";
    if (songId && albumTrackUrlMode === "song") {
      return { raw, storefront, type: "song", id: songId, trackId: songId };
    }
    return { raw, storefront, type: "album", id, trackId: songId || undefined };
  }
  return { raw, storefront, type: kind, id };
}

/** Parses a newline-separated batch manifest file (skipping blanks and `#` comments). */
export function parseBatchManifest(text: string): string[] {
  const out: string[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    out.push(line);
  }
  return out;
}

// Numeric Apple Storefront ID -> ISO-3166-1 alpha-2 country code.
const STOREFRONT_ID_TO_COUNTRY: Record<string, string> = {
  "143441": "us",
  "143444": "gb",
  "143460": "au",
  "143455": "ca",
  "143461": "nz",
  "143449": "ie",
  "143442": "fr",
  "143443": "de",
  "143445": "at",
  "143459": "ch",
  "143450": "it",
  "143454": "es",
  "143453": "pt",
  "143503": "br",
  "143452": "nl",
  "143446": "be",
  "143451": "lu",
  "143447": "fi",
  "143456": "se",
  "143457": "no",
  "143458": "dk",
  "143448": "gr",
  "143462": "jp",
  "143463": "hk",
  "143515": "mo",
  "143470": "tw",
  "143465": "cn",
  "143466": "kr",
  "143464": "sg",
  "143467": "in",
  "143468": "mx",
  "143469": "ru",
  "143471": "vn",
  "143472": "za",
  "143473": "my",
  "143474": "ph",
  "143475": "th",
  "143476": "id",
  "143478": "pl",
  "143479": "sa",
  "143480": "tr",
  "143481": "ae",
  "143482": "hu",
  "143483": "cl",
  "143489": "cz",
  "143491": "il",
  "143492": "ua",
  "143501": "co",
  "143505": "ar",
  "143507": "pe",
  "143516": "eg",
  "143561": "ng",
};

const STOREFRONT_PRIMARY_LANGUAGE: Record<string, string> = {
  us: "en-US", gb: "en-GB", au: "en-AU", ca: "en-CA", nz: "en-NZ", ie: "en-IE",
  fr: "fr-FR", de: "de-DE", at: "de-AT", ch: "de-CH", it: "it-IT", es: "es-ES",
  pt: "pt-PT", br: "pt-BR", nl: "nl-NL", be: "nl-BE", lu: "fr-LU", fi: "fi-FI",
  se: "sv-SE", no: "nb-NO", dk: "da-DK", gr: "el-GR", jp: "ja-JP", hk: "zh-HK",
  mo: "zh-MO", tw: "zh-TW", cn: "zh-CN", kr: "ko-KR", sg: "en-SG", in: "en-IN",
  mx: "es-MX", tr: "tr-TR", ru: "ru-RU", vn: "vi-VN", za: "en-ZA", my: "ms-MY",
  ph: "en-PH", th: "th-TH", id: "id-ID", pl: "pl-PL", sa: "ar-SA", ae: "ar-AE",
  hu: "hu-HU", cl: "es-CL", cz: "cs-CZ", il: "he-IL", ua: "uk-UA", co: "es-CO",
  ar: "es-AR", pe: "es-PE", eg: "ar-EG", ng: "en-NG",
};

/** Converts either a 2-letter country code ("jp") or Storefront header ("143462-1,31") to alpha-2 country code. */
export function storefrontCountryCode(storefront?: string | null, fallback = "us"): string {
  const s = (storefront ?? "").trim().toLowerCase();
  if (!s) return fallback;
  if (STOREFRONT_RE.test(s)) return s;
  const numId = s.split(/[-,]/)[0] ?? "";
  return STOREFRONT_ID_TO_COUNTRY[numId] ?? fallback;
}

/** Returns the primary catalog language for a storefront from an offline lookup table. */
export function storefrontLanguage(storefront?: string | null, fallback = "en-US"): string {
  const code = storefrontCountryCode(storefront, "");
  if (!code) return fallback;
  return STOREFRONT_PRIMARY_LANGUAGE[code] ?? fallback;
}

/** Returns `{ language, warning }` for a storefront, flagging offline fallbacks. */
export function resolveStorefrontLanguage(
  storefront?: string | null,
  fallback = "en-US",
): { language: string; warning?: string } {
  const code = storefrontCountryCode(storefront, "");
  if (!code) {
    return {
      language: fallback,
      warning: `unknown storefront "${storefront ?? ""}"; falling back to language ${fallback}`,
    };
  }
  const language = STOREFRONT_PRIMARY_LANGUAGE[code];
  if (!language) {
    return {
      language: fallback,
      warning: `storefront "${code}" has no offline language mapping; falling back to ${fallback}`,
    };
  }
  return { language };
}

const MAX_ARTWORK_TOKEN = "10000x0w-999";
const ORIGINAL_SIZE_TOKEN = "0x0ss";
const ARTWORK_THUMB_RE = /^https?:\/\/is\d-ssl\.mzstatic\.com\/image\/thumb/i;
const ARTWORK_ORIGINAL_BASE = "https://a5.mzstatic.com/us/r1000/0";
const LOOKUP_ARTWORK_DIM_RE = /\/\d+x\d+([a-zA-Z0-9._-]+)$/;

export interface FormatArtworkOptions {
  size?: number | "max" | "original" | "0x0ss";
  maxWidth?: number;
  maxHeight?: number;
  variant?: "" | "max" | "original" | "0x0ss";
  /** Optional JPEG quality suffix (1–100, e.g. 85 -> `600x600bb-85.jpg`, Go #51). */
  quality?: number;
  /** Output image format extension ("jpg" | "png" | "webp"). Default "jpg". */
  format?: "jpg" | "png" | "webp";
}

/**
 * Expands an Apple Music artwork URL template (`{w}x{h}bb.{f}`) or lookup URL.
 * Supports:
 * - `variant: "max"` (`10000x0w-999`)
 * - `variant: "original"` (un-resampled master on a5.mzstatic.com, Hiro 697784e)
 * - `variant: "0x0ss"` or `size: "0x0ss"` (original resolution via `0x0ss`, Go #51)
 * - `quality` JPEG quality suffix (`-85`, Go #51)
 */
export function formatArtworkUrl(template: string, opts: FormatArtworkOptions = {}): string {
  const url = (template ?? "").trim();
  if (!url) return "";
  const ext = (opts.format ?? "jpg").trim().toLowerCase() || "jpg";
  const qSuffix =
    opts.quality !== undefined && Number.isFinite(opts.quality) && opts.quality >= 1 && opts.quality <= 100 && ext === "jpg"
      ? `-${Math.trunc(opts.quality)}`
      : "";
  let mode = (opts.variant ?? "").trim().toLowerCase();
  if (typeof opts.size === "string") {
    const sLow = opts.size.trim().toLowerCase();
    if (sLow === "max" || sLow === "original" || sLow === "0x0ss") mode = sLow;
  }
  if (mode === "original") {
    const rewritten = url.replace(ARTWORK_THUMB_RE, ARTWORK_ORIGINAL_BASE);
    if (rewritten === url) return url;
    const idx = rewritten.lastIndexOf("/");
    return idx > 0 ? rewritten.slice(0, idx) : rewritten;
  }
  if (mode === "0x0ss") {
    const token = `${ORIGINAL_SIZE_TOKEN}${qSuffix}.${ext}`;
    if (url.includes("{w}x{h}")) {
      return url.replace(/\{w\}x\{h\}[^/?#]*/i, token);
    }
    const m = LOOKUP_ARTWORK_DIM_RE.exec(url);
    if (m) return `${url.slice(0, m.index)}/${token}`;
    return url;
  }
  if (mode === "max") {
    const token = `${MAX_ARTWORK_TOKEN}.${ext}`;
    if (url.includes("{w}x{h}")) {
      return url.replace(/\{w\}x\{h\}[^/?#]*/i, token);
    }
    const m = LOOKUP_ARTWORK_DIM_RE.exec(url);
    if (m) return `${url.slice(0, m.index)}/${token}`;
    return url;
  }
  const target = typeof opts.size === "number" && opts.size > 0 ? Math.trunc(opts.size) : 600;
  const w = opts.maxWidth && opts.maxWidth > 0 ? Math.min(target, opts.maxWidth) : target;
  const h = opts.maxHeight && opts.maxHeight > 0 ? Math.min(target, opts.maxHeight) : target;
  if (url.includes("{w}") || url.includes("{h}") || url.includes("{f}")) {
    return url
      .replace(/\{w\}/gi, String(w))
      .replace(/\{h\}/gi, String(h))
      .replace(/\{f\}/gi, ext)
      .replace(new RegExp(`\\.${ext}$`, "i"), `${qSuffix}.${ext}`);
  }
  const m = LOOKUP_ARTWORK_DIM_RE.exec(url);
  if (m) {
    const tail = qSuffix ? m[1]!.replace(/\.(jpg|jpeg)$/i, `${qSuffix}.jpg`) : m[1]!;
    return `${url.slice(0, m.index)}/${w}x${h}${tail}`;
  }
  return url;
}
