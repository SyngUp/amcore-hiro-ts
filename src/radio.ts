// Apple Music live-radio protocol primitives (aligned with amcore-hiro-go/radio.go).

export const RADIO_KEY_URI_PREFIX = "skd://linear/";
export const RADIO_FPS_URL = "https://linear.tv.apple.com/v1/radio/streaming-key-delivery";
export const RADIO_PLAY_ASSETS_URL = "https://amp-api.music.apple.com/v1/play/assets";
export const RADIO_KEY_SYSTEM = "com.apple.fps";
export const RADIO_DEFAULT_EVENT = "beats1";
export const RADIO_PLAY_KEY_FORMAT = "web";

export interface RadioStationInfo {
  stationId: string;
  name: string;
  storefront: string;
  isLive: boolean;
  kind: string;
  playParams: Record<string, unknown>;
  url?: string;
  providerName?: string;
  artworkUrl?: string;
  supportedDrms?: string[];
}

export interface RadioAsset {
  hlsUrl: string;
  keyServerUrl: string;
  certUrl: string;
  raw?: Record<string, unknown>;
}

export function isRadioKeyUri(keyUri: string): boolean {
  return keyUri.startsWith(RADIO_KEY_URI_PREFIX);
}

/**
 * Normalizes an Apple Music station URL, ra.* ID, or bare numeric ID into (stationId, optionalStorefront).
 */
export function normalizeStationId(raw: string): { stationId: string; storefront: string } {
  const s = raw.trim();
  if (!s) throw new Error("radio: empty station identifier");

  if (s.includes("://")) {
    const u = new URL(s);
    const segs = u.pathname.split("/").filter(Boolean);
    const idx = segs.indexOf("station");
    if (idx < 0 || idx + 1 >= segs.length) {
      throw new Error(`radio: URL "${raw}" is not a station link`);
    }
    const storefront = idx > 0 && segs[idx - 1]!.length === 2 ? segs[idx - 1]!.toLowerCase() : "";
    const { stationId } = normalizeStationId(segs[segs.length - 1]!);
    return { stationId, storefront };
  }

  if (/^\d+$/.test(s)) {
    return { stationId: `ra.${s}`, storefront: "" };
  }
  if (/^ra\.[A-Za-z0-9._-]+$/.test(s)) {
    return { stationId: s, storefront: "" };
  }
  throw new Error(`radio: invalid station identifier "${raw}"`);
}

export function encodeRadioPlayParams(
  playParams: Record<string, unknown>,
  keyFormat = RADIO_PLAY_KEY_FORMAT,
): string {
  const keys = Object.keys(playParams)
    .filter((k) => !(k === "keyFormat" && keyFormat !== ""))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const params = new URLSearchParams();
  for (const k of keys) {
    const v = playParams[k];
    if (v === null || v === undefined) continue;
    params.set(k, typeof v === "boolean" ? (v ? "true" : "false") : String(v));
  }
  if (keyFormat) params.set("keyFormat", keyFormat);
  return params.toString();
}

export function extractRadioCertUrl(asset: Record<string, unknown>): string {
  if (typeof asset.fairPlayKeyCertificateUrl === "string" && asset.fairPlayKeyCertificateUrl.trim()) {
    return asset.fairPlayKeyCertificateUrl.trim();
  }
  for (const [k, v] of Object.entries(asset)) {
    if (typeof v !== "string") continue;
    const low = k.toLowerCase();
    if (low.includes("cert") && !low.includes("widevine") && !low.includes("playready")) {
      const trimmed = v.trim();
      if (trimmed.startsWith("https://")) return trimmed;
    }
  }
  return "";
}
