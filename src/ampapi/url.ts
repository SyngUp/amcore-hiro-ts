// Pure-TS port of amcore-hiro-go/ampapi/url.go.

export type AppleMusicUrlType = "song" | "album" | "playlist" | "artist" | "music-video" | "station";

export interface ParsedAppleMusicUrl {
  raw: string;
  storefront: string;
  type: AppleMusicUrlType;
  id: string;
  /** The ?i= song ID of an album link, regardless of albumTrackUrlMode. */
  trackId?: string;
}

const STOREFRONT_RE = /^[a-z]{2}$/;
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
  const u = new URL(raw.trim());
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
