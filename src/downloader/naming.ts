// Safe filename/path sanitization and template rendering for downloaded tracks & sidecars.

const ILLEGAL_CHARS_RE = /[<>:"/\\|?*\u0000-\u001f]/g;
const WINDOWS_RESERVED_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;

export interface NamingFields {
  title?: string;
  artist?: string;
  albumArtist?: string;
  album?: string;
  genre?: string;
  track?: number;
  disc?: number;
  year?: string;
  codec?: string;
  sampleRate?: number;
  bitDepth?: number;
  quality?: string;
  id?: string;
  ext?: string;
}

const ALLOWED_TEMPLATE_FIELDS = new Set([
  "title",
  "artist",
  "albumArtist",
  "album_artist",
  "album",
  "genre",
  "track",
  "disc",
  "year",
  "codec",
  "sampleRate",
  "bitDepth",
  "quality",
  "id",
  "adam_id",
  "ext",
]);

/** Validates a path/filename template and rejects unknown placeholder names (Hiro validate_name_template). */
export function validatePathTemplate(template: string): string {
  if (typeof template !== "string" || !template.trim()) {
    throw new Error("downloader: filename template must not be empty");
  }
  const re = /\{([^}]+)\}/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(template)) !== null) {
    const rawKey = m[1]!.split(":")[0]!;
    if (!ALLOWED_TEMPLATE_FIELDS.has(rawKey)) {
      throw new Error(
        `downloader: unknown placeholder "{${rawKey}}" in filename template (allowed: ${[...ALLOWED_TEMPLATE_FIELDS].join(", ")})`,
      );
    }
  }
  return template;
}

/** Sanitizes a single path segment so it is valid on macOS, Linux, Windows, and OPFS. */
export function sanitizePathSegment(raw: string, maxLen = 180): string {
  let s = raw
    .normalize("NFC")
    .replace(ILLEGAL_CHARS_RE, "_")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/^[.\s]+|[.\s]+$/g, "");
  if (!s) s = "Unknown";
  if (WINDOWS_RESERVED_RE.test(s)) s = `_${s}`;
  if (s.length > maxLen) {
    s = s.slice(0, maxLen).trim().replace(/\.+$/g, "");
  }
  return s || "Unknown";
}

function formatNumber(n: number | undefined, padWidth?: number): string {
  if (!n || !Number.isFinite(n) || n <= 0) return "";
  const s = String(Math.trunc(n));
  return padWidth && padWidth > s.length ? s.padStart(padWidth, "0") : s;
}

export const DEFAULT_TRACK_TEMPLATE = "{track:02} - {title}.{ext}";
export const DEFAULT_ALBUM_PATH_TEMPLATE = "{albumArtist}/{album}/{track:02} - {title}.{ext}";

/**
 * Renders a filename or slash-separated relative path template.
 * Supports `{title}`, `{artist}`, `{albumArtist}`/`{album_artist}`, `{album}`, `{genre}`,
 * `{track}`, `{track:02}`, `{disc}`, `{disc:02}`, `{year}`, `{codec}`, `{sampleRate}`,
 * `{bitDepth}`, `{quality}`, `{id}`/`{adam_id}`, `{ext}`.
 */
export function renderPathTemplate(template: string, fields: NamingFields): string {
  const year = fields.year ? fields.year.slice(0, 4) : "";
  const albumArtist = fields.albumArtist || fields.artist || "Unknown Artist";
  const values: Record<string, string> = {
    title: fields.title || fields.id || "Untitled",
    artist: fields.artist || fields.albumArtist || "Unknown Artist",
    albumArtist,
    album_artist: albumArtist,
    album: fields.album || "Unknown Album",
    genre: fields.genre || "",
    year,
    codec: fields.codec || "",
    sampleRate: fields.sampleRate ? String(fields.sampleRate) : "",
    bitDepth: fields.bitDepth ? String(fields.bitDepth) : "",
    quality: fields.quality || "",
    id: fields.id || "",
    adam_id: fields.id || "",
    ext: (fields.ext || "m4a").replace(/^\./, ""),
  };

  const segments = template.split("/").filter((seg) => seg.trim() !== "");
  const rendered = segments.map((seg) => {
    const raw = seg.replace(/\{([a-zA-Z_]+)(?::0(\d+))?\}/g, (_m, key: string, pad?: string) => {
      if (key === "track") return formatNumber(fields.track, pad ? Number(pad) : undefined);
      if (key === "disc") return formatNumber(fields.disc, pad ? Number(pad) : undefined);
      return values[key] ?? "";
    });
    return sanitizePathSegment(raw);
  });

  return rendered.join("/");
}

export interface M3u8PlaylistEntry {
  path: string;
  durationSec?: number;
  artist?: string;
  title?: string;
}

/** Renders an extended `.m3u8` playlist referencing downloaded local tracks (Hiro `--save-playlist`). */
export function renderM3u8Playlist(entries: readonly M3u8PlaylistEntry[]): string {
  const lines: string[] = ["#EXTM3U"];
  for (const e of entries) {
    const dur = e.durationSec && Number.isFinite(e.durationSec) && e.durationSec > 0 ? Math.round(e.durationSec) : -1;
    const label = [e.artist?.trim(), e.title?.trim()].filter(Boolean).join(" - ") || e.path;
    lines.push(`#EXTINF:${dur},${label}`);
    lines.push(e.path);
  }
  return lines.join("\n") + "\n";
}
