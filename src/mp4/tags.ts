// Pure-TypeScript iTunes MP4 metadata (moov.udta.meta.ilst) encoder, reader,
// and faststart / in-place re-tagger aligned with AMDL (mp4.go + go-mp4tag + mp4tag_fast.go)
// and Hiro 64-bit integer IDs (cnID/plID/atID/cmID/geID/sfID).

import { concat, fromUtf8, putU16be, putU32be, putU64be, u16be, u32be, u64be, utf8 } from "../util/bytes.js";
import { eachBox, findChild, readBox, writeBox, type Box } from "./box.js";
import { compactUdta, metaChildStart, paddedMoovParts } from "./metadata.js";

export type ItunesAdvisory = 0 | 1 | 2; // 0=none, 1=explicit, 2=clean
export type MP4IntegerId = number | bigint;
export type MP4PictureFormat = "auto" | "jpeg" | "png" | "gif" | "bmp";

export interface MP4Picture {
  format?: MP4PictureFormat;
  data: Uint8Array;
}

export interface MP4TrackTags {
  title?: string;
  titleSort?: string;
  album?: string;
  albumSort?: string;
  albumArtist?: string;
  albumArtistSort?: string;
  artist?: string;
  artistSort?: string;
  composer?: string;
  composerSort?: string;
  conductor?: string;
  narrator?: string;
  description?: string;
  copyright?: string;
  lyrics?: string;
  genre?: string;
  /** Standard ID3v1 genre code (`gnre` atom, 1-based). */
  genreId3?: number;
  publisher?: string;
  purchaseDate?: string;
  trackTitle?: string;
  comment?: string;
  bpm?: number;
  advisory?: ItunesAdvisory;
  /** iTunes media kind (stik): 1=Normal/Music, 6=Music Video, 9=Movie, etc. */
  mediaKind?: number;
  /** HD video flag (hdvd): 0=SD, 1=720p, 2=1080p, 3=4K. */
  hdVideo?: number;
  compilation?: boolean;
  gapless?: boolean;
  itunesAlbumId?: MP4IntegerId;
  itunesArtistId?: MP4IntegerId;
  catalogId?: MP4IntegerId;
  composerId?: MP4IntegerId;
  genreId?: MP4IntegerId;
  storefrontId?: MP4IntegerId;
  barcode?: string;
  trackNumber?: number;
  trackTotal?: number;
  discNumber?: number;
  discTotal?: number;
  /** Numeric release year (takes precedence over `date` when > 0, matching go-mp4tag). */
  year?: number;
  date?: string;
  /** Primary cover image bytes (convenience alias for single-entry `pictures`). */
  cover?: Uint8Array;
  /** Multiple embedded artwork images (`covr` multi-data atom, matching go-mp4tag). */
  pictures?: MP4Picture[];
  custom?: Record<string, string>;
  multiCustom?: Record<string, string[]>;
}

/**
 * Multi-value artist custom atom keys replaced (not appended to) during a full
 * AMDL metadata write so re-tagging never duplicates or leaves stale entries.
 */
export const AMDL_MULTI_VALUE_ARTIST_KEYS = ["ARTISTS", "ALBUMARTISTS"] as const;

const MP4_INT32_MAX = 0x7fffffffn;
const MP4_INT64_MAX = 0x7fffffffffffffffn;
const MAX_UINT32 = 0xffffffff;
const DEFAULT_RETAG_FREE_PADDING_BYTES = 16 * 1024;
const MIN_FREE_BOX_BYTES = 8;
const MAX_CATALOG_ID_ATOM_BYTES = 64;
const MAX_READABLE_LYRICS_ATOM_BYTES = 4 * 1024 * 1024;

function readFourCCLatin1(buf: Uint8Array, off: number): string {
  return String.fromCharCode(buf[off]!, buf[off + 1]!, buf[off + 2]!, buf[off + 3]!);
}

function boxRaw(fourCC: Uint8Array, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(8 + payload.byteLength);
  putU32be(out, 0, out.byteLength);
  out.set(fourCC, 4);
  out.set(payload, 8);
  return out;
}

function boxStr(type: string, payload: Uint8Array): Uint8Array {
  return boxRaw(utf8(type), payload);
}

function boxCopyrightPrefix(suffix3: string, payload: Uint8Array): Uint8Array {
  const fourCC = new Uint8Array(4);
  fourCC[0] = 0xa9; // ©
  fourCC.set(utf8(suffix3), 1);
  return boxRaw(fourCC, payload);
}

function dataAtom(typeIndicator: number, value: Uint8Array): Uint8Array {
  const payload = new Uint8Array(8 + value.byteLength);
  putU32be(payload, 0, typeIndicator);
  payload.set(value, 8);
  return boxStr("data", payload);
}

function textAtom(name: string, val: string, copyrightPrefix: boolean): Uint8Array {
  const d = dataAtom(0x01, utf8(val));
  return copyrightPrefix ? boxCopyrightPrefix(name, d) : boxStr(name, d);
}

function trknOrDiskAtom(isTrkn: boolean, num: number, total: number): Uint8Array {
  const val = new Uint8Array(isTrkn ? 8 : 6);
  putU16be(val, 2, Math.max(0, num));
  putU16be(val, 4, Math.max(0, total));
  return boxStr(isTrkn ? "trkn" : "disk", dataAtom(0x00, val));
}

function bpmAtom(bpm: number): Uint8Array {
  const val = new Uint8Array(2);
  putU16be(val, 0, Math.max(0, Math.min(0xffff, Math.trunc(bpm))));
  return boxStr("tmpo", dataAtom(0x15, val));
}

function genreId3Atom(genreCode: number): Uint8Array {
  const val = new Uint8Array(2);
  putU16be(val, 0, Math.max(0, Math.min(0xffff, Math.trunc(genreCode))));
  return boxStr("gnre", dataAtom(0x00, val));
}

function byteAtom(fourCC: string, val: number): Uint8Array {
  return boxStr(fourCC, dataAtom(0x15, new Uint8Array([val & 0xff])));
}

function parsePositiveBigInt(v?: MP4IntegerId): bigint | null {
  if (typeof v === "bigint") {
    return v > 0n && v <= MP4_INT64_MAX ? v : null;
  }
  if (typeof v === "number" && Number.isSafeInteger(v) && v > 0) {
    return BigInt(v);
  }
  return null;
}

/**
 * Encodes a big-endian signed integer `data` atom (type 0x15), automatically
 * widening from 4 bytes to 8 bytes when the value exceeds 2^31 - 1 (Hiro 697784e).
 * For `plID` (`minBytes = 8`), 32-bit IDs encode with 4 leading zero bytes + 4-byte BE int,
 * matching `go-mp4tag`'s `writeItunesAlbumID` byte-for-byte.
 */
function integerDataAtom(fourCC: string, value: bigint, minBytes: 4 | 8 = 4): Uint8Array {
  const width = value > MP4_INT32_MAX ? 8 : minBytes;
  const val = new Uint8Array(width);
  if (width === 8) {
    putU64be(val, 0, value);
  } else {
    putU32be(val, 0, Number(value));
  }
  return boxStr(fourCC, dataAtom(0x15, val));
}

function detectPictureDataType(pic: MP4Picture): number {
  if (pic.format === "png") return 0x0e;
  if (pic.format === "jpeg") return 0x0d;
  if (pic.format === "gif") return 0x0c;
  if (pic.format === "bmp") return 0x1b;
  const d = pic.data;
  if (
    d.byteLength >= 8 &&
    d[0] === 0x89 &&
    d[1] === 0x50 &&
    d[2] === 0x4e &&
    d[3] === 0x47 &&
    d[4] === 0x0d &&
    d[5] === 0x0a &&
    d[6] === 0x1a &&
    d[7] === 0x0a
  ) {
    return 0x0e;
  }
  if (
    d.byteLength >= 6 &&
    d[0] === 0x47 &&
    d[1] === 0x49 &&
    d[2] === 0x46 &&
    d[3] === 0x38 &&
    (d[4] === 0x37 || d[4] === 0x39) &&
    d[5] === 0x61
  ) {
    return 0x0c;
  }
  if (d.byteLength >= 2 && d[0] === 0x42 && d[1] === 0x4d) {
    return 0x1b;
  }
  return 0x0d;
}

function decodeItunesText(typeIndicator: number, value: Uint8Array): string | null {
  switch (typeIndicator) {
    case 0x00: // implicit
    case 0x01: // UTF-8
    case 0x04: // UTF-8 sort
    case 0x06: // HTML
    case 0x07: // XML
    case 0x09: // ISRC
    case 0x0a: // MI3P
    case 0x0f: // URL
    case 0x19: // UPC
      return fromUtf8(value);
    case 0x02: // UTF-16BE
    case 0x05: { // UTF-16BE sort
      if (value.byteLength % 2 !== 0) return null;
      let start = 0;
      if (value.byteLength >= 2 && value[0] === 0xfe && value[1] === 0xff) {
        start = 2;
      }
      return new TextDecoder("utf-16be").decode(value.subarray(start));
    }
    default:
      return null;
  }
}

function picturesAtom(pictures: readonly MP4Picture[]): Uint8Array | null {
  const dataParts: Uint8Array[] = [];
  for (const pic of pictures) {
    if (!pic.data || pic.data.byteLength === 0) continue;
    dataParts.push(dataAtom(detectPictureDataType(pic), pic.data));
  }
  if (dataParts.length === 0) return null;
  return boxStr("covr", concat(...dataParts));
}

function freeformAtom(name: string, values: string[]): Uint8Array {
  const meanPayload = concat(new Uint8Array(4), utf8("com.apple.iTunes"));
  const namePayload = concat(new Uint8Array(4), utf8(name.trim()));
  const parts: Uint8Array[] = [boxStr("mean", meanPayload), boxStr("name", namePayload)];
  for (const v of values) parts.push(dataAtom(0x01, utf8(v)));
  return boxStr("----", concat(...parts));
}

/**
 * Writes `key` as a single multi-value iTunes freeform atom (one UTF-8 `data` sub-atom
 * per value, MusicBrainz Picard / TagLib / AMDL convention) whenever `values` contains
 * more than one non-empty entry.
 */
export function setMultiValueCustom(
  custom: Record<string, string>,
  multiCustom: Record<string, string[]>,
  key: string,
  values?: readonly string[],
): void {
  if (!values || values.length === 0) return;
  const clean: string[] = [];
  for (const raw of values) {
    const trimmed = raw.trim();
    if (trimmed) clean.push(trimmed);
  }
  if (clean.length <= 1) return;
  const upperKey = key.toUpperCase();
  custom[upperKey] = clean[0]!;
  multiCustom[upperKey] = clean.slice(1);
}

function normalizePictures(tags: MP4TrackTags): MP4Picture[] {
  if (tags.pictures && tags.pictures.length > 0) {
    return tags.pictures.filter((p) => p.data && p.data.byteLength > 0);
  }
  if (tags.cover && tags.cover.byteLength > 0) {
    return [{ format: "auto", data: tags.cover }];
  }
  return [];
}

const KNOWN_ILST_FOURCCS = new Set<string>([
  "----",
  "covr",
  "\xa9nam",
  "sonm",
  "\xa9alb",
  "soal",
  "aART",
  "soaa",
  "\xa9ART",
  "soar",
  "\xa9cmt",
  "\xa9wrt",
  "soco",
  "cprt",
  "\xa9lyr",
  "\xa9gen",
  "gnre",
  "desc",
  "\xa9pub",
  "\xa9con",
  "\xa9nrt",
  "purd",
  "\xa9trk",
  "\xa9day",
  "rtng",
  "stik",
  "hdvd",
  "cpil",
  "pgap",
  "tmpo",
  "trkn",
  "disk",
  "plID",
  "atID",
  "cnID",
  "cmID",
  "geID",
  "sfID",
]);

/**
 * Encodes `MP4TrackTags` into a canonical `ilst` box matching AMDL's `go-mp4tag` + `cnID`
 * atom ordering and wire format (plus Hiro extended tags when populated).
 */
export function buildIlstBox(
  tags: MP4TrackTags,
  rawPreservedCnIdAtom?: Uint8Array,
  preservedUnknownAtoms?: readonly Uint8Array[],
): Uint8Array {
  const atoms: Uint8Array[] = [];

  if (tags.title) atoms.push(textAtom("nam", tags.title, true));
  if (tags.titleSort) atoms.push(textAtom("sonm", tags.titleSort, false));
  if (tags.album) atoms.push(textAtom("alb", tags.album, true));
  if (tags.albumSort) atoms.push(textAtom("soal", tags.albumSort, false));
  if (tags.albumArtist) atoms.push(textAtom("aART", tags.albumArtist, false));
  if (tags.albumArtistSort) atoms.push(textAtom("soaa", tags.albumArtistSort, false));
  if (tags.artist) atoms.push(textAtom("ART", tags.artist, true));
  if (tags.artistSort) atoms.push(textAtom("soar", tags.artistSort, false));
  if (tags.comment) atoms.push(textAtom("cmt", tags.comment, true));
  if (tags.composer) atoms.push(textAtom("wrt", tags.composer, true));
  if (tags.composerSort) atoms.push(textAtom("soco", tags.composerSort, false));
  if (tags.copyright) atoms.push(textAtom("cprt", tags.copyright, false));
  if (tags.lyrics) atoms.push(textAtom("lyr", tags.lyrics, true));
  if (tags.genre) atoms.push(textAtom("gen", tags.genre, true));
  if (tags.description) atoms.push(textAtom("desc", tags.description, false));
  if (tags.publisher) atoms.push(textAtom("pub", tags.publisher, true));
  if (tags.conductor) atoms.push(textAtom("con", tags.conductor, true));
  if (tags.narrator) atoms.push(textAtom("nrt", tags.narrator, true));
  if (tags.purchaseDate) atoms.push(textAtom("purd", tags.purchaseDate, false));
  if (tags.trackTitle) atoms.push(textAtom("trk", tags.trackTitle, true));

  if (tags.advisory) atoms.push(byteAtom("rtng", tags.advisory));
  if (tags.mediaKind !== undefined && tags.mediaKind > 0) atoms.push(byteAtom("stik", tags.mediaKind));
  if (tags.hdVideo !== undefined && tags.hdVideo > 0) atoms.push(byteAtom("hdvd", tags.hdVideo));
  if (tags.compilation) atoms.push(byteAtom("cpil", 1));
  if (tags.gapless) atoms.push(byteAtom("pgap", 1));

  const plId = parsePositiveBigInt(tags.itunesAlbumId);
  if (plId !== null) atoms.push(integerDataAtom("plID", plId, 8));
  const atId = parsePositiveBigInt(tags.itunesArtistId);
  if (atId !== null) atoms.push(integerDataAtom("atID", atId, 4));
  const cmId = parsePositiveBigInt(tags.composerId);
  if (cmId !== null) atoms.push(integerDataAtom("cmID", cmId, 4));
  const geId = parsePositiveBigInt(tags.genreId);
  if (geId !== null) atoms.push(integerDataAtom("geID", geId, 4));
  const sfId = parsePositiveBigInt(tags.storefrontId);
  if (sfId !== null) atoms.push(integerDataAtom("sfID", sfId, 4));

  if ((tags.trackNumber ?? 0) > 0 || (tags.trackTotal ?? 0) > 0) {
    atoms.push(trknOrDiskAtom(true, tags.trackNumber ?? 0, tags.trackTotal ?? 0));
  }
  if ((tags.discNumber ?? 0) > 0 || (tags.discTotal ?? 0) > 0) {
    atoms.push(trknOrDiskAtom(false, tags.discNumber ?? 0, tags.discTotal ?? 0));
  }
  if (tags.bpm !== undefined && tags.bpm > 0) {
    atoms.push(bpmAtom(tags.bpm));
  }
  if (tags.year !== undefined && tags.year > 0) {
    atoms.push(textAtom("day", String(Math.trunc(tags.year)), true));
  } else if (tags.date) {
    atoms.push(textAtom("day", tags.date, true));
  }
  if (tags.genreId3 !== undefined && tags.genreId3 > 0) {
    atoms.push(genreId3Atom(tags.genreId3));
  }

  // Case-insensitive lookup map for multiCustom extras while preserving canonical key casing
  const multiByUpper = new Map<string, { name: string; vals: string[] }>();
  if (tags.multiCustom) {
    for (const [rawKey, vals] of Object.entries(tags.multiCustom)) {
      const trimmedKey = rawKey.trim();
      const fold = trimmedKey.toUpperCase();
      if (!fold) continue;
      const clean = vals.map((s) => s.trim()).filter(Boolean);
      if (clean.length === 0) continue;
      const existing = multiByUpper.get(fold);
      if (existing) existing.vals.push(...clean);
      else multiByUpper.set(fold, { name: trimmedKey, vals: clean });
    }
  }

  const writtenCustom = new Set<string>();
  if (tags.custom) {
    for (const [rawKey, rawVal] of Object.entries(tags.custom)) {
      const val = rawVal?.trim();
      const trimmedKey = rawKey.trim();
      if (!val || !trimmedKey) continue;
      const fold = trimmedKey.toUpperCase();
      if (writtenCustom.has(fold)) continue;
      const extras = multiByUpper.get(fold)?.vals ?? [];
      atoms.push(freeformAtom(trimmedKey, [val, ...extras]));
      writtenCustom.add(fold);
    }
  }
  if (tags.barcode?.trim() && !writtenCustom.has("BARCODE")) {
    atoms.push(freeformAtom("BARCODE", [tags.barcode.trim()]));
    writtenCustom.add("BARCODE");
  }
  for (const [fold, entry] of multiByUpper) {
    if (writtenCustom.has(fold)) continue;
    atoms.push(freeformAtom(entry.name, entry.vals));
    writtenCustom.add(fold);
  }

  const covr = picturesAtom(normalizePictures(tags));
  if (covr) atoms.push(covr);

  if (preservedUnknownAtoms && preservedUnknownAtoms.length > 0) {
    for (const raw of preservedUnknownAtoms) {
      if (raw.byteLength >= 8) atoms.push(raw);
    }
  }

  // cnID sits at the end of ilst, matching AMDL's injectMP4CatalogIDAtom.
  const cnId = parsePositiveBigInt(tags.catalogId);
  if (cnId !== null) {
    atoms.push(integerDataAtom("cnID", cnId, 4));
  } else if (rawPreservedCnIdAtom && rawPreservedCnIdAtom.byteLength >= 8) {
    atoms.push(rawPreservedCnIdAtom);
  }

  return boxStr("ilst", concat(...atoms));
}

export function buildUdtaMetaBox(
  tags: MP4TrackTags,
  existingUdta?: Uint8Array,
  rawPreservedCnIdAtom?: Uint8Array,
  preservedUnknownAtoms?: readonly Uint8Array[],
): Uint8Array {
  const extras = !preservedUnknownAtoms && existingUdta ? collectIlstExtras(existingUdta, tags) : undefined;
  const ilst = buildIlstBox(extras?.tags ?? tags, rawPreservedCnIdAtom, preservedUnknownAtoms ?? extras?.unknown);
  return compactUdta(existingUdta, ilst);
}

// ---------------------------------------------------------------------------
// MP4 Tag Readers (aligned with AMDL mp4tag_fast.go + go-mp4tag/read.go)
// ---------------------------------------------------------------------------

function locateIlstInMoov(buf: Uint8Array, moovStart: number, moovEnd: number): Box | null {
  const udta = findChild(buf, moovStart, moovEnd, "udta");
  if (!udta) return null;
  const meta = findChild(buf, udta.dataStart, udta.end, "meta");
  if (!meta || meta.dataStart + 4 > meta.end) return null;
  return findChild(buf, metaChildStart(buf, meta), meta.end, "ilst");
}

function readDataSubAtom(buf: Uint8Array, parent: Box): { typeIndicator: number; value: Uint8Array } | null {
  const d = findChild(buf, parent.dataStart, parent.end, "data");
  if (!d || d.dataStart + 8 > d.end) return null;
  return {
    typeIndicator: u32be(buf, d.dataStart),
    value: buf.subarray(d.dataStart + 8, d.end),
  };
}

function decodeSignedIntegerId(val: Uint8Array): MP4IntegerId | undefined {
  if (val.byteLength === 4) {
    const dv = new DataView(val.buffer, val.byteOffset, val.byteLength);
    const v = dv.getInt32(0, false);
    return v > 0 ? v : undefined;
  }
  if (val.byteLength === 8) {
    const dv = new DataView(val.buffer, val.byteOffset, val.byteLength);
    const v = dv.getBigInt64(0, false);
    if (v <= 0n) return undefined;
    return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
  }
  return undefined;
}

/** Parses `moov.udta.meta.ilst` directly from a `moov` box or full MP4 buffer. */
export function readMP4Tags(mp4OrMoov: Uint8Array): MP4TrackTags {
  const tags: MP4TrackTags = {};
  let moov: Box | null = null;
  try {
    moov = findChild(mp4OrMoov, 0, mp4OrMoov.byteLength, "moov");
  } catch {
    return tags;
  }
  if (!moov) return tags;
  let ilst: Box | null = null;
  try {
    ilst = locateIlstInMoov(mp4OrMoov, moov.dataStart, moov.end);
  } catch {
    return tags;
  }
  if (!ilst) return tags;

  const custom: Record<string, string> = {};
  const multiCustom: Record<string, string[]> = {};
  const pictures: MP4Picture[] = [];

  for (let off = ilst.dataStart; off < ilst.end; ) {
    let atom: Box;
    try {
      atom = readBox(mp4OrMoov, off, ilst.end);
    } catch {
      break;
    }
    const fourCC = readFourCCLatin1(mp4OrMoov, atom.start + 4);
    off = atom.end;

    if (fourCC === "----") {
      let mean = "";
      let name = "";
      const values: string[] = [];
      eachBox(mp4OrMoov, atom.dataStart, atom.end, (child) => {
        if (child.type === "mean" && child.dataStart + 4 <= child.end) {
          mean = fromUtf8(mp4OrMoov.subarray(child.dataStart + 4, child.end)).trim();
        } else if (child.type === "name" && child.dataStart + 4 <= child.end) {
          name = fromUtf8(mp4OrMoov.subarray(child.dataStart + 4, child.end)).trim();
        } else if (child.type === "data" && child.dataStart + 8 <= child.end) {
          const dt = u32be(mp4OrMoov, child.dataStart);
          const text = decodeItunesText(dt, mp4OrMoov.subarray(child.dataStart + 8, child.end));
          if (text !== null) values.push(text);
        }
      });
      if (mean && mean.toLowerCase() !== "com.apple.itunes") continue;
      if (name && values.length > 0) {
        const fold = name.toUpperCase();
        const existingKey = Object.keys(custom).find((k) => k.toUpperCase() === fold);
        if (existingKey === undefined) {
          custom[name] = values[0]!;
          if (values.length > 1) {
            multiCustom[name] = values.slice(1);
          }
        } else {
          if (!multiCustom[existingKey]) multiCustom[existingKey] = [];
          multiCustom[existingKey]!.push(...values);
        }
      }
      continue;
    }

    if (fourCC === "covr") {
      eachBox(mp4OrMoov, atom.dataStart, atom.end, (child) => {
        if (child.type !== "data" || child.dataStart + 8 > child.end) return;
        const typeInd = u32be(mp4OrMoov, child.dataStart);
        const data = mp4OrMoov.slice(child.dataStart + 8, child.end);
        if (data.byteLength === 0) return;
        const format: MP4PictureFormat =
          typeInd === 0x0e
            ? "png"
            : typeInd === 0x0d
              ? "jpeg"
              : typeInd === 0x0c
                ? "gif"
                : typeInd === 0x1b
                  ? "bmp"
                  : "auto";
        pictures.push({ format, data });
      });
      continue;
    }

    // Opaque vendor items need not contain a nested data box.
    if (!KNOWN_ILST_FOURCCS.has(fourCC)) continue;
    const d = readDataSubAtom(mp4OrMoov, atom);
    if (!d) continue;
    const { typeIndicator, value } = d;
    const textVal = () => decodeItunesText(typeIndicator, value);

    switch (fourCC) {
      case "\xa9nam": {
        const s = textVal();
        if (s !== null) tags.title = s;
        break;
      }
      case "sonm": {
        const s = textVal();
        if (s !== null) tags.titleSort = s;
        break;
      }
      case "\xa9alb": {
        const s = textVal();
        if (s !== null) tags.album = s;
        break;
      }
      case "soal": {
        const s = textVal();
        if (s !== null) tags.albumSort = s;
        break;
      }
      case "aART": {
        const s = textVal();
        if (s !== null) tags.albumArtist = s;
        break;
      }
      case "soaa": {
        const s = textVal();
        if (s !== null) tags.albumArtistSort = s;
        break;
      }
      case "\xa9ART": {
        const s = textVal();
        if (s !== null) tags.artist = s;
        break;
      }
      case "soar": {
        const s = textVal();
        if (s !== null) tags.artistSort = s;
        break;
      }
      case "\xa9cmt": {
        const s = textVal();
        if (s !== null) tags.comment = s;
        break;
      }
      case "\xa9wrt": {
        const s = textVal();
        if (s !== null) tags.composer = s;
        break;
      }
      case "soco": {
        const s = textVal();
        if (s !== null) tags.composerSort = s;
        break;
      }
      case "cprt": {
        const s = textVal();
        if (s !== null) tags.copyright = s;
        break;
      }
      case "\xa9lyr": {
        const s = textVal();
        if (s !== null) tags.lyrics = s;
        break;
      }
      case "\xa9gen": {
        const s = textVal();
        if (s !== null) tags.genre = s;
        break;
      }
      case "desc": {
        const s = textVal();
        if (s !== null) tags.description = s;
        break;
      }
      case "\xa9pub": {
        const s = textVal();
        if (s !== null) tags.publisher = s;
        break;
      }
      case "\xa9con": {
        const s = textVal();
        if (s !== null) tags.conductor = s;
        break;
      }
      case "\xa9nrt": {
        const s = textVal();
        if (s !== null) tags.narrator = s;
        break;
      }
      case "purd": {
        const s = textVal();
        if (s !== null) tags.purchaseDate = s;
        break;
      }
      case "\xa9trk": {
        const s = textVal();
        if (s !== null) tags.trackTitle = s;
        break;
      }
      case "\xa9day": {
        const s = textVal();
        if (s !== null) tags.date = s;
        break;
      }
      case "rtng":
        if (value.byteLength >= 1) {
          const v = value[0]!;
          if (v === 1 || v === 2) tags.advisory = v;
        }
        break;
      case "stik":
        if (value.byteLength >= 1) tags.mediaKind = value[0]!;
        break;
      case "hdvd":
        if (value.byteLength >= 1) tags.hdVideo = value[0]!;
        break;
      case "cpil":
        if (value.byteLength >= 1 && value[0]! !== 0) tags.compilation = true;
        break;
      case "pgap":
        if (value.byteLength >= 1 && value[0]! !== 0) tags.gapless = true;
        break;
      case "tmpo":
        if (value.byteLength >= 2) tags.bpm = u16be(value, 0);
        break;
      case "gnre":
        if (value.byteLength >= 2) tags.genreId3 = u16be(value, 0);
        break;
      case "trkn":
        if (value.byteLength >= 4) tags.trackNumber = u16be(value, 2);
        if (value.byteLength >= 6) tags.trackTotal = u16be(value, 4);
        break;
      case "disk":
        if (value.byteLength >= 4) tags.discNumber = u16be(value, 2);
        if (value.byteLength >= 6) tags.discTotal = u16be(value, 4);
        break;
      case "plID":
        tags.itunesAlbumId = decodeSignedIntegerId(value);
        break;
      case "atID":
        tags.itunesArtistId = decodeSignedIntegerId(value);
        break;
      case "cnID":
        tags.catalogId = decodeSignedIntegerId(value);
        break;
      case "cmID":
        tags.composerId = decodeSignedIntegerId(value);
        break;
      case "geID":
        tags.genreId = decodeSignedIntegerId(value);
        break;
      case "sfID":
        tags.storefrontId = decodeSignedIntegerId(value);
        break;
    }
  }

  if (Object.keys(custom).length > 0) tags.custom = custom;
  if (Object.keys(multiCustom).length > 0) tags.multiCustom = multiCustom;
  if (pictures.length > 0) {
    tags.pictures = pictures;
    tags.cover = pictures[0]!.data;
  }
  return tags;
}

/**
 * Reads the embedded iTunes lyrics atom (`moov.udta.meta.ilst.©lyr`) directly via box headers,
 * matching AMDL's `readMP4Lyrics`. Returns `{ lyrics: "", ok: true }` when valid MP4 lacks `©lyr`.
 */
export function readMP4Lyrics(mp4Bytes: Uint8Array): { lyrics: string; ok: boolean } {
  try {
    const moov = findChild(mp4Bytes, 0, mp4Bytes.byteLength, "moov");
    if (!moov) return { lyrics: "", ok: false };
    const udta = findChild(mp4Bytes, moov.dataStart, moov.end, "udta");
    if (!udta) return { lyrics: "", ok: true };
    const meta = findChild(mp4Bytes, udta.dataStart, udta.end, "meta");
    if (!meta) return { lyrics: "", ok: true };
    if (meta.dataStart + 4 > meta.end) return { lyrics: "", ok: false };
    const ilst = findChild(mp4Bytes, metaChildStart(mp4Bytes, meta), meta.end, "ilst");
    if (!ilst) return { lyrics: "", ok: true };

    for (let off = ilst.dataStart; off < ilst.end; ) {
      const atom = readBox(mp4Bytes, off, ilst.end);
      if (readFourCCLatin1(mp4Bytes, atom.start + 4) === "\xa9lyr") {
        const d = readDataSubAtom(mp4Bytes, atom);
        if (!d || d.value.byteLength > MAX_READABLE_LYRICS_ATOM_BYTES) {
          return { lyrics: "", ok: false };
        }
        const decoded = decodeItunesText(d.typeIndicator, d.value);
        if (decoded === null) return { lyrics: "", ok: false };
        return { lyrics: decoded, ok: true };
      }
      off = atom.end;
    }
    return { lyrics: "", ok: true };
  } catch {
    return { lyrics: "", ok: false };
  }
}

// FFmpeg use_metadata_tags stores items by one-based index, not fourCC.
// Drop only the values superseded by this edit. Never renumber the keys table.
function replacedMDTAIndices(udta: Uint8Array, tags: MP4TrackTags, deleted: ReadonlySet<string>): Map<number, string> {
  const indices = new Map<number, string>();
  const root = readBox(udta, 0);
  const meta = findChild(udta, root.dataStart, root.end, "meta");
  if (!meta) return indices;
  const start = metaChildStart(udta, meta);
  const handler = findChild(udta, start, meta.end, "hdlr");
  if (!handler || handler.dataStart + 12 > handler.end ||
      fromUtf8(udta.subarray(handler.dataStart + 8, handler.dataStart + 12)) !== "mdta") return indices;
  const keys = findChild(udta, start, meta.end, "keys");
  if (!keys) return indices;
  const fields = new Map<string, (keyof MP4TrackTags)[]>([
    ["title", ["title"]], ["artist", ["artist"]], ["album", ["album"]], ["album_artist", ["albumArtist"]],
    ["composer", ["composer"]], ["genre", ["genre", "genreId3"]], ["lyrics", ["lyrics"]],
    ["date", ["date", "year"]], ["track", ["trackNumber", "trackTotal"]], ["disc", ["discNumber", "discTotal"]],
    ["comment", ["comment"]], ["description", ["description"]], ["copyright", ["copyright"]], ["publisher", ["publisher"]],
    ["compilation", ["compilation"]],
  ]);
  let off = keys.dataStart + 8;
  if (off > keys.end) throw new Error("mp4: truncated keys table");
  const count = u32be(udta, off - 4);
  for (let i = 1; i <= count; i++) {
    if (off + 8 > keys.end) throw new Error("mp4: truncated key entry");
    const size = u32be(udta, off);
    if (size < 8 || off + size > keys.end) throw new Error("mp4: invalid key size");
    if (fromUtf8(udta.subarray(off + 4, off + 8)) === "mdta") {
      const name = fromUtf8(udta.subarray(off + 8, off + size)).toLowerCase();
      if (fields.get(name)?.some((field) => tags[field] || deleted.has(field.toLowerCase()))) indices.set(i, name);
    }
    off += size;
  }
  return indices;
}

/** Collects unknown `ilst` child atoms (e.g. `©too`, non-iTunes `----`) to preserve verbatim on merge. */
function collectIlstExtras(udta: Uint8Array, input: MP4TrackTags, deleted: ReadonlySet<string> = new Set()) {
  const tags = { ...input };
  const unknown: Uint8Array[] = [];
  const ilst = locateIlstInMoov(udta, 0, udta.length);
  if (!ilst) return { tags, unknown };
  const replaced = replacedMDTAIndices(udta, tags, deleted);
  eachBox(udta, ilst.dataStart, ilst.end, (atom) => {
    const key = replaced.get(u32be(udta, atom.start + 4));
    if (key) {
      // FFmpeg stores both components in a single UTF-8 value. Carry over
      // the untouched half when converting a partial edit to trkn/disk.
      if (key === "track" || key === "disc") {
        const data = findChild(udta, atom.dataStart, atom.end, "data");
        if (!data || data.dataStart + 8 > data.end) return;
        const pair = /^(\d+)(?:\/(\d+))?$/.exec(fromUtf8(udta.subarray(data.dataStart + 8, data.end)).trim());
        if (!pair) return;
        if (!deleted.has(`${key}number`)) tags[`${key}Number`] ??= Number(pair[1]);
        if (!deleted.has(`${key}total`)) tags[`${key}Total`] ??= Number(pair[2] ?? 0);
      }
      return;
    }
    const fourCC = readFourCCLatin1(udta, atom.start + 4);
    if (!KNOWN_ILST_FOURCCS.has(fourCC)) {
      unknown.push(udta.subarray(atom.start, atom.end));
    } else if (fourCC === "----") {
      let mean = "";
      eachBox(udta, atom.dataStart, atom.end, (child) => {
        if (child.type === "mean" && child.dataStart + 4 <= child.end) {
          mean = fromUtf8(udta.subarray(child.dataStart + 4, child.end));
        }
      });
      if (mean && mean.toLowerCase() !== "com.apple.itunes") unknown.push(udta.subarray(atom.start, atom.end));
    }
  });
  return { tags, unknown };
}

/** Returns the raw `moov.udta.meta.ilst.cnID` atom bytes (matching AMDL `readMP4CatalogIDAtom`). */
export function readMP4CatalogIdAtom(mp4OrMoov: Uint8Array): Uint8Array | null {
  try {
    const moov = findChild(mp4OrMoov, 0, mp4OrMoov.byteLength, "moov");
    if (!moov) return null;
    const ilst = locateIlstInMoov(mp4OrMoov, moov.dataStart, moov.end);
    if (!ilst) return null;
    const cn = findChild(mp4OrMoov, ilst.dataStart, ilst.end, "cnID");
    if (!cn || cn.size < 8 || cn.size > MAX_CATALOG_ID_ATOM_BYTES) return null;
    return mp4OrMoov.slice(cn.start, cn.end);
  } catch {
    return null;
  }
}

/** Reads the iTunes catalog ID (`cnID`) as a positive `bigint` (supports both 32-bit and 64-bit). */
export function readMP4CatalogId(mp4OrMoov: Uint8Array): bigint | null {
  const atom = readMP4CatalogIdAtom(mp4OrMoov);
  if (!atom) return null;
  try {
    const box = readBox(atom, 0, atom.byteLength);
    const d = readDataSubAtom(atom, box);
    if (!d) return null;
    const id = decodeSignedIntegerId(d.value);
    if (id === undefined) return null;
    return typeof id === "bigint" ? id : BigInt(id);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Faststart / In-Place Re-Tagger (pure-TS mirror of AMDL mp4tag_fast.go)
// ---------------------------------------------------------------------------

export interface RetagMP4Options {
  /** Merge incoming tags over existing tags (default true, matching go-mp4tag). */
  merge?: boolean;
  /**
   * Custom freeform keys to replace completely rather than appending to when merging
   * (e.g. `AMDL_MULTI_VALUE_ARTIST_KEYS` = `["ARTISTS", "ALBUMARTISTS"]`).
   */
  replaceCustomKeys?: readonly string[];
  /** Explicit tag fields to clear before merging (e.g. `"lyrics"`, `"allpictures"`, `"allcustom"`, `"custom:KEY"`). */
  deleteFields?: readonly string[];
  /** Free box size after `ilst` when rebuilding in faststart mode. Default 16 KiB. */
  freePaddingBytes?: number;
  /** Reuse existing `[moov][free...]` head slot in-place when it fits without shifting `mdat`. Default true. */
  preferInPlace?: boolean;
}

export type RetagMP4Mode = "in-place-head" | "stream-faststart";

export interface RetagMP4Result {
  data: Uint8Array;
  mode: RetagMP4Mode;
}

function mergeTags(
  existing: MP4TrackTags,
  incoming: MP4TrackTags,
  deleteFields: readonly string[] = [],
  replaceCustomKeys: readonly string[] = [],
): MP4TrackTags {
  const del = new Set(deleteFields.map((s) => s.toLowerCase()));
  const out: MP4TrackTags = del.has("alltags")
    ? { pictures: existing.pictures ? [...existing.pictures] : undefined, cover: existing.cover }
    : {
        ...existing,
        custom: existing.custom ? { ...existing.custom } : undefined,
        multiCustom: existing.multiCustom
          ? Object.fromEntries(Object.entries(existing.multiCustom).map(([k, v]) => [k, [...v]]))
          : undefined,
        pictures: existing.pictures ? [...existing.pictures] : undefined,
      };

  if (del.has("allcustom")) out.custom = undefined;
  if (del.has("allothercustom")) out.multiCustom = undefined;
  if (del.has("allpictures")) {
    out.pictures = undefined;
    out.cover = undefined;
  }
  const deletePicIndices = new Set<number>();
  for (const d of del) {
    if (d.startsWith("picture:")) {
      const rawIdx = d.slice("picture:".length);
      if (/^\d+$/.test(rawIdx)) {
        const oneBased = Number(rawIdx);
        if (oneBased >= 1) deletePicIndices.add(oneBased - 1);
      }
    }
  }
  if (deletePicIndices.size > 0) {
    const currentPics = normalizePictures(out);
    const remaining = currentPics.filter((_, idx) => !deletePicIndices.has(idx));
    out.pictures = remaining.length > 0 ? remaining : undefined;
    out.cover = remaining[0]?.data;
  }
  if (del.has("title")) out.title = undefined;
  if (del.has("titlesort")) out.titleSort = undefined;
  if (del.has("album")) out.album = undefined;
  if (del.has("albumsort")) out.albumSort = undefined;
  if (del.has("albumartist")) out.albumArtist = undefined;
  if (del.has("albumartistsort")) out.albumArtistSort = undefined;
  if (del.has("artist")) out.artist = undefined;
  if (del.has("artistsort")) out.artistSort = undefined;
  if (del.has("composer")) out.composer = undefined;
  if (del.has("composersort")) out.composerSort = undefined;
  if (del.has("conductor")) out.conductor = undefined;
  if (del.has("narrator")) out.narrator = undefined;
  if (del.has("description")) out.description = undefined;
  if (del.has("copyright")) out.copyright = undefined;
  if (del.has("lyrics")) out.lyrics = undefined;
  if (del.has("genre") || del.has("customgenre")) out.genre = undefined;
  if (del.has("genreid3")) out.genreId3 = undefined;
  if (del.has("publisher")) out.publisher = undefined;
  if (del.has("comment")) out.comment = undefined;
  if (del.has("bpm")) out.bpm = undefined;
  if (del.has("date")) out.date = undefined;
  if (del.has("year")) out.year = undefined;
  if (del.has("tracknumber")) out.trackNumber = undefined;
  if (del.has("tracktotal")) out.trackTotal = undefined;
  if (del.has("discnumber") || del.has("disknumber")) out.discNumber = undefined;
  if (del.has("disctotal") || del.has("disktotal")) out.discTotal = undefined;
  if (del.has("itunesadvisory")) out.advisory = undefined;
  if (del.has("itunesalbumid")) out.itunesAlbumId = undefined;
  if (del.has("itunesartistid")) out.itunesArtistId = undefined;
  if (del.has("catalogid")) out.catalogId = undefined;
  if (del.has("barcode")) {
    out.barcode = undefined;
    if (out.custom) delete out.custom["BARCODE"];
    if (out.multiCustom) delete out.multiCustom["BARCODE"];
  }

  for (const rawKey of replaceCustomKeys) {
    const key = rawKey.toUpperCase();
    if (out.custom) delete out.custom[key];
    if (out.multiCustom) delete out.multiCustom[key];
  }
  for (const d of del) {
    if (d.startsWith("custom:")) {
      const key = d.slice("custom:".length).toUpperCase();
      if (out.custom) delete out.custom[key];
      if (out.multiCustom) delete out.multiCustom[key];
    }
  }

  // Apply non-empty incoming scalar fields.
  if (incoming.title) out.title = incoming.title;
  if (incoming.titleSort) out.titleSort = incoming.titleSort;
  if (incoming.album) out.album = incoming.album;
  if (incoming.albumSort) out.albumSort = incoming.albumSort;
  if (incoming.albumArtist) out.albumArtist = incoming.albumArtist;
  if (incoming.albumArtistSort) out.albumArtistSort = incoming.albumArtistSort;
  if (incoming.artist) out.artist = incoming.artist;
  if (incoming.artistSort) out.artistSort = incoming.artistSort;
  if (incoming.composer) out.composer = incoming.composer;
  if (incoming.composerSort) out.composerSort = incoming.composerSort;
  if (incoming.conductor) out.conductor = incoming.conductor;
  if (incoming.narrator) out.narrator = incoming.narrator;
  if (incoming.description) out.description = incoming.description;
  if (incoming.copyright) out.copyright = incoming.copyright;
  if (incoming.lyrics) out.lyrics = incoming.lyrics;
  if (incoming.genre) out.genre = incoming.genre;
  if (incoming.genreId3 !== undefined && incoming.genreId3 > 0) out.genreId3 = incoming.genreId3;
  if (incoming.publisher) out.publisher = incoming.publisher;
  if (incoming.purchaseDate) out.purchaseDate = incoming.purchaseDate;
  if (incoming.trackTitle) out.trackTitle = incoming.trackTitle;
  if (incoming.comment) out.comment = incoming.comment;
  if (incoming.bpm !== undefined && incoming.bpm > 0) out.bpm = incoming.bpm;
  if (incoming.advisory) out.advisory = incoming.advisory;
  if (incoming.mediaKind !== undefined && incoming.mediaKind > 0) out.mediaKind = incoming.mediaKind;
  if (incoming.hdVideo !== undefined && incoming.hdVideo > 0) out.hdVideo = incoming.hdVideo;
  if (incoming.compilation) out.compilation = true;
  if (incoming.gapless) out.gapless = true;
  if (incoming.itunesAlbumId !== undefined) out.itunesAlbumId = incoming.itunesAlbumId;
  if (incoming.itunesArtistId !== undefined) out.itunesArtistId = incoming.itunesArtistId;
  if (incoming.catalogId !== undefined) out.catalogId = incoming.catalogId;
  if (incoming.composerId !== undefined) out.composerId = incoming.composerId;
  if (incoming.genreId !== undefined) out.genreId = incoming.genreId;
  if (incoming.storefrontId !== undefined) out.storefrontId = incoming.storefrontId;
  if (incoming.barcode?.trim()) {
    out.barcode = incoming.barcode.trim();
    if (out.custom) delete out.custom["BARCODE"];
    if (out.multiCustom) delete out.multiCustom["BARCODE"];
  }
  if ((incoming.trackNumber ?? 0) > 0) out.trackNumber = incoming.trackNumber;
  if ((incoming.trackTotal ?? 0) > 0) out.trackTotal = incoming.trackTotal;
  if ((incoming.discNumber ?? 0) > 0) out.discNumber = incoming.discNumber;
  if ((incoming.discTotal ?? 0) > 0) out.discTotal = incoming.discTotal;
  if (incoming.year !== undefined && incoming.year > 0) out.year = incoming.year;
  if (incoming.date) out.date = incoming.date;

  if (incoming.custom) {
    const mergedCustom = out.custom ?? {};
    for (const [rawKey, val] of Object.entries(incoming.custom)) {
      const key = rawKey.toUpperCase();
      if (del.has(`custom:${key.toLowerCase()}`)) continue;
      if (val.trim() !== "") mergedCustom[key] = val;
    }
    out.custom = Object.keys(mergedCustom).length > 0 ? mergedCustom : undefined;
  }
  if (incoming.multiCustom) {
    const mergedMulti = out.multiCustom ?? {};
    for (const [rawKey, vals] of Object.entries(incoming.multiCustom)) {
      const key = rawKey.toUpperCase();
      if (del.has(`custom:${key.toLowerCase()}`)) continue;
      const clean = vals.map((s) => s.trim()).filter(Boolean);
      if (clean.length === 0) continue;
      mergedMulti[key] = mergedMulti[key] ? [...mergedMulti[key]!, ...clean] : clean;
    }
    out.multiCustom = Object.keys(mergedMulti).length > 0 ? mergedMulti : undefined;
  }

  const incomingPics = normalizePictures(incoming);
  if (incomingPics.length > 0) {
    const existingPics = normalizePictures(out);
    const mergedPics = [...existingPics, ...incomingPics];
    out.pictures = mergedPics;
    out.cover = mergedPics[0]!.data;
  }

  return out;
}

function replaceMoovUdta(origMoov: Uint8Array, newUdta: Uint8Array): Uint8Array {
  const m = readBox(origMoov, 0, origMoov.byteLength);
  if (m.type !== "moov" || m.header !== 8) {
    throw new Error("retag: unsupported non-32-bit moov box");
  }
  const children: Uint8Array[] = [];
  let replaced = false;
  eachBox(origMoov, m.dataStart, m.end, (child) => {
    if (child.type === "udta" && !replaced) {
      children.push(newUdta);
      replaced = true;
    } else {
      children.push(origMoov.subarray(child.start, child.end));
    }
  });
  if (!replaced) children.push(newUdta);
  return writeBox("moov", concat(...children));
}

interface BoxOffsetSpan {
  oldStart: bigint;
  oldEnd: bigint;
  newStart: bigint;
}

function mapChunkOffset(oldOff: bigint, spans: readonly BoxOffsetSpan[]): bigint {
  for (const sp of spans) {
    if (oldOff >= sp.oldStart && oldOff < sp.oldEnd) {
      return sp.newStart + (oldOff - sp.oldStart);
    }
  }
  for (const sp of spans) {
    if (oldOff === sp.oldEnd) {
      return sp.newStart + (oldOff - sp.oldStart);
    }
  }
  throw new Error(`retag: chunk offset ${oldOff} lies outside kept boxes`);
}

function rebuildStblChunkOffsets(stbl: Uint8Array, spans: readonly BoxOffsetSpan[]): Uint8Array {
  const b = readBox(stbl, 0, stbl.byteLength);
  const children: Uint8Array[] = [];
  eachBox(stbl, b.dataStart, b.end, (child) => {
    if (child.type !== "stco" && child.type !== "co64") {
      children.push(stbl.slice(child.start, child.end));
      return;
    }
    if (child.header !== 8 || child.dataStart + 8 > child.end) {
      throw new Error("retag: malformed chunk offset box");
    }
    const count = u32be(stbl, child.dataStart + 4);
    const width = child.type === "co64" ? 8 : 4;
    if (child.dataStart + 8 + count * width > child.end) {
      throw new Error("retag: truncated chunk offset table");
    }
    const verFlags = stbl.subarray(child.dataStart, child.dataStart + 4);
    const mapped: bigint[] = [];
    let maxOff = 0n;
    for (let i = 0; i < count; i++) {
      const pos = child.dataStart + 8 + i * width;
      const oldOff = child.type === "co64" ? u64be(stbl, pos) : BigInt(u32be(stbl, pos));
      const newOff = mapChunkOffset(oldOff, spans);
      mapped.push(newOff);
      if (newOff > maxOff) maxOff = newOff;
    }
    if (maxOff > 0xffffffffn) {
      const body = new Uint8Array(8 + count * 8);
      body.set(verFlags, 0);
      putU32be(body, 4, count);
      for (let i = 0; i < count; i++) putU64be(body, 8 + i * 8, mapped[i]!);
      children.push(writeBox("co64", body));
    } else {
      const body = new Uint8Array(8 + count * 4);
      body.set(verFlags, 0);
      putU32be(body, 4, count);
      for (let i = 0; i < count; i++) putU32be(body, 8 + i * 4, Number(mapped[i]!));
      children.push(writeBox("stco", body));
    }
  });
  return writeBox("stbl", concat(...children));
}

function rebuildContainerChild(
  boxBytes: Uint8Array,
  targetType: string,
  fn: (childBytes: Uint8Array) => Uint8Array,
): Uint8Array {
  const b = readBox(boxBytes, 0, boxBytes.byteLength);
  const children: Uint8Array[] = [];
  eachBox(boxBytes, b.dataStart, b.end, (child) => {
    const raw = boxBytes.slice(child.start, child.end);
    children.push(child.type === targetType ? fn(raw) : raw);
  });
  return writeBox(b.type, concat(...children));
}

function rebuildMoovOffsets(moov: Uint8Array, spans: readonly BoxOffsetSpan[]): Uint8Array {
  return rebuildContainerChild(moov, "trak", (trak) =>
    rebuildContainerChild(trak, "mdia", (mdia) =>
      rebuildContainerChild(mdia, "minf", (minf) =>
        rebuildContainerChild(minf, "stbl", (stbl) => rebuildStblChunkOffsets(stbl, spans)),
      ),
    ),
  );
}

function countChunkOffsetTables(moov: Uint8Array): number {
  let count = 0;
  const walk = (start: number, end: number) => {
    eachBox(moov, start, end, (b) => {
      if (b.type === "stco" || b.type === "co64") count++;
      else if (b.type === "trak" || b.type === "mdia" || b.type === "minf" || b.type === "stbl") {
        walk(b.dataStart, b.end);
      }
    });
  };
  walk(8, moov.byteLength);
  return count;
}

function remapMoovChunkOffsetsForFaststart(
  origMoov: Uint8Array,
  ftypSize: bigint,
  freePaddingBytes: bigint,
  keptBoxes: readonly Box[],
): Uint8Array {
  let assumedMoovLen = BigInt(origMoov.byteLength);
  const maxIters = Math.max(8, countChunkOffsetTables(origMoov) + 4);
  for (let iter = 0; iter < maxIters; iter++) {
    let cursor = ftypSize + assumedMoovLen + freePaddingBytes;
    const spans: BoxOffsetSpan[] = keptBoxes.map((b) => {
      const sp: BoxOffsetSpan = {
        oldStart: BigInt(b.start),
        oldEnd: BigInt(b.end),
        newStart: cursor,
      };
      cursor += BigInt(b.size);
      return sp;
    });
    const rebuilt = rebuildMoovOffsets(origMoov, spans);
    if (BigInt(rebuilt.byteLength) === assumedMoovLen) {
      return rebuilt;
    }
    assumedMoovLen = BigInt(rebuilt.byteLength);
  }
  throw new Error("retag: chunk offset table failed to converge during faststart remux");
}

/**
 * Re-tags an existing progressive M4A/MP4 buffer with AMDL's canonical faststart layout:
 * - Fast path 1 (`in-place-head`): when input already has `ftyp -> moov -> [free/skip...] -> mdat`
 *   and the updated `moov` fits in `oldMoov + adjacentFree` with `rem === 0` or `rem >= 8`,
 *   puts the remainder immediately after `ilst` without shifting `mdat` or rewriting `stco`/`co64`.
 * - Fast path 2 (`stream-faststart`): rebuilds `ftyp -> moov(remapped stco/co64, padded meta) -> keptBoxes`,
 *   preserving trailing boxes, `moov/udta` non-`meta` boxes (e.g. `swre`), raw `cnID`, and
 *   automatically upgrading/downgrading `stco <-> co64` to fixed-point convergence.
 */
export function retagMP4(mp4Bytes: Uint8Array, tags: MP4TrackTags, opts: RetagMP4Options = {}): RetagMP4Result {
  const merge = opts.merge ?? true;
  const preferInPlace = opts.preferInPlace ?? true;
  const freePaddingBytes = opts.freePaddingBytes ?? DEFAULT_RETAG_FREE_PADDING_BYTES;
  if (
    freePaddingBytes !== 0 &&
    (!Number.isInteger(freePaddingBytes) || freePaddingBytes < MIN_FREE_BOX_BYTES || freePaddingBytes > MAX_UINT32)
  ) {
    throw new Error(`retag: freePaddingBytes must be 0 or between ${MIN_FREE_BOX_BYTES} and ${MAX_UINT32}`);
  }

  const boxes: Box[] = [];
  eachBox(mp4Bytes, 0, mp4Bytes.byteLength, (b) => boxes.push(b));

  let ftyp: Box | null = null;
  let moov: Box | null = null;
  let ftypCount = 0;
  let moovCount = 0;
  let moovIdx = -1;
  let mdatCount = 0;
  let moofCount = 0;
  for (let i = 0; i < boxes.length; i++) {
    const b = boxes[i]!;
    if (b.type === "ftyp") {
      ftyp = b;
      ftypCount++;
    } else if (b.type === "moov") {
      moov = b;
      moovCount++;
      moovIdx = i;
    } else if (b.type === "mdat") {
      mdatCount++;
    } else if (b.type === "moof") {
      moofCount++;
    }
  }
  if (moofCount > 0 || ftypCount !== 1 || moovCount !== 1 || mdatCount === 0 || !ftyp || !moov || ftyp.start !== 0) {
    throw new Error("retag: unsupported MP4 box layout (requires progressive ftyp + single moov + mdat)");
  }
  if (ftyp.header !== 8 || moov.header !== 8 || u32be(mp4Bytes, ftyp.start) === 0 || u32be(mp4Bytes, moov.start) === 0) {
    throw new Error("retag: top-level ftyp/moov must use standard 32-bit headers");
  }

  const origMoov = mp4Bytes.subarray(moov.start, moov.end);
  const existingUdtaBox = findChild(origMoov, 8, origMoov.byteLength, "udta");
  const existingUdtaRaw = existingUdtaBox ? origMoov.subarray(existingUdtaBox.start, existingUdtaBox.end) : undefined;
  const deleteSet = new Set((opts.deleteFields ?? []).map((d) => d.toLowerCase()));
  if (deleteSet.has("disknumber")) deleteSet.add("discnumber");
  if (deleteSet.has("disktotal")) deleteSet.add("disctotal");
  const deletingCatalogId = deleteSet.has("catalogid") || deleteSet.has("alltags");
  const preservedCnId =
    merge && tags.catalogId === undefined && !deletingCatalogId
      ? readMP4CatalogIdAtom(origMoov) ?? undefined
      : undefined;
  const finalTags = merge
    ? mergeTags(readMP4Tags(origMoov), tags, opts.deleteFields, opts.replaceCustomKeys)
    : tags;
  if (preservedCnId) {
    // Preserve raw cnID atom bytes verbatim (including explicit 64-bit encodings) across partial updates.
    finalTags.catalogId = undefined;
  }
  const extras = merge && !deleteSet.has("alltags") && existingUdtaRaw
    ? collectIlstExtras(existingUdtaRaw, finalTags, deleteSet)
    : undefined;
  const newUdta = buildUdtaMetaBox(extras?.tags ?? finalTags, existingUdtaRaw, preservedCnId, extras?.unknown ?? []);
  const newMoov = replaceMoovUdta(origMoov, newUdta);

  // Fast path 1: head-slot in-place rewrite (zero mdat shift, zero stco/co64 modification).
  if (preferInPlace && moovIdx === 1) {
    const allMdatAfter = boxes.every((b) => b.type !== "mdat" || b.start >= moov!.end);
    if (allMdatAfter) {
      let headSlotEnd = moov.end;
      for (let i = moovIdx + 1; i < boxes.length; i++) {
        const b = boxes[i]!;
        if ((b.type === "free" || b.type === "skip") && u32be(mp4Bytes, b.start) !== 0) {
          headSlotEnd = b.end;
          continue;
        }
        break;
      }
      const slotSize = headSlotEnd - moov.start;
      const rem = slotSize - newMoov.byteLength;
      if (rem === 0 || (rem >= MIN_FREE_BOX_BYTES && slotSize <= MAX_UINT32)) {
        const data = concat(
          mp4Bytes.subarray(0, moov.start),
          ...paddedMoovParts(newMoov, rem),
          mp4Bytes.subarray(headSlotEnd),
        );
        return { data, mode: "in-place-head" };
      }
    }
  }

  // Count padding once in the remap, then insert it after offset widths converge.
  const firstMdatIdx = boxes.findIndex((b) => b.type === "mdat");
  const keptBoxes: Box[] = [];
  for (let i = 0; i < boxes.length; i++) {
    const b = boxes[i]!;
    if (b.type === "ftyp" || b.type === "moov") continue;
    if ((b.type === "free" || b.type === "skip") && (firstMdatIdx < 0 || i < firstMdatIdx)) continue;
    keptBoxes.push(b);
  }

  const patchedMoov = remapMoovChunkOffsetsForFaststart(
    newMoov,
    BigInt(ftyp.size),
    BigInt(freePaddingBytes),
    keptBoxes,
  );
  const outParts: Uint8Array[] = [
    mp4Bytes.subarray(ftyp.start, ftyp.end),
    ...paddedMoovParts(patchedMoov, freePaddingBytes),
    ...keptBoxes.map((b) => mp4Bytes.subarray(b.start, b.end)),
  ];
  return { data: concat(...outParts), mode: "stream-faststart" };
}

/**
 * Updates only the embedded `©lyr` lyrics atom on an existing progressive M4A buffer,
 * skipping rewrite if unchanged and preserving all other tags, `covr`, `swre`, raw `cnID`,
 * and faststart layout (aligned with AMDL `rewriteLyrics`).
 */
export function rewriteMP4Lyrics(
  mp4Bytes: Uint8Array,
  lyrics: string,
  opts: Omit<RetagMP4Options, "merge" | "deleteFields"> = {},
): { data: Uint8Array; changed: boolean; mode?: RetagMP4Mode } {
  const existing = readMP4Lyrics(mp4Bytes);
  if (existing.ok && existing.lyrics === lyrics) {
    return { data: mp4Bytes, changed: false };
  }
  const res = retagMP4(
    mp4Bytes,
    lyrics ? { lyrics } : {},
    {
      ...opts,
      merge: true,
      deleteFields: lyrics ? [] : ["lyrics"],
    },
  );
  return { data: res.data, changed: true, mode: res.mode };
}
