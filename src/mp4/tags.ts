// Pure-TypeScript iTunes MP4 metadata (moov.udta.meta.ilst) encoder
// with 64-bit integer IDs (cnID/plID/atID/cmID/geID/sfID) aligned with Hiro.

import { concat, putU16be, putU32be, putU64be, utf8 } from "../util/bytes.js";
import { eachBox, readBox } from "./box.js";

export type ItunesAdvisory = 0 | 1 | 2; // 0=none, 1=explicit, 2=clean
export type MP4IntegerId = number | bigint;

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
  copyright?: string;
  lyrics?: string;
  genre?: string;
  publisher?: string;
  purchaseDate?: string;
  trackTitle?: string;
  comment?: string;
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
  date?: string;
  cover?: Uint8Array;
  custom?: Record<string, string>;
  multiCustom?: Record<string, string[]>;
}

const MP4_INT32_MAX = 0x7fffffffn;
const MP4_INT64_MAX = 0x7fffffffffffffffn;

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

function coverAtom(cover: Uint8Array): Uint8Array {
  const isPng =
    cover.byteLength >= 4 &&
    cover[0] === 0x89 &&
    cover[1] === 0x50 &&
    cover[2] === 0x4e &&
    cover[3] === 0x47;
  return boxStr("covr", dataAtom(isPng ? 0x0e : 0x0d, cover));
}

function freeformAtom(name: string, values: string[]): Uint8Array {
  const meanPayload = concat(new Uint8Array(4), utf8("com.apple.iTunes"));
  const namePayload = concat(new Uint8Array(4), utf8(name.toUpperCase()));
  const parts: Uint8Array[] = [boxStr("mean", meanPayload), boxStr("name", namePayload)];
  for (const v of values) parts.push(dataAtom(0x01, utf8(v)));
  return boxStr("----", concat(...parts));
}

export function buildIlstBox(tags: MP4TrackTags): Uint8Array {
  const atoms: Uint8Array[] = [];

  if (tags.title) atoms.push(textAtom("nam", tags.title, true));
  if (tags.titleSort) atoms.push(textAtom("sonm", tags.titleSort, false));
  if (tags.album) atoms.push(textAtom("alb", tags.album, true));
  if (tags.albumSort) atoms.push(textAtom("soal", tags.albumSort, false));
  if (tags.albumArtist) atoms.push(textAtom("aART", tags.albumArtist, false));
  if (tags.albumArtistSort) atoms.push(textAtom("soaa", tags.albumArtistSort, false));
  if (tags.artist) atoms.push(textAtom("ART", tags.artist, true));
  if (tags.artistSort) atoms.push(textAtom("soar", tags.artistSort, false));
  if (tags.composer) atoms.push(textAtom("wrt", tags.composer, true));
  if (tags.composerSort) atoms.push(textAtom("soco", tags.composerSort, false));
  if (tags.copyright) atoms.push(textAtom("cprt", tags.copyright, false));
  if (tags.lyrics) atoms.push(textAtom("lyr", tags.lyrics, true));
  if (tags.genre) atoms.push(textAtom("gen", tags.genre, true));
  if (tags.publisher) atoms.push(textAtom("pub", tags.publisher, true));
  if (tags.purchaseDate) atoms.push(textAtom("purd", tags.purchaseDate, false));
  if (tags.trackTitle) atoms.push(textAtom("trk", tags.trackTitle, true));
  if (tags.comment) atoms.push(textAtom("cmt", tags.comment, true));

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
  if (tags.date) atoms.push(textAtom("day", tags.date, true));
  if (tags.cover && tags.cover.byteLength > 0) atoms.push(coverAtom(tags.cover));

  const writtenCustom = new Set<string>();
  if (tags.custom) {
    for (const [rawKey, rawVal] of Object.entries(tags.custom)) {
      const val = rawVal?.trim();
      if (!val) continue;
      const key = rawKey.toUpperCase();
      const extras = (tags.multiCustom?.[key] ?? []).filter((s) => s.trim() !== "");
      atoms.push(freeformAtom(key, [val, ...extras]));
      writtenCustom.add(key);
    }
  }
  if (tags.barcode?.trim() && !writtenCustom.has("BARCODE")) {
    atoms.push(freeformAtom("BARCODE", [tags.barcode.trim()]));
    writtenCustom.add("BARCODE");
  }
  if (tags.multiCustom) {
    for (const [rawKey, vals] of Object.entries(tags.multiCustom)) {
      const key = rawKey.toUpperCase();
      if (writtenCustom.has(key)) continue;
      const clean = vals.map((s) => s.trim()).filter(Boolean);
      if (clean.length > 0) atoms.push(freeformAtom(key, clean));
    }
  }
  const cnId = parsePositiveBigInt(tags.catalogId);
  if (cnId !== null) atoms.push(integerDataAtom("cnID", cnId, 4));

  return boxStr("ilst", concat(...atoms));
}

export function buildUdtaMetaBox(tags: MP4TrackTags, existingUdta?: Uint8Array): Uint8Array {
  const hdlrPayload = new Uint8Array(25);
  hdlrPayload.set(utf8("mdir"), 8);
  hdlrPayload.set(utf8("appl"), 12);
  const hdlr = boxStr("hdlr", hdlrPayload);
  const ilst = buildIlstBox(tags);
  const metaPayload = concat(new Uint8Array(4), hdlr, ilst);
  const meta = boxStr("meta", metaPayload);

  const udtaChildren: Uint8Array[] = [];
  if (existingUdta && existingUdta.byteLength >= 8) {
    try {
      const u = readBox(existingUdta, 0, existingUdta.byteLength);
      if (u.type === "udta") {
        eachBox(existingUdta, u.dataStart, u.end, (child) => {
          if (child.type !== "meta") {
            udtaChildren.push(existingUdta.slice(child.start, child.end));
          }
        });
      }
    } catch {
      // Ignore malformed existing udta and fall back to fresh meta-only udta.
    }
  }
  udtaChildren.push(meta);
  return boxStr("udta", concat(...udtaChildren));
}
