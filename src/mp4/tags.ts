// Pure-TypeScript iTunes MP4 metadata (moov.udta.meta.ilst) encoder.

import { concat, putU16be, putU32be, utf8 } from "../util/bytes.js";

export type ItunesAdvisory = 0 | 1 | 2; // 0=none, 1=explicit, 2=clean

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
  advisory?: ItunesAdvisory;
  itunesAlbumId?: number;
  itunesArtistId?: number;
  catalogId?: number;
  trackNumber?: number;
  trackTotal?: number;
  discNumber?: number;
  discTotal?: number;
  date?: string;
  cover?: Uint8Array;
  custom?: Record<string, string>;
  multiCustom?: Record<string, string[]>;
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

function advisoryAtom(advisory: ItunesAdvisory): Uint8Array {
  return boxStr("rtng", dataAtom(0x15, new Uint8Array([advisory])));
}

function int32DataAtom(fourCC: string, id: number): Uint8Array {
  const val = new Uint8Array(4);
  putU32be(val, 0, id >>> 0);
  return boxStr(fourCC, dataAtom(0x15, val));
}

function plIdAtom(albumId: number): Uint8Array {
  const val = new Uint8Array(8);
  putU32be(val, 4, albumId >>> 0);
  return boxStr("plID", dataAtom(0x15, val));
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

function fitsSignedInt32(n?: number): n is number {
  return typeof n === "number" && Number.isInteger(n) && n > 0 && n <= 0x7fffffff;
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

  if (tags.advisory) atoms.push(advisoryAtom(tags.advisory));
  if (fitsSignedInt32(tags.itunesAlbumId)) atoms.push(plIdAtom(tags.itunesAlbumId));
  if (fitsSignedInt32(tags.itunesArtistId)) atoms.push(int32DataAtom("atID", tags.itunesArtistId));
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
  if (tags.multiCustom) {
    for (const [rawKey, vals] of Object.entries(tags.multiCustom)) {
      const key = rawKey.toUpperCase();
      if (writtenCustom.has(key)) continue;
      const clean = vals.map((s) => s.trim()).filter(Boolean);
      if (clean.length > 0) atoms.push(freeformAtom(key, clean));
    }
  }
  if (fitsSignedInt32(tags.catalogId)) atoms.push(int32DataAtom("cnID", tags.catalogId));

  return boxStr("ilst", concat(...atoms));
}

export function buildUdtaMetaBox(tags: MP4TrackTags): Uint8Array {
  const hdlrPayload = new Uint8Array(25);
  hdlrPayload.set(utf8("mdir"), 8);
  hdlrPayload.set(utf8("appl"), 12);
  const hdlr = boxStr("hdlr", hdlrPayload);
  const ilst = buildIlstBox(tags);
  const metaPayload = concat(new Uint8Array(4), hdlr, ilst);
  return boxStr("udta", boxStr("meta", metaPayload));
}
