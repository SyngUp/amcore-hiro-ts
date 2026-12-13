import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  AmpApiClient,
  discTrackCount,
  enrichSongWithAlbum,
  maxDisc,
  normalizeSong,
  type CatalogCollection,
  type CatalogSong,
} from "../../src/ampapi/client.js";
import { aesCbcEncrypt } from "../../src/crypto/aes.js";
import { Downloader, buildAmdlTrackTags, formatArtistList } from "../../src/downloader/engine.js";
import {
  AAC_PRIMING_SAMPLES,
  AMDL_MULTI_VALUE_ARTIST_KEYS,
  FASTSTART_FREE_PADDING_BYTES,
  buildIlstBox,
  buildUdtaMetaBox,
  decryptFragmentDetailed,
  decryptFragmentsStream,
  eachBox,
  findChild,
  inspectInitDefaults,
  muxProgressiveM4A,
  plausibilityChecker,
  readBox,
  readLoudness,
  readMP4CatalogId,
  readMP4CatalogIdAtom,
  readMP4Lyrics,
  readMP4Tags,
  retagMP4,
  rewriteMP4Lyrics,
  skipInitPriming,
  transformInitSegment,
  writeBox,
  type FragmentKeyset,
} from "../../src/mp4/index.js";
import type { HttpClient } from "../../src/net/http.js";
import { concat, fromB64, putU16be, putU32be, putU64be, u16be, u32be, u64be, utf8 } from "../../src/util/bytes.js";

const tmpDir = mkdtempSync(join(tmpdir(), "amcore-amdl-parity-"));
afterAll(() => {
  rmSync(tmpDir, { recursive: true, force: true });
});

function hasFfmpeg(): boolean {
  try {
    execFileSync("ffmpeg", ["-version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function makeFragmentedAudio(codec: "alac" | "aac", sampleRate = 44100, extra: string[] = []): {
  init: Uint8Array;
  fragments: Uint8Array[];
} {
  const out = join(tmpDir, `src-${codec}-${sampleRate}-${Math.random().toString(36).slice(2)}.m4a`);
  execFileSync(
    "ffmpeg",
    [
      "-y",
      "-v",
      "error",
      "-f",
      "lavfi",
      "-i",
      `sine=frequency=440:sample_rate=${sampleRate}:duration=1.2`,
      "-ac",
      "2",
      "-c:a",
      codec,
      ...extra,
      "-movflags",
      "frag_keyframe+empty_moov+default_base_moof",
      out,
    ],
    { stdio: "pipe" },
  );
  const raw = new Uint8Array(readFileSync(out));
  const initParts: Uint8Array[] = [];
  const fragments: Uint8Array[] = [];
  let pendingMoof: Uint8Array | null = null;
  eachBox(raw, 0, raw.length, (b) => {
    if (b.type === "ftyp" || b.type === "moov") initParts.push(raw.slice(b.start, b.end));
    else if (b.type === "moof") pendingMoof = raw.slice(b.start, b.end);
    else if (b.type === "mdat" && pendingMoof) {
      fragments.push(concat(pendingMoof, raw.slice(b.start, b.end)));
      pendingMoof = null;
    }
  });
  return { init: concat(...initParts), fragments };
}

function topLevelBoxes(buf: Uint8Array): Array<{ type: string; start: number; size: number; end: number }> {
  const out: Array<{ type: string; start: number; size: number; end: number }> = [];
  eachBox(buf, 0, buf.byteLength, (b) => out.push({ type: b.type, start: b.start, size: b.size, end: b.end }));
  return out;
}

function taggedHead(data: Uint8Array) {
  const top = topLevelBoxes(data);
  expect(top.map((b) => b.type)).toEqual(["ftyp", "moov", "mdat"]);
  const udta = findChild(data, top[1]!.start + 8, top[1]!.end, "udta")!;
  const meta = findChild(data, udta.dataStart, udta.end, "meta")!;
  const ilst = findChild(data, meta.dataStart + 4, meta.end, "ilst")!;
  let padding = 0;
  eachBox(data, meta.dataStart + 4, meta.end, (b) => {
    expect(b.type).not.toBe("skip");
    if (b.type === "free") {
      expect(b.start).toBe(ilst.end);
      expect(data.subarray(b.dataStart, b.end).every((v) => v === 0)).toBe(true);
      padding = b.size;
    }
  });
  return { mdat: top[2]!.start, padding, meta };
}

function readFourCCLatin1(buf: Uint8Array, off: number): string {
  return String.fromCharCode(buf[off]!, buf[off + 1]!, buf[off + 2]!, buf[off + 3]!);
}

const VALID_1X1_PNG = fromB64(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
);

describe("AMDL M4A tagging & catalog metadata parity", () => {
  it("folds legacy free/skip into meta and handles exact fit, tiny gaps and overflow", () => {
    const ftyp = writeBox("ftyp", utf8("M4A "));
    const moov = writeBox("moov", buildUdtaMetaBox({}));
    const mdat = writeBox("mdat", utf8("sample"));
    const tags = { title: "x" };
    const growth = buildIlstBox(tags).length - buildIlstBox({}).length;
    for (const gap of [-1, 0, 1, 2, 3, 4, 5, 6, 7, 8]) {
      const src = concat(ftyp, moov, writeBox("skip", new Uint8Array(growth + gap - 16)), writeBox("free", new Uint8Array()), mdat);
      const result = retagMP4(src, tags);
      const fits = gap === 0 || gap >= 8;
      expect(result.mode).toBe(fits ? "in-place-head" : "stream-faststart");
      const head = taggedHead(result.data);
      expect(head.padding).toBe(fits ? gap : FASTSTART_FREE_PADDING_BYTES);
      if (fits) expect(head.mdat).toBe(src.length - mdat.length);
      expect(result.data.subarray(head.mdat)).toEqual(mdat);
    }
    const src = concat(ftyp, moov, mdat);
    expect(taggedHead(retagMP4(src, tags, { freePaddingBytes: 0 }).data).padding).toBe(0);
    expect(() => retagMP4(src, tags, { freePaddingBytes: 7 })).toThrow(/freePaddingBytes/);
    expect(() => retagMP4(src, tags, { freePaddingBytes: 0xffffffff })).toThrow(/freePaddingBytes/);
  });

  it("keeps meta flags, handler and opaque siblings through repeated edits", () => {
    const handler = writeBox("hdlr", utf8("opaque-handler"));
    const opaque = writeBox("abcd", utf8("opaque-sibling"));
    const flags = new Uint8Array([0, 0, 1, 2]);
    const unknown = writeBox("zzzz", utf8("unknown item"));
    const meta = writeBox("meta", concat(
      flags, handler, writeBox("skip", new Uint8Array(1024)), writeBox("ilst", unknown), opaque,
    ));
    const src = concat(
      writeBox("ftyp", utf8("M4A ")), writeBox("moov", writeBox("udta", meta)), writeBox("mdat", utf8("sample")),
    );
    const lyrics = rewriteMP4Lyrics(src, "line");
    const gain = retagMP4(lyrics.data, { custom: { REPLAYGAIN_TRACK_GAIN: "-4 dB" } });
    for (const result of [lyrics, gain]) {
      expect(result.mode).toBe("in-place-head");
      expect(result.data.length).toBe(src.length);
      const { meta, padding } = taggedHead(result.data);
      expect(padding).toBeGreaterThan(8);
      expect(result.data.slice(meta.dataStart, meta.dataStart + 4 + handler.length)).toEqual(concat(flags, handler));
      expect(result.data.slice(meta.end - opaque.length, meta.end)).toEqual(opaque);
      const ilst = findChild(result.data, meta.dataStart + 4, meta.end, "ilst")!;
      const item = findChild(result.data, ilst.dataStart, ilst.end, "zzzz")!;
      expect(result.data.slice(item.start, item.end)).toEqual(unknown);
      expect(readMP4Tags(result.data).lyrics).toBe("line");
    }
  });

  it("formats multi-artist strings and builds AMDL-exact MP4TrackTags (sort tags, albumRelease, custom & multiCustom)", () => {
    expect(formatArtistList("A & B", ["A", "B"], "")).toBe("A & B");
    expect(formatArtistList("A & B", ["A", "B"], "; ")).toBe("A; B");
    expect(formatArtistList("Solo", ["Solo"], "; ")).toBe("Solo");

    const song: CatalogSong = {
      id: "1742081234",
      name: "Midnight Signal",
      artistName: "Artist One & Artist Two",
      artists: ["Artist One", "Artist Two"],
      albumName: "Neon Horizon",
      composerName: "Composer X",
      genreNames: ["Electronic", "Music"],
      releaseDate: "2026-04-01",
      albumRelease: "2026-04-15",
      trackNumber: 2,
      trackCount: 12,
      discNumber: 1,
      discCount: 2,
      isrc: "USRC17607839",
      contentRating: "explicit",
      hasLyrics: true,
      appleDigitalMaster: true,
      albumId: "1742081000",
      albumArtist: "Album Artist A & Album Artist B",
      albumArtists: ["Album Artist A", "Album Artist B"],
      artistId: "99887766",
      copyright: "℗ 2026 Neon Records",
      recordLabel: "Neon Records",
      upc: "196589000123",
      hiResLossless: true,
      audioTraits: ["lossless", "hi-res-lossless"],
    };

    const tags = buildAmdlTrackTags({
      id: song.id,
      songMeta: song,
      cover: VALID_1X1_PNG,
      lyrics: "[00:01.00]Hello world",
      artistSeparator: "; ",
    });

    expect(tags.title).toBe("Midnight Signal");
    expect(tags.titleSort).toBe("Midnight Signal");
    expect(tags.artist).toBe("Artist One; Artist Two");
    expect(tags.artistSort).toBe("Artist One & Artist Two");
    expect(tags.album).toBe("Neon Horizon");
    expect(tags.albumSort).toBe("Neon Horizon");
    expect(tags.albumArtist).toBe("Album Artist A; Album Artist B");
    expect(tags.albumArtistSort).toBe("Album Artist A & Album Artist B");
    expect(tags.composer).toBe("Composer X");
    expect(tags.composerSort).toBe("Composer X");
    expect(tags.genre).toBe("Electronic");
    expect(tags.date).toBe("2026-04-15"); // prefers albumRelease over track releaseDate
    expect(tags.copyright).toBe("℗ 2026 Neon Records");
    expect(tags.publisher).toBe("Neon Records");
    expect(tags.advisory).toBe(1);
    expect(tags.trackNumber).toBe(2);
    expect(tags.trackTotal).toBe(12);
    expect(tags.discNumber).toBe(1);
    expect(tags.discTotal).toBe(2);
    expect(tags.itunesAlbumId).toBe(1742081000);
    expect(tags.itunesArtistId).toBe(99887766);
    expect(tags.catalogId).toBe(1742081234);
    expect(tags.barcode).toBeUndefined(); // AMDL writes UPC, not duplicate BARCODE
    expect(tags.custom).toEqual({
      PERFORMER: "Artist One & Artist Two",
      RELEASETIME: "2026-04-01",
      ISRC: "USRC17607839",
      LABEL: "Neon Records",
      UPC: "196589000123",
      ARTISTS: "Artist One",
      ALBUMARTISTS: "Album Artist A",
    });
    expect(tags.multiCustom).toEqual({
      ARTISTS: ["Artist Two"],
      ALBUMARTISTS: ["Album Artist B"],
    });

    // Verify ilst atom wire order matches AMDL (go-mp4tag + trailing cnID).
    const ilst = buildIlstBox(tags);
    const atomNames: string[] = [];
    eachBox(ilst, 8, ilst.byteLength, (b) => {
      atomNames.push(readFourCCLatin1(ilst, b.start + 4));
    });
    expect(atomNames.indexOf("\xa9nam")).toBeLessThan(atomNames.indexOf("sonm"));
    expect(atomNames.indexOf("----")).toBeLessThan(atomNames.indexOf("covr"));
    expect(atomNames[atomNames.length - 1]).toBe("cnID");

    // Round-trip through readMP4Tags on synthetic moov shell.
    const moov = writeBox("moov", buildUdtaMetaBox(tags));
    const parsed = readMP4Tags(moov);
    expect(parsed.title).toBe(tags.title);
    expect(parsed.titleSort).toBe(tags.titleSort);
    expect(parsed.artist).toBe(tags.artist);
    expect(parsed.artistSort).toBe(tags.artistSort);
    expect(parsed.albumArtist).toBe(tags.albumArtist);
    expect(parsed.albumArtistSort).toBe(tags.albumArtistSort);
    expect(parsed.composerSort).toBe(tags.composerSort);
    expect(parsed.date).toBe("2026-04-15");
    expect(parsed.lyrics).toBe("[00:01.00]Hello world");
    expect(parsed.custom).toEqual(tags.custom);
    expect(parsed.multiCustom).toEqual(tags.multiCustom);
    expect(parsed.catalogId).toBe(1742081234);
    expect(parsed.itunesAlbumId).toBe(1742081000);
    expect(parsed.itunesArtistId).toBe(99887766);
    expect(parsed.cover).toEqual(VALID_1X1_PNG);
    expect(parsed.pictures?.length).toBe(1);
    expect(parsed.pictures?.[0]?.format).toBe("png");
    expect(readMP4CatalogId(moov)).toBe(1742081234n);
    expect(readMP4Lyrics(moov)).toEqual({ lyrics: "[00:01.00]Hello world", ok: true });
  });

  it("propagates album fields, compilation albumArtists guard, and multi-disc per-disc trackCount in ampapi", async () => {
    const rawMultiDiscAlbum = {
      data: [
        {
          id: "album-99",
          type: "albums",
          attributes: {
            name: "Double Disc LP",
            artistName: "Main Duo",
            releaseDate: "2025-11-20",
            copyright: "℗ 2025 Label Co",
            recordLabel: "Label Co",
            upc: "123456789012",
            trackCount: 3,
            isCompilation: false,
            artwork: { url: "https://is1-ssl.mzstatic.com/alb/{w}x{h}bb.jpg" },
          },
          relationships: {
            artists: {
              data: [
                { id: "art-1", attributes: { name: "Alpha" } },
                { id: "art-2", attributes: { name: "Beta" } },
              ],
            },
            tracks: {
              data: [
                {
                  id: "s1",
                  type: "songs",
                  attributes: { name: "D1T1", artistName: "Alpha & Beta", discNumber: 1, trackNumber: 1, releaseDate: "2025-11-01" },
                  relationships: { artists: { data: [{ id: "art-1", attributes: { name: "Alpha" } }, { id: "art-2", attributes: { name: "Beta" } }] } },
                },
                {
                  id: "s2",
                  type: "songs",
                  attributes: { name: "D1T2", artistName: "Alpha", discNumber: 1, trackNumber: 2 },
                },
                {
                  id: "s3",
                  type: "songs",
                  attributes: { name: "D2T1", artistName: "Beta", discNumber: 2, trackNumber: 1 },
                },
              ],
            },
          },
        },
      ],
    };

    const http: HttpClient = {
      async do(req) {
        return {
          status: 200,
          headers: new Map([["content-type", ["application/json"]]]),
          body: utf8(JSON.stringify(rawMultiDiscAlbum)),
          url: req.url,
          via: "direct",
        };
      },
    };
    const api = new AmpApiClient({
      http,
      developerTokenProvider: async () => ({ token: "dev-tok" }),
    });
    const album = await api.getAlbum("us", "album-99");
    expect(album.artists).toEqual(["Alpha", "Beta"]);
    expect(album.copyright).toBe("℗ 2025 Label Co");
    expect(album.tracks).toHaveLength(3);
    expect(album.tracks[0]!.albumId).toBe("album-99");
    expect(album.tracks[0]!.albumArtists).toEqual(["Alpha", "Beta"]);
    expect(album.tracks[0]!.artists).toEqual(["Alpha", "Beta"]);
    expect(album.tracks[0]!.albumRelease).toBe("2025-11-20");
    expect(album.tracks[0]!.copyright).toBe("℗ 2025 Label Co");
    expect(album.tracks[0]!.recordLabel).toBe("Label Co");
    expect(album.tracks[0]!.upc).toBe("123456789012");
    expect(album.tracks[0]!.discCount).toBe(2);
    expect(album.tracks[0]!.trackCount).toBe(2); // disc 1 has 2 tracks, not total 3!
    expect(album.tracks[2]!.trackCount).toBe(1); // disc 2 has 1 track

    expect(maxDisc(album.tracks)).toBe(2);
    expect(discTrackCount(album.tracks, 1)).toBe(2);
    expect(discTrackCount(album.tracks, 2)).toBe(1);

    // Compilation albums must not leak albumArtists onto "Various Artists".
    const compSong = normalizeSong({
      id: "c1",
      type: "songs",
      attributes: { name: "Comp Track", artistName: "Guest" },
      relationships: {
        albums: {
          data: [
            {
              id: "comp-alb",
              attributes: { name: "Hits", artistName: "Various Artists", isCompilation: true, releaseDate: "2026-01-01" },
              relationships: { artists: { data: [{ id: "1", attributes: { name: "Guest" } }] } },
            },
          ],
        },
      },
    })!;
    expect(compSong.isCompilation).toBe(true);
    expect(compSong.albumArtists).toBeUndefined();

    // Enrich playlist stub from full album collection.
    const playlistStub: CatalogSong = {
      id: "s3",
      name: "D2T1",
      artistName: "Beta",
      albumName: "Double Disc LP",
      genreNames: [],
      discNumber: 2,
      trackNumber: 1,
      hasLyrics: false,
      appleDigitalMaster: false,
      hiResLossless: false,
      audioTraits: [],
    };
    const enriched = enrichSongWithAlbum(playlistStub, album as CatalogCollection);
    expect(enriched.discCount).toBe(2);
    expect(enriched.trackCount).toBe(1);
    expect(enriched.upc).toBe("123456789012");
    expect(enriched.albumArtists).toEqual(["Alpha", "Beta"]);
  });
});

describe.skipIf(!hasFfmpeg())("AMDL progressive M4A container, sample groups, edit lists & re-tagging parity", () => {
  it("replaces indexed FFmpeg mdta values without dropping other keys or duplicating titles", () => {
    const path = join(tmpDir, "indexed.m4a");
    execFileSync("ffmpeg", [
      "-v", "error", "-f", "lavfi", "-i", "sine=duration=0.1", "-c:a", "alac",
      "-movflags", "use_metadata_tags", "-metadata", "title=Original",
      "-metadata", "artist=Artist", "-metadata", "special=custom",
      "-metadata", "track=3/12", "-metadata", "disc=1/3", path,
    ]);
    for (const title of ["Changed", "Updated"]) {
      const result = retagMP4(new Uint8Array(readFileSync(path)), { title });
      writeFileSync(path, result.data);
      const info = JSON.parse(execFileSync("ffprobe", [
        "-v", "error", "-show_entries", "format_tags=title,artist,special", "-of", "json", path,
      ], { encoding: "utf8" }));
      expect(info.format.tags).toEqual({ title, artist: "Artist", special: "custom" });
      expect(readMP4Tags(result.data).title).toBe(title);
    }
    const source = new Uint8Array(readFileSync(path));
    const edited = retagMP4(source, { trackNumber: 7, discTotal: 4 });
    expect(readMP4Tags(edited.data)).toMatchObject({ trackNumber: 7, trackTotal: 12, discNumber: 1, discTotal: 4 });
    const deleted = retagMP4(source, {}, { deleteFields: ["tracktotal", "disknumber"] });
    expect(readMP4Tags(deleted.data)).toMatchObject({ trackNumber: 3, trackTotal: 0, discNumber: 0, discTotal: 3 });
    writeFileSync(path, edited.data);
    const info = JSON.parse(execFileSync("ffprobe", [
      "-v", "error", "-show_entries", "format_tags=track,disc", "-of", "json", path,
    ], { encoding: "utf8" }));
    expect(info.format.tags).toEqual({ track: "7/12", disc: "1/4" });
  });

  it("writes canonical 16 KiB faststart free padding, preserves swre & trak/udta/ludt, normalizes headers, and passes ffmpeg/ffprobe", () => {
    const { init, fragments } = makeFragmentedAudio("alac", 44100);
    const cleanInit = transformInitSegment(init, 1.2);

    // Inject Apple-shaped moov/udta/swre and trak/udta/ludt (Sound Check) into init,
    // and zero out mvhd rate/volume + tkhd flags/volume to verify normalization.
    const moov = findChild(cleanInit, 0, cleanInit.byteLength, "moov")!;
    const trak = findChild(cleanInit, moov.dataStart, moov.end, "trak")!;
    const mvhd = findChild(cleanInit, moov.dataStart, moov.end, "mvhd")!;
    const tkhd = findChild(cleanInit, trak.dataStart, trak.end, "tkhd")!;

    const mvhdMod = cleanInit.slice(mvhd.start, mvhd.end);
    putU32be(mvhdMod, 8 + 20, 0); // rate = 0
    putU16be(mvhdMod, 8 + 24, 0); // volume = 0

    const tkhdMod = cleanInit.slice(tkhd.start, tkhd.end);
    putU32be(tkhdMod, 8, 0x00000001); // flags != 3
    putU16be(tkhdMod, 8 + 36, 0); // audio volume = 0

    // Valid ISO/IEC 14496-12 tlou box (-16.0 LKFS -> 167 * 0.25 - 57.75 = -16.0)
    const tlouPayload = new Uint8Array([
      0, 0, 0, 0, // v0 fullbox
      0, 0, // ids = 0
      0, 0, 0, // peaks = 0
      0, // reserved
      1, // measurement count = 1
      1, 167, 0, // method=PROGRAM_LOUDNESS(1), value=167 (-16.0 LKFS)
    ]);
    const trakUdta = writeBox("udta", writeBox("ludt", writeBox("tlou", tlouPayload)));
    const swre = writeBox("swre", utf8("U\xc41.25.36.42"));
    const unknown = writeBox("zzzz", utf8("init metadata"));
    const moovUdta = writeBox("udta", concat(swre, writeBox("meta", concat(new Uint8Array(4), writeBox("ilst", unknown)))));

    const trakParts: Uint8Array[] = [];
    eachBox(cleanInit, trak.dataStart, trak.end, (c) => {
      if (c.type === "tkhd") trakParts.push(tkhdMod);
      else trakParts.push(cleanInit.slice(c.start, c.end));
    });
    trakParts.push(trakUdta);

    const moovParts: Uint8Array[] = [];
    eachBox(cleanInit, moov.dataStart, moov.end, (c) => {
      if (c.type === "mvhd") moovParts.push(mvhdMod);
      else if (c.type === "trak") moovParts.push(writeBox("trak", concat(...trakParts)));
      else if (c.type !== "udta") moovParts.push(cleanInit.slice(c.start, c.end));
    });
    moovParts.push(moovUdta);

    const ftyp = findChild(cleanInit, 0, cleanInit.byteLength, "ftyp")!;
    const appleShapedInit = concat(cleanInit.slice(ftyp.start, ftyp.end), writeBox("moov", concat(...moovParts)));

    const muxed = muxProgressiveM4A(
      appleShapedInit,
      fragments,
      {
        title: "Apple Shaped Track",
        titleSort: "Apple Shaped Track",
        artist: "A; B",
        artistSort: "A & B",
        album: "Test Album",
        albumSort: "Test Album",
        albumArtist: "A",
        albumArtistSort: "A",
        date: "2026-06-01",
        catalogId: 987654321,
        cover: VALID_1X1_PNG,
        custom: { PERFORMER: "A & B", ARTISTS: "A" },
        multiCustom: { ARTISTS: ["B"] },
      },
      { faststart: true, repairAlac: true },
    );

    const head = taggedHead(muxed.data);
    expect(head.padding).toBe(FASTSTART_FREE_PADDING_BYTES);
    const items = findChild(muxed.data, head.meta.dataStart + 4, head.meta.end, "ilst")!;
    const item = findChild(muxed.data, items.dataStart, items.end, "zzzz")!;
    expect(muxed.data.slice(item.start, item.end)).toEqual(unknown);

    // 2. moov/udta children order: [swre, meta]
    const outMoov = findChild(muxed.data, 0, muxed.data.byteLength, "moov")!;
    const outUdta = findChild(muxed.data, outMoov.dataStart, outMoov.end, "udta")!;
    const udtaChildren: string[] = [];
    eachBox(muxed.data, outUdta.dataStart, outUdta.end, (c) => udtaChildren.push(c.type));
    expect(udtaChildren).toEqual(["swre", "meta"]);

    // 3. trak/udta/ludt loudness preserved!
    const loud = readLoudness(muxed.data);
    expect(loud.ok).toBe(true);
    expect(loud.loudness.lkfs).toBeCloseTo(-16.0, 4);

    // 4. mvhd rate/volume & tkhd flags/volume normalized!
    const outMvhd = findChild(muxed.data, outMoov.dataStart, outMoov.end, "mvhd")!;
    expect(u32be(muxed.data, outMvhd.dataStart + 20)).toBe(0x00010000);
    expect(u16be(muxed.data, outMvhd.dataStart + 24)).toBe(0x0100);
    const outTrak = findChild(muxed.data, outMoov.dataStart, outMoov.end, "trak")!;
    const outTkhd = findChild(muxed.data, outTrak.dataStart, outTrak.end, "tkhd")!;
    expect(u32be(muxed.data, outTkhd.dataStart) & 0xffffff).toBe(0x000003);
    expect(u16be(muxed.data, outTkhd.dataStart + 36)).toBe(0x0100);

    // 5. ffmpeg decodes cleanly!
    const outPath = join(tmpDir, "canonical.m4a");
    writeFileSync(outPath, muxed.data);
    execFileSync("ffmpeg", ["-v", "error", "-i", outPath, "-f", "null", "-"], { stdio: "pipe" });

    // 6. In-place head-slot lyrics rewrite (zero mdat shift, identical file length)!
    const origMdatStart = head.mdat;
    const rw1 = rewriteMP4Lyrics(muxed.data, "[00:00.50]Updated in place!");
    expect(rw1.changed).toBe(true);
    expect(rw1.mode).toBe("in-place-head");
    expect(rw1.data.byteLength).toBe(muxed.data.byteLength);
    expect(taggedHead(rw1.data).mdat).toBe(origMdatStart);
    expect(taggedHead(rw1.data).padding).toBeLessThan(head.padding);
    expect(rw1.data.subarray(origMdatStart)).toEqual(muxed.data.subarray(origMdatStart));
    expect(readMP4Lyrics(rw1.data)).toEqual({ lyrics: "[00:00.50]Updated in place!", ok: true });
    expect(readMP4CatalogId(rw1.data)).toBe(987654321n);

    // Unchanged lyrics skips rewrite!
    const rwSame = rewriteMP4Lyrics(rw1.data, "[00:00.50]Updated in place!");
    expect(rwSame.changed).toBe(false);
    expect(rwSame.data).toBe(rw1.data);

    // 7. Head-slot overflow triggers streaming faststart remux with fresh 16 KiB free box & valid stco!
    const bigCover = new Uint8Array(24 * 1024);
    bigCover.set(VALID_1X1_PNG, 0);
    const retagged = retagMP4(
      rw1.data,
      {
        title: "Overflow Remuxed",
        pictures: [{ format: "png", data: bigCover }],
        custom: { ARTISTS: "Solo New" },
      },
      {
        merge: true,
        deleteFields: ["allpictures"],
        replaceCustomKeys: AMDL_MULTI_VALUE_ARTIST_KEYS,
      },
    );
    expect(retagged.mode).toBe("stream-faststart");
    const overflow = taggedHead(retagged.data);
    expect(overflow.padding).toBe(FASTSTART_FREE_PADDING_BYTES);
    expect(retagged.data.subarray(overflow.mdat)).toEqual(muxed.data.subarray(origMdatStart));
    const retaggedTags = readMP4Tags(retagged.data);
    expect(retaggedTags.title).toBe("Overflow Remuxed");
    expect(retaggedTags.custom?.ARTISTS).toBe("Solo New");
    expect(retaggedTags.multiCustom?.ARTISTS).toBeUndefined(); // old "B" replaced, not appended!
    expect(retaggedTags.custom?.PERFORMER).toBe("A & B"); // unrelated custom preserved!
    expect(readMP4CatalogId(retagged.data)).toBe(987654321n);

    const overflowPath = join(tmpDir, "overflow.m4a");
    writeFileSync(overflowPath, retagged.data);
    execFileSync("ffmpeg", ["-v", "error", "-i", overflowPath, "-f", "null", "-"], { stdio: "pipe" });
  });

  it("flattens & deduplicates fragment-local sgpd/sbgp roll sample groups (0x10001+) and passes ffmpeg", () => {
    const { init, fragments } = makeFragmentedAudio("aac", 44100, ["-b:a", "128k"]);
    const cleanInit = transformInitSegment(init, 1.2);

    // Inject fragment-local sgpd("roll", -1) and sbgp("roll", index=65537) into each fragment traf!
    let expectedTotalSamples = 0;
    const withRollFrags = fragments.map((frag) => {
      const moof = findChild(frag, 0, frag.byteLength, "moof")!;
      const mdat = findChild(frag, 0, frag.byteLength, "mdat")!;
      const traf = findChild(frag, moof.dataStart, moof.end, "traf")!;
      const trun = findChild(frag, traf.dataStart, traf.end, "trun")!;
      const sampleCount = u32be(frag, trun.dataStart + 4);
      expectedTotalSamples += sampleCount;

      // sgpd v1, groupingType="roll", defaultLength=2, entryCount=1, rollDistance=-1 (0xffff)
      const sgpdBody = new Uint8Array(18);
      putU32be(sgpdBody, 0, 1 << 24);
      sgpdBody.set(utf8("roll"), 4);
      putU32be(sgpdBody, 8, 2);
      putU32be(sgpdBody, 12, 1);
      putU16be(sgpdBody, 16, 0xffff);
      const sgpd = writeBox("sgpd", sgpdBody);

      // sbgp v0, groupingType="roll", entryCount=1, count=sampleCount, index=0x10001
      const sbgpBody = new Uint8Array(20);
      sbgpBody.set(utf8("roll"), 4);
      putU32be(sbgpBody, 8, 1);
      putU32be(sbgpBody, 12, sampleCount);
      putU32be(sbgpBody, 16, 65537);
      const sbgp = writeBox("sbgp", sbgpBody);

      const addedBytes = sgpd.byteLength + sbgp.byteLength;
      const newTrafChildren: Uint8Array[] = [];
      eachBox(frag, traf.dataStart, traf.end, (c) => {
        const raw = frag.slice(c.start, c.end);
        if (c.type === "trun") {
          const flags = u32be(raw, 8) & 0xffffff;
          if (flags & 1) {
            const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
            dv.setInt32(16, dv.getInt32(16, false) + addedBytes, false);
          }
        }
        newTrafChildren.push(raw);
      });
      newTrafChildren.push(sgpd, sbgp);
      const newMoofChildren: Uint8Array[] = [];
      eachBox(frag, moof.dataStart, moof.end, (c) => {
        if (c.type === "traf") newMoofChildren.push(writeBox("traf", concat(...newTrafChildren)));
        else newMoofChildren.push(frag.slice(c.start, c.end));
      });
      return concat(writeBox("moof", concat(...newMoofChildren)), frag.slice(mdat.start, mdat.end));
    });

    const muxed = muxProgressiveM4A(cleanInit, withRollFrags, { title: "Roll AAC" }, { faststart: true, repairAlac: false });
    const moov = findChild(muxed.data, 0, muxed.data.byteLength, "moov")!;
    const trak = findChild(muxed.data, moov.dataStart, moov.end, "trak")!;
    const mdia = findChild(muxed.data, trak.dataStart, trak.end, "mdia")!;
    const minf = findChild(muxed.data, mdia.dataStart, mdia.end, "minf")!;
    const stbl = findChild(muxed.data, minf.dataStart, minf.end, "stbl")!;

    const outSgpd = findChild(muxed.data, stbl.dataStart, stbl.end, "sgpd");
    const outSbgp = findChild(muxed.data, stbl.dataStart, stbl.end, "sbgp");
    expect(outSgpd).not.toBeNull();
    expect(outSbgp).not.toBeNull();
    // Deduplicated to 1 entry in sgpd!
    expect(u32be(muxed.data, outSgpd!.dataStart + 12)).toBe(1);
    // RLE-coalesced to 1 run covering all samples with index 1!
    expect(u32be(muxed.data, outSbgp!.dataStart + 8)).toBe(1);
    expect(u32be(muxed.data, outSbgp!.dataStart + 12)).toBe(expectedTotalSamples);
    expect(u32be(muxed.data, outSbgp!.dataStart + 16)).toBe(1);

    const rollPath = join(tmpDir, "roll.m4a");
    writeFileSync(rollPath, muxed.data);
    execFileSync("ffmpeg", ["-v", "error", "-i", rollPath, "-f", "null", "-"], { stdio: "pipe" });
  });

  it("supports co64 encoding, co64->stco downgrade on retag, raw 64-bit cnID preservation, and SkipPriming elst", () => {
    const { init, fragments } = makeFragmentedAudio("aac", 44100, ["-b:a", "128k"]);
    const cleanWithPriming = transformInitSegment(init, { durationSeconds: 0, primingSamples: AAC_PRIMING_SAMPLES });

    // Confirm SkipPriming inserted indefinite elst (segmentDuration=0, mediaTime=2112).
    const initMoov = findChild(cleanWithPriming, 0, cleanWithPriming.byteLength, "moov")!;
    const initTrak = findChild(cleanWithPriming, initMoov.dataStart, initMoov.end, "trak")!;
    const initEdts = findChild(cleanWithPriming, initTrak.dataStart, initTrak.end, "edts")!;
    const initElst = findChild(cleanWithPriming, initEdts.dataStart, initEdts.end, "elst")!;
    expect(u32be(cleanWithPriming, initElst.dataStart + 8)).toBe(0);
    expect(u32be(cleanWithPriming, initElst.dataStart + 12)).toBe(AAC_PRIMING_SAMPLES);

    // Mux with forceCo64=true and a 64-bit cnID!
    const bigCnId = 5_000_000_000n;
    const muxed = muxProgressiveM4A(
      cleanWithPriming,
      fragments,
      { title: "Co64 Priming", catalogId: bigCnId },
      { faststart: true, forceCo64: true, repairAlac: false },
    );

    const moov = findChild(muxed.data, 0, muxed.data.byteLength, "moov")!;
    const mvhd = findChild(muxed.data, moov.dataStart, moov.end, "mvhd")!;
    const trak = findChild(muxed.data, moov.dataStart, moov.end, "trak")!;
    const mdia = findChild(muxed.data, trak.dataStart, trak.end, "mdia")!;
    const mdhd = findChild(muxed.data, mdia.dataStart, mdia.end, "mdhd")!;
    const minf = findChild(muxed.data, mdia.dataStart, mdia.end, "minf")!;
    const stbl = findChild(muxed.data, minf.dataStart, minf.end, "stbl")!;
    const edts = findChild(muxed.data, trak.dataStart, trak.end, "edts")!;
    const elst = findChild(muxed.data, edts.dataStart, edts.end, "elst")!;

    // Indefinite priming placeholder adopted mdhd.timescale (44100) for exact sample duration!
    const mdhdTs = u32be(muxed.data, mdhd.dataStart + 12);
    const mdhdDur = u32be(muxed.data, mdhd.dataStart + 16);
    expect(u32be(muxed.data, mvhd.dataStart + 12)).toBe(mdhdTs);
    expect(u32be(muxed.data, elst.dataStart + 8)).toBe(mdhdDur - AAC_PRIMING_SAMPLES);
    expect(u32be(muxed.data, elst.dataStart + 12)).toBe(AAC_PRIMING_SAMPLES);

    // Verify co64 is present instead of stco.
    const co64 = findChild(muxed.data, stbl.dataStart, stbl.end, "co64")!;
    expect(u64be(muxed.data, co64.dataStart + 8)).toBe(BigInt(taggedHead(muxed.data).mdat + 8));
    const local = rewriteMP4Lyrics(muxed.data, "same slot");
    expect(local.mode).toBe("in-place-head");
    expect(local.data.slice(co64.start, co64.end)).toEqual(muxed.data.slice(co64.start, co64.end));
    expect(taggedHead(local.data).mdat).toBe(taggedHead(muxed.data).mdat);
    expect(findChild(muxed.data, stbl.dataStart, stbl.end, "stco")).toBeNull();

    // Rewrite lyrics and force stream-faststart -> downgrades co64 to stco AND preserves raw 64-bit cnID!
    const origCnAtom = readMP4CatalogIdAtom(muxed.data)!;
    expect(origCnAtom.byteLength).toBe(32); // 8B cnID + 8B data + 8B type/locale + 8B int64
    const rw = rewriteMP4Lyrics(muxed.data, "[00:01.00]Keep 64-bit cnID", { preferInPlace: false });
    expect(rw.changed).toBe(true);
    expect(rw.mode).toBe("stream-faststart");
    expect(taggedHead(rw.data).padding).toBe(FASTSTART_FREE_PADDING_BYTES);
    expect(readMP4CatalogIdAtom(rw.data)).toEqual(origCnAtom);
    expect(readMP4CatalogId(rw.data)).toBe(bigCnId);

    const rwMoov = findChild(rw.data, 0, rw.data.byteLength, "moov")!;
    const rwTrak = findChild(rw.data, rwMoov.dataStart, rwMoov.end, "trak")!;
    const rwMdia = findChild(rw.data, rwTrak.dataStart, rwTrak.end, "mdia")!;
    const rwMinf = findChild(rw.data, rwMdia.dataStart, rwMdia.end, "minf")!;
    const rwStbl = findChild(rw.data, rwMinf.dataStart, rwMinf.end, "stbl")!;
    const stco = findChild(rw.data, rwStbl.dataStart, rwStbl.end, "stco")!;
    expect(u32be(rw.data, stco.dataStart + 8)).toBe(taggedHead(rw.data).mdat + 8);
    expect(findChild(rw.data, rwStbl.dataStart, rwStbl.end, "co64")).toBeNull();

    const co64Path = join(tmpDir, "co64-retagged.m4a");
    writeFileSync(co64Path, rw.data);
    execFileSync("ffmpeg", ["-v", "error", "-i", co64Path, "-f", "null", "-"], { stdio: "pipe" });
  });

  it("strips moof-level pssh, adjusts multi-trun data_offset relatively, checks plausibility per sdi, and captures pre-collapse trex sdi", async () => {
    // 1. Pre-collapse trex default_sample_description_index != 1 + v1 mvhd/mdhd/tkhd duration patching
    const mvhdV1 = new Uint8Array(108);
    mvhdV1[0] = 1;
    putU32be(mvhdV1, 20, 1000);
    const tkhdV1 = new Uint8Array(96);
    tkhdV1[0] = 1;
    putU32be(tkhdV1, 20, 7);
    const mdhdV1 = new Uint8Array(36);
    mdhdV1[0] = 1;
    putU32be(mdhdV1, 20, 44100);
    const trexBody = new Uint8Array(24);
    putU32be(trexBody, 4, 7);
    putU32be(trexBody, 8, 2); // defaultSampleDescIndex = 2!
    putU32be(trexBody, 12, 1024);
    putU32be(trexBody, 16, 256);
    const v1Init = writeBox(
      "moov",
      concat(
        writeBox("mvhd", mvhdV1),
        writeBox("trak", concat(writeBox("tkhd", tkhdV1), writeBox("mdia", writeBox("mdhd", mdhdV1)))),
        writeBox("mvex", writeBox("trex", trexBody)),
      ),
    );
    const defs = inspectInitDefaults(v1Init);
    expect(defs.trackId).toBe(7);
    expect(defs.defaultSampleDescIndex).toBe(2);
    expect(defs.defaultSampleDuration).toBe(1024);
    expect(defs.defaultSampleSize).toBe(256);

    const patchedV1 = transformInitSegment(v1Init, 10.5);
    const pMoov = findChild(patchedV1, 0, patchedV1.byteLength, "moov")!;
    const pMvhd = findChild(patchedV1, pMoov.dataStart, pMoov.end, "mvhd")!;
    const pTrak = findChild(patchedV1, pMoov.dataStart, pMoov.end, "trak")!;
    const pTkhd = findChild(patchedV1, pTrak.dataStart, pTrak.end, "tkhd")!;
    const pMdia = findChild(patchedV1, pTrak.dataStart, pTrak.end, "mdia")!;
    const pMdhd = findChild(patchedV1, pMdia.dataStart, pMdia.end, "mdhd")!;
    expect(u64be(patchedV1, pMvhd.dataStart + 24)).toBe(10500n);
    expect(u64be(patchedV1, pTkhd.dataStart + 28)).toBe(10500n);
    expect(u64be(patchedV1, pMdhd.dataStart + 24)).toBe(BigInt(Math.round(10.5 * 44100)));

    // 2. Multi-trun + moof-level pssh stripping preserves relative offsets between trun 1 and trun 2!
    const key = new Uint8Array(16).fill(0x11);
    const iv = new Uint8Array(16).fill(0x22);
    const p1 = new Uint8Array(32).fill(0x41);
    const p2 = new Uint8Array(32).fill(0x42);
    const e1 = aesCbcEncrypt(key, iv, p1);
    const e2 = aesCbcEncrypt(key, iv, p2);
    const pssh = writeBox("pssh", new Uint8Array(24));
    const tfhd = writeBox("tfhd", new Uint8Array([0, 0x02, 0, 0, 0, 0, 0, 1])); // default-base-is-moof
    const makeTrun = (dataOffset: number, sz: number) => {
      const b = new Uint8Array(16);
      putU32be(b, 0, 0x000201); // data_offset_present | sample_size_present
      putU32be(b, 4, 1);
      putU32be(b, 8, dataOffset);
      putU32be(b, 12, sz);
      return writeBox("trun", b);
    };
    const dummyTraf = writeBox("traf", concat(tfhd, makeTrun(0, 32), makeTrun(0, 32)));
    const dummyMoof = writeBox("moof", concat(pssh, dummyTraf));
    const mdatHeaderStart = dummyMoof.byteLength;
    const realTraf = writeBox(
      "traf",
      concat(tfhd, makeTrun(mdatHeaderStart + 8, 32), makeTrun(mdatHeaderStart + 8 + 32, 32)),
    );
    const realMoof = writeBox("moof", concat(pssh, realTraf));
    const frag = concat(realMoof, writeBox("mdat", concat(e1, e2)));

    const keyset: FragmentKeyset = { byDescIndex: new Map([[1, { key, iv }]]), fallback: { key, iv } };
    const dec = decryptFragmentDetailed(frag, keyset, { extractSamples: true, emitFragmentBytes: true });
    expect(dec.samples[0]!.data).toEqual(p1);
    expect(dec.samples[1]!.data).toEqual(p2);

    const outMoof = findChild(dec.fragmentBytes!, 0, dec.fragmentBytes!.byteLength, "moof")!;
    expect(findChild(dec.fragmentBytes!, outMoof.dataStart, outMoof.end, "pssh")).toBeNull();
    const outTraf = findChild(dec.fragmentBytes!, outMoof.dataStart, outMoof.end, "traf")!;
    const outOffsets: number[] = [];
    eachBox(dec.fragmentBytes!, outTraf.dataStart, outTraf.end, (c) => {
      if (c.type === "trun") outOffsets.push(u32be(dec.fragmentBytes!, c.dataStart + 8));
    });
    expect(outOffsets).toEqual([outMoof.size + 8, outMoof.size + 8 + 32]);

    // 3. Per-sdi plausibility check in decryptFragmentsStream: sdi=1 passes, sdi=2 fails & refreshes!
    const { fragments: alacFrags } = makeFragmentedAudio("alac", 44100, ["-frag_duration", "400000"]);
    expect(alacFrags.length).toBeGreaterThanOrEqual(2);
    const key1 = new Uint8Array(16).fill(0x31);
    const key2 = new Uint8Array(16).fill(0x32);
    const badKey2 = new Uint8Array(16).fill(0x99);
    const patchSdiAndEncrypt = (f: Uint8Array, sdi: number, k: Uint8Array): Uint8Array => {
      const m = findChild(f, 0, f.byteLength, "moof")!;
      const md = findChild(f, 0, f.byteLength, "mdat")!;
      const tr = findChild(f, m.dataStart, m.end, "traf")!;
      const tfhdBox = findChild(f, tr.dataStart, tr.end, "tfhd")!;
      const trunBox = findChild(f, tr.dataStart, tr.end, "trun")!;
      // Rebuild tfhd with sample_description_index flag (0x02) + existing flags
      const origFlags = u32be(f, tfhdBox.dataStart) & 0xffffff;
      const trackId = u32be(f, tfhdBox.dataStart + 4);
      const tfhdExtra = f.slice(tfhdBox.dataStart + 8, tfhdBox.end);
      const newTfhdBody = new Uint8Array(12 + tfhdExtra.byteLength);
      putU32be(newTfhdBody, 0, origFlags | 0x000002);
      putU32be(newTfhdBody, 4, trackId);
      putU32be(newTfhdBody, 8, sdi);
      newTfhdBody.set(tfhdExtra, 12);
      const newTfhd = writeBox("tfhd", newTfhdBody);
      const delta = newTfhd.byteLength - tfhdBox.size;

      // Encrypt samples in mdat
      const trunFlags = u32be(f, trunBox.dataStart) & 0xffffff;
      const cnt = u32be(f, trunBox.dataStart + 4);
      let q = trunBox.dataStart + 8;
      if (trunFlags & 1) q += 4;
      if (trunFlags & 4) q += 4;
      const mdatOut = f.slice(md.start, md.end);
      let pos = md.header;
      for (let i = 0; i < cnt; i++) {
        if (trunFlags & 0x100) q += 4;
        const sz = trunFlags & 0x200 ? u32be(f, q) : 0;
        if (trunFlags & 0x200) q += 4;
        if (trunFlags & 0x400) q += 4;
        if (trunFlags & 0x800) q += 4;
        const aligned = sz & ~15;
        if (aligned > 0) mdatOut.set(aesCbcEncrypt(k, iv, mdatOut.subarray(pos, pos + aligned)), pos);
        pos += sz;
      }

      const trafParts: Uint8Array[] = [];
      eachBox(f, tr.dataStart, tr.end, (c) => {
        if (c.type === "tfhd") trafParts.push(newTfhd);
        else if (c.type === "trun") {
          const r = f.slice(c.start, c.end);
          if ((u32be(r, 8) & 1) !== 0) putU32be(r, 16, u32be(r, 16) + delta);
          trafParts.push(r);
        } else trafParts.push(f.slice(c.start, c.end));
      });
      const moofParts: Uint8Array[] = [];
      eachBox(f, m.dataStart, m.end, (c) => {
        if (c.type === "traf") moofParts.push(writeBox("traf", concat(...trafParts)));
        else moofParts.push(f.slice(c.start, c.end));
      });
      return concat(writeBox("moof", concat(...moofParts)), mdatOut);
    };

    const fSdi1 = patchSdiAndEncrypt(alacFrags[0]!, 1, key1);
    const fSdi2 = patchSdiAndEncrypt(alacFrags[1]!, 2, key2);
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(fSdi1);
        c.enqueue(fSdi2);
        c.close();
      },
    });
    let refreshedCount = 0;
    const outFrags: Uint8Array[] = [];
    for await (const res of decryptFragmentsStream(stream, {
      mode: "passthrough",
      keys: {
        byDescIndex: new Map([
          [1, { key: key1, iv }],
          [2, { key: badKey2, iv }], // sdi=1 valid, sdi=2 wrong!
        ]),
        fallback: { key: badKey2, iv },
      },
      plausibilityCheck: plausibilityChecker("alac"),
      onBadKey: async () => {
        refreshedCount++;
        return {
          byDescIndex: new Map([
            [1, { key: key1, iv }],
            [2, { key: key2, iv }],
          ]),
          fallback: { key: key2, iv },
        };
      },
    })) {
      outFrags.push(res.fragmentBytes!);
    }
    expect(refreshedCount).toBe(1);
    expect(outFrags).toHaveLength(2);

    // Confirm unrecovered plausibility failure throws instead of silently yielding garbage!
    const failStream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(fSdi2);
        c.close();
      },
    });
    await expect(async () => {
      for await (const _ of decryptFragmentsStream(failStream, {
        mode: "passthrough",
        keys: { byDescIndex: new Map([[2, { key: badKey2, iv }]]), fallback: { key: badKey2, iv } },
        plausibilityCheck: plausibilityChecker("alac"),
        onBadKey: async () => null,
      })) {
        // should throw
      }
    }).rejects.toThrow(/plausibility/i);
  });
});

describe("skipInitPriming standalone", () => {
  it("replaces an existing edts box and upgrades to v1 when duration exceeds uint32", () => {
    const mvhdV1 = new Uint8Array(108);
    mvhdV1[0] = 1;
    putU32be(mvhdV1, 20, 44100);
    putU64be(mvhdV1, 24, 5_000_000_000n);
    const mdhdV1 = new Uint8Array(36);
    mdhdV1[0] = 1;
    putU32be(mdhdV1, 20, 44100);
    putU64be(mdhdV1, 24, 5_000_000_000n);
    const tkhd = new Uint8Array(84);
    const init = writeBox(
      "moov",
      concat(
        writeBox("mvhd", mvhdV1),
        writeBox(
          "trak",
          concat(
            writeBox("tkhd", tkhd),
            writeBox("edts", writeBox("elst", new Uint8Array(8))),
            writeBox("mdia", writeBox("mdhd", mdhdV1)),
          ),
        ),
      ),
    );
    const out = skipInitPriming(init, AAC_PRIMING_SAMPLES);
    const moov = findChild(out, 0, out.byteLength, "moov")!;
    const trak = findChild(out, moov.dataStart, moov.end, "trak")!;
    const edts = findChild(out, trak.dataStart, trak.end, "edts")!;
    const elst = findChild(out, edts.dataStart, edts.end, "elst")!;
    expect(out[elst.dataStart]).toBe(1); // v1 64-bit elst!
    expect(u64be(out, elst.dataStart + 8)).toBe(5_000_000_000n - BigInt(AAC_PRIMING_SAMPLES));
    expect(u64be(out, elst.dataStart + 16)).toBe(BigInt(AAC_PRIMING_SAMPLES));
  });
});

describe("Adversarial review regressions (R1 findings #1-#9)", () => {
  const zeroKey = new Uint8Array(16);
  const zeroIv = new Uint8Array(16);
  const noopKeys: FragmentKeyset = {
    byDescIndex: new Map([[1, { key: zeroKey, iv: zeroIv }]]),
    fallback: { key: zeroKey, iv: zeroIv },
  };

  function makeExt64Mdat(payload: Uint8Array): Uint8Array {
    const out = new Uint8Array(16 + payload.byteLength);
    putU32be(out, 0, 1);
    out.set(utf8("mdat"), 4);
    putU64be(out, 8, BigInt(16 + payload.byteLength));
    out.set(payload, 16);
    return out;
  }

  function makeTfhd(opts: {
    trackId?: number;
    baseDataOffset?: bigint;
    descIndex?: number;
    defaultDuration?: number;
    defaultSize?: number;
    defaultBaseIsMoof?: boolean;
  }): Uint8Array {
    let flags = 0;
    let len = 8;
    if (opts.baseDataOffset !== undefined) {
      flags |= 0x000001;
      len += 8;
    }
    if (opts.descIndex !== undefined) {
      flags |= 0x000002;
      len += 4;
    }
    if (opts.defaultDuration !== undefined) {
      flags |= 0x000008;
      len += 4;
    }
    if (opts.defaultSize !== undefined) {
      flags |= 0x000010;
      len += 4;
    }
    if (opts.defaultBaseIsMoof) flags |= 0x020000;
    const body = new Uint8Array(len);
    putU32be(body, 0, flags);
    putU32be(body, 4, opts.trackId ?? 1);
    let q = 8;
    if (opts.baseDataOffset !== undefined) {
      putU64be(body, q, opts.baseDataOffset);
      q += 8;
    }
    if (opts.descIndex !== undefined) {
      putU32be(body, q, opts.descIndex);
      q += 4;
    }
    if (opts.defaultDuration !== undefined) {
      putU32be(body, q, opts.defaultDuration);
      q += 4;
    }
    if (opts.defaultSize !== undefined) {
      putU32be(body, q, opts.defaultSize);
    }
    return writeBox("tfhd", body);
  }

  function makeTrun(opts: { dataOffset?: number; sizes?: number[]; sampleCount?: number }): Uint8Array {
    const sizes = opts.sizes;
    const count = opts.sampleCount ?? sizes?.length ?? 0;
    let flags = 0;
    let len = 8;
    if (opts.dataOffset !== undefined) {
      flags |= 0x000001;
      len += 4;
    }
    if (sizes) {
      flags |= 0x000200;
      len += sizes.length * 4;
    }
    const body = new Uint8Array(len);
    const dv = new DataView(body.buffer);
    putU32be(body, 0, flags);
    putU32be(body, 4, count);
    let q = 8;
    if (opts.dataOffset !== undefined) {
      dv.setInt32(q, opts.dataOffset, false);
      q += 4;
    }
    if (sizes) {
      for (const sz of sizes) {
        putU32be(body, q, sz);
        q += 4;
      }
    }
    return writeBox("trun", body);
  }

  it("#1A: adjusts trun.data_offset when 16-byte extended mdat header shrinks to 8 bytes", () => {
    const payload = new Uint8Array([0x11, 0x22, 0x33, 0x44]); // < 16 bytes -> untouched by cbcs block alignment
    const tfhd = makeTfhd({ defaultBaseIsMoof: true, defaultDuration: 1024 });
    // Build draft moof to compute exact moof size, then fill trun.data_offset = moofSize + 16 (ext mdat hdr).
    const draftTrun = makeTrun({ dataOffset: 0, sizes: [4] });
    const draftMoof = writeBox("moof", writeBox("traf", concat(tfhd, draftTrun)));
    const trun = makeTrun({ dataOffset: draftMoof.byteLength + 16, sizes: [4] });
    const moof = writeBox("moof", writeBox("traf", concat(tfhd, trun)));
    const frag = concat(moof, makeExt64Mdat(payload));

    const res = decryptFragmentDetailed(frag, noopKeys, { extractSamples: true, emitFragmentBytes: true });
    expect(res.samples).toHaveLength(1);
    expect(Array.from(res.samples[0]!.data)).toEqual([0x11, 0x22, 0x33, 0x44]);

    const out = res.fragmentBytes!;
    const outMoof = findChild(out, 0, out.byteLength, "moof")!;
    const outMdat = findChild(out, 0, out.byteLength, "mdat")!;
    const outTraf = findChild(out, outMoof.dataStart, outMoof.end, "traf")!;
    const outTrun = findChild(out, outTraf.dataStart, outTraf.end, "trun")!;
    const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    const rewrittenOff = dv.getInt32(outTrun.dataStart + 8, false);
    expect(outMoof.start + rewrittenOff).toBe(outMdat.dataStart);
    expect(rewrittenOff).toBe(outMoof.size + 8);
  });

  it("#1B: shifts second moof tfhd.base_data_offset after stripping pssh from first moof", () => {
    const payload1 = new Uint8Array([0xaa, 0xbb]);
    const payload2 = new Uint8Array([0xcc, 0xdd]);
    const pssh = writeBox("pssh", new Uint8Array(24)); // 32 bytes total

    const tfhd1 = makeTfhd({ defaultBaseIsMoof: true, defaultDuration: 1024, defaultSize: 2 });
    const trun1 = makeTrun({ sampleCount: 1 });
    const moof1 = writeBox("moof", concat(pssh, writeBox("traf", concat(tfhd1, trun1))));
    const mdat1 = writeBox("mdat", payload1);

    const draftTfhd2 = makeTfhd({ baseDataOffset: 0n, defaultDuration: 1024, defaultSize: 2 });
    const trun2 = makeTrun({ sampleCount: 1 });
    const draftMoof2 = writeBox("moof", writeBox("traf", concat(draftTfhd2, trun2)));
    const origMdat2DataStart = moof1.byteLength + mdat1.byteLength + draftMoof2.byteLength + 8;

    const tfhd2 = makeTfhd({ baseDataOffset: BigInt(origMdat2DataStart), defaultDuration: 1024, defaultSize: 2 });
    const moof2 = writeBox("moof", writeBox("traf", concat(tfhd2, trun2)));
    const mdat2 = writeBox("mdat", payload2);

    const combined = concat(moof1, mdat1, moof2, mdat2);
    const res = decryptFragmentDetailed(combined, noopKeys, { extractSamples: true, emitFragmentBytes: true });
    expect(res.samples.map((s) => Array.from(s.data))).toEqual([
      [0xaa, 0xbb],
      [0xcc, 0xdd],
    ]);

    const out = res.fragmentBytes!;
    const outBoxes: ReturnType<typeof readBox>[] = [];
    eachBox(out, 0, out.byteLength, (b) => outBoxes.push(b));
    expect(outBoxes.map((b) => b.type)).toEqual(["moof", "mdat", "moof", "mdat"]);
    const outMoof2 = outBoxes[2]!;
    const outMdat2 = outBoxes[3]!;
    const outTraf2 = findChild(out, outMoof2.dataStart, outMoof2.end, "traf")!;
    const outTfhd2 = findChild(out, outTraf2.dataStart, outTraf2.end, "tfhd")!;
    const newBase = u64be(out, outTfhd2.dataStart + 8);
    expect(newBase).toBe(BigInt(outMdat2.dataStart));
    expect(newBase).toBe(BigInt(origMdat2DataStart - pssh.byteLength));
  });

  it("#2: honors explicit tfhd.base_data_offset when first trun omits data_offset in decrypt & progressive mux", () => {
    const payload = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
    const draftTfhd = makeTfhd({ baseDataOffset: 0n, defaultDuration: 1024 });
    const trun = makeTrun({ sizes: [2] }); // NO data_offset flag!
    const draftMoof = writeBox("moof", writeBox("traf", concat(draftTfhd, trun)));
    const targetPos = BigInt(draftMoof.byteLength + 8 + 2); // points at 0xBE 0xEF inside mdat
    const moof = writeBox(
      "moof",
      writeBox("traf", concat(makeTfhd({ baseDataOffset: targetPos, defaultDuration: 1024 }), trun)),
    );
    const frag = concat(moof, writeBox("mdat", payload));

    const dec = decryptFragmentDetailed(frag, noopKeys, { extractSamples: true, emitFragmentBytes: true });
    expect(dec.samples).toHaveLength(1);
    expect(Array.from(dec.samples[0]!.data)).toEqual([0xbe, 0xef]);

    if (hasFfmpeg()) {
      const { init } = makeFragmentedAudio("aac", 44100);
      const cleanInit = transformInitSegment(init);
      const muxed = muxProgressiveM4A(cleanInit, [frag], { title: "BaseOffset" }, { repairAlac: false });
      const outMdat = findChild(muxed.data, 0, muxed.data.byteLength, "mdat")!;
      expect(Array.from(muxed.data.subarray(outMdat.dataStart, outMdat.end))).toEqual([0xbe, 0xef]);
    }
  });

  it("#3: checks plausibility independently per SDI in mixed-SDI fragments instead of capping at first 8 samples", async () => {
    // Construct one fragment with two trafs: traf1 has 8 valid samples (SDI 1), traf2 has 1 bad sample (SDI 2).
    const validMarker = new Uint8Array(16).fill(0x11);
    const badMarker = new Uint8Array(16).fill(0xee);
    const key1 = new Uint8Array(16).fill(0x21);
    const key2Good = new Uint8Array(16).fill(0x22);
    const key2Bad = new Uint8Array(16).fill(0x99);
    const iv = new Uint8Array(16).fill(0x33);

    const enc1 = aesCbcEncrypt(key1, iv, validMarker);
    const enc2 = aesCbcEncrypt(key2Good, iv, validMarker);
    const mdatPayload = concat(enc1, enc1, enc1, enc1, enc1, enc1, enc1, enc1, enc2);

    const traf1 = writeBox(
      "traf",
      concat(
        makeTfhd({ descIndex: 1, defaultDuration: 1024 }),
        makeTrun({ sizes: new Array(8).fill(16) }),
      ),
    );
    const traf2 = writeBox(
      "traf",
      concat(
        makeTfhd({ descIndex: 2, defaultDuration: 1024 }),
        makeTrun({ sizes: [16] }),
      ),
    );
    const mixedFrag = concat(writeBox("moof", concat(traf1, traf2)), writeBox("mdat", mdatPayload));

    // Plausibility checker that mimics real audio checkers: inspects at most the first 8 samples of whatever array it receives.
    const cappedChecker = (samples: Uint8Array[]): boolean => {
      const limit = Math.min(samples.length, 8);
      for (let i = 0; i < limit; i++) {
        if (samples[i]![0] !== validMarker[0] || samples[i]![0] === badMarker[0]) return false;
      }
      return limit > 0;
    };

    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(mixedFrag);
        c.close();
      },
    });

    let refreshed = 0;
    const results: Uint8Array[] = [];
    for await (const res of decryptFragmentsStream(stream, {
      mode: "samples",
      keys: {
        byDescIndex: new Map([
          [1, { key: key1, iv }],
          [2, { key: key2Bad, iv }], // SDI 1 passes all 8, SDI 2 (9th sample) fails!
        ]),
        fallback: { key: key2Bad, iv },
      },
      plausibilityCheck: cappedChecker,
      onBadKey: async () => {
        refreshed++;
        return {
          byDescIndex: new Map([
            [1, { key: key1, iv }],
            [2, { key: key2Good, iv }],
          ]),
          fallback: { key: key2Good, iv },
        };
      },
    })) {
      results.push(...res.samples.map((s) => s.data));
    }

    expect(refreshed).toBe(1);
    expect(results).toHaveLength(9);
    expect(results[8]![0]).toBe(validMarker[0]);
  });

  it.skipIf(!hasFfmpeg())("#4: preserves fragment sgpd v2 default sample group when traf omits sbgp", () => {
    const { init, fragments } = makeFragmentedAudio("aac", 44100);
    const cleanInit = transformInitSegment(init);

    // Strip any existing sgpd/sbgp from init & fragment 0, then inject sgpd v2 (roll, default=1, roll_distance=-1) with NO sbgp.
    const f0 = fragments[0]!;
    const moof = findChild(f0, 0, f0.byteLength, "moof")!;
    const mdat = findChild(f0, 0, f0.byteLength, "mdat")!;
    const traf = findChild(f0, moof.dataStart, moof.end, "traf")!;

    const sgpdV2Body = new Uint8Array(22);
    sgpdV2Body[0] = 2; // version 2
    sgpdV2Body.set(utf8("roll"), 4);
    putU32be(sgpdV2Body, 8, 2); // default_length = 2
    putU32be(sgpdV2Body, 12, 1); // default_group_description_index = 1
    putU32be(sgpdV2Body, 16, 1); // entry_count = 1
    new DataView(sgpdV2Body.buffer).setInt16(20, -1, false); // roll_distance = -1
    const sgpdV2 = writeBox("sgpd", sgpdV2Body);

    const trafParts: Uint8Array[] = [];
    eachBox(f0, traf.dataStart, traf.end, (b) => {
      if (b.type === "sgpd" || b.type === "sbgp") return;
      trafParts.push(f0.slice(b.start, b.end));
    });
    trafParts.push(sgpdV2);
    const newTraf = writeBox("traf", concat(...trafParts));
    const moofParts: Uint8Array[] = [];
    eachBox(f0, moof.dataStart, moof.end, (b) => {
      moofParts.push(b.type === "traf" ? newTraf : f0.slice(b.start, b.end));
    });
    const newMoof = writeBox("moof", concat(...moofParts));
    // Re-adjust trun.data_offset since moof grew by sgpdV2.
    const sizeDelta = newMoof.byteLength - moof.size;
    const outTraf = findChild(newMoof, 8, newMoof.byteLength, "traf")!;
    const outTrun = findChild(newMoof, outTraf.dataStart, outTraf.end, "trun")!;
    if ((u32be(newMoof, outTrun.dataStart) & 1) !== 0) {
      const dv = new DataView(newMoof.buffer, newMoof.byteOffset, newMoof.byteLength);
      dv.setInt32(outTrun.dataStart + 8, dv.getInt32(outTrun.dataStart + 8, false) + sizeDelta, false);
    }
    const patchedFrag = concat(newMoof, f0.slice(mdat.start, mdat.end));

    const muxed = muxProgressiveM4A(cleanInit, [patchedFrag], { title: "SGPD v2 Default" }, { repairAlac: false });
    const outMoov = findChild(muxed.data, 0, muxed.data.byteLength, "moov")!;
    const outTrak = findChild(muxed.data, outMoov.dataStart, outMoov.end, "trak")!;
    const outMdia = findChild(muxed.data, outTrak.dataStart, outTrak.end, "mdia")!;
    const outMinf = findChild(muxed.data, outMdia.dataStart, outMdia.end, "minf")!;
    const outStbl = findChild(muxed.data, outMinf.dataStart, outMinf.end, "stbl")!;

    const stblTypes: string[] = [];
    eachBox(muxed.data, outStbl.dataStart, outStbl.end, (b) => stblTypes.push(b.type));
    expect(stblTypes).toContain("sgpd");
    expect(stblTypes).toContain("sbgp");

    const outSgpd = findChild(muxed.data, outStbl.dataStart, outStbl.end, "sgpd")!;
    const sgpdVer = muxed.data[outSgpd.dataStart]!;
    const entryStart = sgpdVer >= 2 ? outSgpd.dataStart + 20 : outSgpd.dataStart + 16;
    const rollDist = new DataView(muxed.data.buffer, muxed.data.byteOffset, muxed.data.byteLength).getInt16(
      entryStart,
      false,
    );
    expect(rollDist).toBe(-1);
  });

  it.skipIf(!hasFfmpeg())("#5, #6, #7: preserves ©too on rewriteMP4Lyrics, updates BARCODE, deletes picture:1 & alltags cnID", () => {
    const srcPath = join(tmpDir, "ffmpeg-encoder-tag.m4a");
    execFileSync(
      "ffmpeg",
      [
        "-y",
        "-v",
        "error",
        "-f",
        "lavfi",
        "-i",
        "sine=frequency=440:duration=0.1:sample_rate=44100",
        "-c:a",
        "aac",
        "-movflags",
        "+faststart",
        srcPath,
      ],
      { stdio: "pipe" },
    );
    const origBytes = new Uint8Array(readFileSync(srcPath));

    const hasTooAtom = (buf: Uint8Array): boolean => {
      const moov = findChild(buf, 0, buf.byteLength, "moov");
      if (!moov) return false;
      const udta = findChild(buf, moov.dataStart, moov.end, "udta");
      if (!udta) return false;
      const meta = findChild(buf, udta.dataStart, udta.end, "meta");
      if (!meta) return false;
      const ilst = findChild(buf, meta.dataStart + 4, meta.end, "ilst");
      if (!ilst) return false;
      let found = false;
      eachBox(buf, ilst.dataStart, ilst.end, (b) => {
        if (buf[b.start + 4] === 0xa9 && buf[b.start + 5] === 0x74 && buf[b.start + 6] === 0x6f && buf[b.start + 7] === 0x6f) {
          found = true;
        }
      });
      return found;
    };

    expect(hasTooAtom(origBytes)).toBe(true);

    // #5: rewriteMP4Lyrics must preserve ©too!
    const rw = rewriteMP4Lyrics(origBytes, "[00:00.00]Hello");
    expect(rw.changed).toBe(true);
    expect(hasTooAtom(rw.data)).toBe(true);
    expect(readMP4Lyrics(rw.data)).toEqual({ lyrics: "[00:00.00]Hello", ok: true });

    // #6: updating barcode over an existing BARCODE custom atom must overwrite cleanly!
    const withOldBarcode = retagMP4(rw.data, { barcode: "old", catalogId: 123 }).data;
    expect(readMP4Tags(withOldBarcode).custom?.BARCODE).toBe("old");
    const withNewBarcode = retagMP4(withOldBarcode, { barcode: "new" }).data;
    expect(readMP4Tags(withNewBarcode).custom?.BARCODE).toBe("new");
    expect(hasTooAtom(withNewBarcode)).toBe(true);

    // #7A: picture:1 (1-based) deletes only the first cover!
    const pic1 = VALID_1X1_PNG;
    const pic2 = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0xff, 0xd9]);
    const twoPics = retagMP4(withNewBarcode, {
      pictures: [
        { format: "png", data: pic1 },
        { format: "jpeg", data: pic2 },
      ],
    }).data;
    expect(readMP4Tags(twoPics).pictures).toHaveLength(2);
    const afterDelPic1 = retagMP4(twoPics, {}, { deleteFields: ["picture:1"] }).data;
    const tagsAfterDelPic1 = readMP4Tags(afterDelPic1);
    expect(tagsAfterDelPic1.pictures).toHaveLength(1);
    expect(tagsAfterDelPic1.pictures![0]!.format).toBe("jpeg");
    expect(Array.from(tagsAfterDelPic1.pictures![0]!.data)).toEqual(Array.from(pic2));

    // #7B: deleteFields: ["alltags"] clears cnID (and ©too) instead of re-injecting preserved cnID!
    expect(readMP4CatalogId(afterDelPic1)).toBe(123n);
    const afterAllTags = retagMP4(afterDelPic1, {}, { deleteFields: ["alltags"] }).data;
    expect(readMP4CatalogId(afterAllTags)).toBeNull();
    expect(readMP4Tags(afterAllTags).custom).toBeUndefined();
    expect(hasTooAtom(afterAllTags)).toBe(false);
    // Pictures are kept by alltags (matching go-mp4tag) unless allpictures is also specified.
    expect(readMP4Tags(afterAllTags).pictures).toHaveLength(1);
  });

  it("#8: getAlbum track pagination ensures include=artists, extend=extendedAssetUrls, and l on page 2+", async () => {
    const requestedUrls: string[] = [];
    const mockHttp: HttpClient = {
      async do(req) {
        requestedUrls.push(req.url);
        if (req.url.includes("/albums/alb-paged?")) {
          return {
            status: 200,
            headers: new Map([["content-type", ["application/json"]]]),
            url: req.url,
            via: "direct",
            body: utf8(
              JSON.stringify({
                data: [
                  {
                    id: "alb-paged",
                    type: "albums",
                    attributes: { name: "Paged Album", artistName: "Main", trackCount: 3 },
                    relationships: {
                      tracks: {
                        data: [
                          {
                            id: "s1",
                            type: "songs",
                            attributes: {
                              name: "Track 1",
                              trackNumber: 1,
                              discNumber: 1,
                              extendedAssetUrls: { enhancedHls: "https://example.test/s1.m3u8" },
                            },
                            relationships: { artists: { data: [{ id: "ar1", attributes: { name: "Main" } }] } },
                          },
                        ],
                        next: "/v1/catalog/us/albums/alb-paged/tracks?offset=1",
                      },
                    },
                  },
                ],
              }),
            ),
          };
        }
        if (req.url.includes("offset=1")) {
          return {
            status: 200,
            headers: new Map([["content-type", ["application/json"]]]),
            url: req.url,
            via: "direct",
            body: utf8(
              JSON.stringify({
                data: [
                  {
                    id: "s2",
                    type: "songs",
                    attributes: {
                      name: "Track 2",
                      trackNumber: 2,
                      discNumber: 1,
                      extendedAssetUrls: { enhancedHls: "https://example.test/s2.m3u8" },
                    },
                    relationships: { artists: { data: [{ id: "ar2", attributes: { name: "Guest" } }] } },
                  },
                ],
                next: "/v1/catalog/us/albums/alb-paged/tracks?extend=artistUrl&offset=2",
              }),
            ),
          };
        }
        return {
          status: 200,
          headers: new Map([["content-type", ["application/json"]]]),
          url: req.url,
          via: "direct",
          body: utf8(
            JSON.stringify({
              data: [
                {
                  id: "s3",
                  type: "songs",
                  attributes: {
                    name: "Track 3",
                    trackNumber: 3,
                    discNumber: 1,
                    extendedAssetUrls: { enhancedHls: "https://example.test/s3.m3u8" },
                  },
                  relationships: { artists: { data: [{ id: "ar3", attributes: { name: "Third" } }] } },
                },
              ],
            }),
          ),
        };
      },
    };

    const api = new AmpApiClient({
      http: mockHttp,
      developerTokenProvider: async () => ({ token: "test.jwt.token", expiresAtMs: Date.now() + 3600_000 }),
    });
    const album = await api.getAlbum("us", "alb-paged");
    expect(album.tracks).toHaveLength(3);
    expect(requestedUrls).toHaveLength(3);

    const page2 = new URL(requestedUrls[1]!);
    expect(page2.searchParams.get("offset")).toBe("1");
    expect(page2.searchParams.get("include")).toBe("artists");
    expect(page2.searchParams.get("extend")).toBe("extendedAssetUrls");
    expect(page2.searchParams.get("l")).toBe("en-US");

    const page3 = new URL(requestedUrls[2]!);
    expect(page3.searchParams.get("offset")).toBe("2");
    expect(page3.searchParams.get("include")).toBe("artists");
    expect(page3.searchParams.get("extend")).toBe("artistUrl,extendedAssetUrls");
    expect(page3.searchParams.get("l")).toBe("en-US");
  });

  it("#9: prefetchAlbumMetadata and prefetchSongMetadata evict transient errors instead of caching undefined forever", async () => {
    let albumCalls = 0;
    let songCalls = 0;
    const fakeAlbum: CatalogCollection = {
      id: "456",
      type: "album",
      name: "Recovered Album",
      genreNames: [],
      appleDigitalMaster: false,
      trackCount: 1,
      audioTraits: [],
      isSingle: false,
      tracks: [],
    };
    const fakeSong: CatalogSong = {
      id: "789",
      name: "Recovered Song",
      artistName: "Artist",
      albumName: "Recovered Album",
      albumId: "456",
      genreNames: [],
      audioTraits: [],
      appleDigitalMaster: false,
      hiResLossless: false,
      hasLyrics: false,
    };

    const fakeAmpApi = {
      async getAlbumWithFallback() {
        albumCalls++;
        if (albumCalls === 1) throw new Error("transient 503");
        return fakeAlbum;
      },
      async getSong() {
        songCalls++;
        if (songCalls === 1) throw new Error("transient 503");
        return fakeSong;
      },
    } as unknown as AmpApiClient;

    const dl = new Downloader({
      manager: { directHttp: undefined } as unknown as ConstructorParameters<typeof Downloader>[0]["manager"],
      ampApi: fakeAmpApi,
    });

    expect(await dl.prefetchAlbumMetadata("us", "456")).toBeUndefined();
    expect(await dl.prefetchAlbumMetadata("us", "456")).toEqual(fakeAlbum);
    expect(albumCalls).toBe(2);
    // Subsequent call hits cache!
    expect(await dl.prefetchAlbumMetadata("us", "456")).toEqual(fakeAlbum);
    expect(albumCalls).toBe(2);

    expect(await dl.prefetchSongMetadata("us", "789")).toBeUndefined();
    expect(await dl.prefetchSongMetadata("us", "789")).toEqual(fakeSong);
    expect(songCalls).toBe(2);
    expect(await dl.prefetchSongMetadata("us", "789")).toEqual(fakeSong);
    expect(songCalls).toBe(2);
  });
});
