import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  EncryptedStreamError,
  parseAudioMaster,
  parseMediaPlaylist,
  parseVideoMaster,
  parseVideoMedia,
  pickVideoByBounds,
  pickVideoByShortSide,
  selectAudioVariant,
  type ByteRange,
} from "../../src/hls/index.js";
import {
  detectLanguage,
  formatLRC,
  formatSRT,
  indexAt,
  parseTTML,
  resolveLines,
} from "../../src/lyrics/index.js";

const OUT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "../../goldens/out");

function readGolden<T>(name: string): T | null {
  const path = resolve(OUT_DIR, name);
  if (!existsSync(path)) return null;
  return JSON.parse(readFileSync(path, "utf8")) as T;
}

const mapBr = (b: { Length: number; Offset: number; HasOffset: boolean } | null): ByteRange | null =>
  b ? { length: b.Length, offset: b.Offset, hasOffset: b.HasOffset } : null;

describe("hls parity & animated cover video / live radio support", () => {
  it("matches Go hls master, variant selection, and media playlist byte-for-byte", () => {
    const g = readGolden<{
      master: string;
      base: string;
      variants: Array<{
        URI: string;
        Audio: string;
        Codecs: string;
        Bandwidth: number;
        BitDepth: number;
        SampleRate: number;
        Channels: string;
      }>;
      select: Record<string, { error?: string; URI?: string; Audio?: string; Codecs?: string; Bandwidth?: number; BitDepth?: number; SampleRate?: number; Channels?: string }>;
      mediaBody: string;
      media: {
        MediaURI: string;
        MapRange: { Length: number; Offset: number; HasOffset: boolean } | null;
        HeadLen: number;
        Keys: string[];
        Duration: number;
        TargetDuration: number;
        EndList: boolean;
        Segments: Array<{
          URI: string;
          KeyURI: string;
          MapURI: string;
          MapRange: { Length: number; Offset: number; HasOffset: boolean } | null;
          ByteRange: { Length: number; Offset: number; HasOffset: boolean } | null;
          Duration: number;
          MediaSequence: number;
          ProgramDateTime: string;
          Discontinuity: boolean;
        }>;
      };
    }>("hls.json");
    if (!g) return;

    const mapVariant = (v: (typeof g.variants)[number]) => ({
      uri: v.URI,
      audio: v.Audio,
      codecs: v.Codecs,
      bandwidth: v.Bandwidth,
      bitDepth: v.BitDepth,
      sampleRate: v.SampleRate,
      channels: v.Channels,
    });

    const variants = parseAudioMaster(g.master, g.base);
    expect(variants).toEqual(g.variants.map(mapVariant));

    const cases: [string, string, { maxSampleRate?: number; maxBitDepth?: number }][] = [
      ["alac", "alac", {}],
      ["lossless", "alac", { maxSampleRate: 48000, maxBitDepth: 24 }],
      ["aac", "aac", {}],
      ["atmos", "atmos", {}],
      ["he", "he", {}],
    ];
    for (const [name, codec, opts] of cases) {
      const want = g.select[name]!;
      if (want.error) expect(() => selectAudioVariant(variants, codec, opts)).toThrow(want.error);
      else expect(selectAudioVariant(variants, codec, opts)).toEqual(mapVariant(want as (typeof g.variants)[number]));
    }

    const m = parseMediaPlaylist(g.mediaBody, g.base);
    expect(m.mediaURI).toBe(g.media.MediaURI);
    expect(m.mapRange).toEqual(mapBr(g.media.MapRange));
    expect(m.headLen).toBe(g.media.HeadLen);
    expect(m.keys).toEqual(g.media.Keys);
    expect(m.duration).toBe(g.media.Duration);
    expect(m.targetDuration).toBe(g.media.TargetDuration);
    expect(m.endList).toBe(g.media.EndList);
    expect(m.segments).toEqual(
      g.media.Segments.map((s) => ({
        uri: s.URI,
        keyURI: s.KeyURI,
        mapURI: s.MapURI,
        mapRange: mapBr(s.MapRange),
        byteRange: mapBr(s.ByteRange),
        duration: s.Duration,
        mediaSequence: s.MediaSequence,
        programDateTime: s.ProgramDateTime,
        discontinuity: s.Discontinuity,
      })),
    );
  });

  it("parses animated cover video master/media and rejects encrypted video", () => {
    const master = `#EXTM3U
#EXT-X-STREAM-INF:BANDWIDTH=800000,RESOLUTION=540x540,CODECS="avc1.64001f",FRAME-RATE=30.0
v540.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=2500000,RESOLUTION=1080x1080,CODECS="avc1.640028",FRAME-RATE=30.0
v1080.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=1800000,RESOLUTION=1080x1080,CODECS="hvc1.1.6.L93.B0",FRAME-RATE=30.0
v1080-hevc.m3u8`;

    const vs = parseVideoMaster(master, "https://mvod.itunes.apple.com/cover/master.m3u8");
    expect(vs).toHaveLength(3);
    expect(pickVideoByShortSide(vs, 720)?.uri).toBe("https://mvod.itunes.apple.com/cover/v1080.m3u8");
    expect(pickVideoByBounds(vs, 500, 500, 600, 600)?.uri).toBe("https://mvod.itunes.apple.com/cover/v540.m3u8");

    const media = `#EXTM3U
#EXT-X-MAP:URI="cover.mp4",BYTERANGE="1000@0"
#EXTINF:5.0,
#EXT-X-BYTERANGE:4000
cover.mp4
#EXTINF:5.0,
#EXT-X-BYTERANGE:5000
cover.mp4`;
    const parsed = parseVideoMedia(media, "https://mvod.itunes.apple.com/cover/v1080.m3u8");
    expect(parsed.files).toEqual(["https://mvod.itunes.apple.com/cover/cover.mp4"]);
    // Contiguous byte ranges collapse into one piece (0..10000).
    expect(parsed.pieces).toEqual([{ uri: "https://mvod.itunes.apple.com/cover/cover.mp4", offset: 0, length: 10000 }]);

    expect(() =>
      parseVideoMedia('#EXTM3U\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://x"\nseg.mp4', "https://x.apple.com/m.m3u8"),
    ).toThrow(EncryptedStreamError);
  });
});

describe("lyrics parity with amcore-hiro-go/lyrics", () => {
  it("matches Go TTML AST, LRC, ELRC, translations, transliterations, and ResolveLines byte-for-byte", () => {
    const g = readGolden<{
      ttml: string;
      timing: string;
      language: string;
      songwriters: string[];
      lrcPlain: string;
      lrcWordTr: string;
      detected: string;
      resolved: Array<{
        key: string;
        agent: string;
        other: boolean;
        atMs: number;
        endMs: number;
        text: string;
        translation: string;
        pronunciation: string;
        sung: boolean;
        wordCount: number;
        behindCount: number;
      }>;
    }>("lyrics.json");
    if (!g) return;

    const doc = parseTTML(g.ttml);
    expect(doc.timing).toBe(g.timing);
    expect(doc.language).toBe(g.language);
    expect(doc.songwriters).toEqual(g.songwriters);

    expect(formatLRC(doc)).toBe(g.lrcPlain);
    expect(
      formatLRC(doc, {
        wordTiming: true,
        translation: true,
        pronunciation: true,
        language: "zh",
      }),
    ).toBe(g.lrcWordTr);

    const resolved = resolveLines(doc, "zh");
    expect(detectLanguage(resolved)).toBe(g.detected);
    expect(
      resolved.map((r) => ({
        key: r.key,
        agent: r.agent,
        other: r.other,
        atMs: r.atMs,
        endMs: r.endMs,
        text: r.text,
        translation: r.translation,
        pronunciation: r.pronunciation,
        sung: r.sung,
        wordCount: r.words.length,
        behindCount: r.behind.length,
      })),
    ).toEqual(g.resolved);

    expect(indexAt(resolved, 500)).toBe(-1);
    expect(indexAt(resolved, 1500)).toBe(0);
    expect(indexAt(resolved, 4500)).toBe(1);

    const srt = formatSRT(doc, { translation: true, language: "zh" });
    expect(srt).toContain("00:00:01,000 --> 00:00:03,500");
    expect(srt).toContain("你好世界");
  });
});
