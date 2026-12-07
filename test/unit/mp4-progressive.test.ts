import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { aesCbcEncrypt } from "../../src/crypto/aes.js";
import {
  albumSoundCheckGain,
  decryptFragmentDetailed,
  decryptFragmentsStream,
  eachBox,
  findChild,
  muxProgressiveM4A,
  plausibilityChecker,
  plausibleAAC,
  plausibleALAC,
  readLoudness,
  rebaseFragmentTfdt,
  soundCheckGain,
  transformInitSegment,
  writeBox,
  type FragmentKeyset,
} from "../../src/mp4/index.js";
import { concat, fromB64, putU32be, u32be, utf8 } from "../../src/util/bytes.js";

const tmpDir = mkdtempSync(join(tmpdir(), "amcore-mp4-test-"));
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

interface Mp4Golden {
  loudnessHeadB64: string;
  loudnessOk: boolean;
  loudness: {
    lkfs: number;
    peak: number;
    gainDb: number;
    albumLkfs: number;
    albumPeak: number;
    albumGainDb: number;
  };
  plausibleALAC: Array<{ b64: string; ok: boolean }>;
  plausibleAAC: Array<{ b64: string; ok: boolean }>;
}

describe("mp4 Go golden parity", () => {
  const golden = JSON.parse(
    readFileSync(join(process.cwd(), "goldens/out/mp4.json"), "utf8"),
  ) as Mp4Golden;

  it("matches amcore-hiro-go ReadLoudness & SoundCheckGain exactly", () => {
    const head = fromB64(golden.loudnessHeadB64);
    const res = readLoudness(head);
    expect(res.ok).toBe(golden.loudnessOk);
    expect(res.loudness.lkfs).toBeCloseTo(golden.loudness.lkfs, 9);
    expect(res.loudness.peak).toBeCloseTo(golden.loudness.peak, 9);
    expect(soundCheckGain(res.loudness)).toBeCloseTo(golden.loudness.gainDb, 9);
    expect(res.loudness.album?.lkfs).toBeCloseTo(golden.loudness.albumLkfs, 9);
    expect(res.loudness.album?.peak).toBeCloseTo(golden.loudness.albumPeak, 9);
    expect(albumSoundCheckGain(res.loudness)).toBeCloseTo(golden.loudness.albumGainDb, 9);
  });

  it("matches amcore-hiro-go PlausibleALAC & PlausibleAAC", () => {
    for (const c of golden.plausibleALAC) {
      expect(plausibleALAC(fromB64(c.b64))).toBe(c.ok);
    }
    for (const c of golden.plausibleAAC) {
      expect(plausibleAAC(fromB64(c.b64))).toBe(c.ok);
    }
  });
});

/** Encrypts every sample's 16-byte aligned prefix in an fMP4 fragment using FairPlay cbcs rules. */
function encryptFragmentCbcs(frag: Uint8Array, key: Uint8Array, iv: Uint8Array): Uint8Array {
  const moof = findChild(frag, 0, frag.length, "moof")!;
  const mdat = findChild(frag, 0, frag.length, "mdat")!;
  const traf = findChild(frag, moof.dataStart, moof.end, "traf")!;
  const trun = findChild(frag, traf.dataStart, traf.end, "trun")!;
  const flags = u32be(frag, trun.dataStart) & 0xffffff;
  const count = u32be(frag, trun.dataStart + 4);
  let q = trun.dataStart + 8;
  if (flags & 1) q += 4;
  if (flags & 4) q += 4;
  const sizes: number[] = [];
  for (let i = 0; i < count; i++) {
    if (flags & 0x100) q += 4;
    const sz = flags & 0x200 ? u32be(frag, q) : 0;
    if (flags & 0x200) q += 4;
    if (flags & 0x400) q += 4;
    if (flags & 0x800) q += 4;
    sizes.push(sz);
  }
  const out = frag.slice();
  let pos = mdat.dataStart;
  for (const sz of sizes) {
    const aligned = sz & ~15;
    if (aligned > 0) {
      const enc = aesCbcEncrypt(key, iv, out.subarray(pos, pos + aligned));
      out.set(enc, pos);
    }
    pos += sz;
  }
  return out;
}

describe.skipIf(!hasFfmpeg())("mp4 FairPlay cbcs decrypt + streaming plausibility retry + progressive faststart M4A", () => {
  it("decrypts encrypted fMP4 ALAC fragments, recovers from bad key via plausibility check, muxes faststart M4A with ilst tags, and passes ffmpeg validation", async () => {
    const fmp4Path = join(tmpDir, "source-fmp4.m4a");
    execFileSync(
      "ffmpeg",
      [
        "-y",
        "-v",
        "error",
        "-f",
        "lavfi",
        "-i",
        "sine=frequency=440:sample_rate=44100:duration=1.2",
        "-ac",
        "2",
        "-c:a",
        "alac",
        "-movflags",
        "frag_keyframe+empty_moov+default_base_moof",
        fmp4Path,
      ],
      { stdio: "pipe" },
    );

    const rawFmp4 = new Uint8Array(readFileSync(fmp4Path));
    const initParts: Uint8Array[] = [];
    const plainFragments: Uint8Array[] = [];
    let pendingMoof: Uint8Array | null = null;
    eachBox(rawFmp4, 0, rawFmp4.length, (b) => {
      if (b.type === "ftyp" || b.type === "moov") {
        initParts.push(rawFmp4.slice(b.start, b.end));
      } else if (b.type === "moof") {
        pendingMoof = rawFmp4.slice(b.start, b.end);
      } else if (b.type === "mdat" && pendingMoof) {
        plainFragments.push(concat(pendingMoof, rawFmp4.slice(b.start, b.end)));
        pendingMoof = null;
      }
    });
    expect(plainFragments.length).toBeGreaterThan(0);

    const cleanInit = transformInitSegment(concat(...initParts), 1.2);
    const key = new Uint8Array(16).map((_, i) => i + 1);
    const wrongKey = new Uint8Array(16).fill(0xaa);
    const iv = new Uint8Array(16).map((_, i) => 0xf0 - i);

    const encryptedFragments = plainFragments.map((f) => encryptFragmentCbcs(f, key, iv));

    // Stream encrypted fragments starting with a WRONG key to verify plausibility rejection + onBadKey recovery!
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        for (const frag of encryptedFragments) controller.enqueue(frag);
        controller.close();
      },
    });

    const badKeyset: FragmentKeyset = {
      byDescIndex: new Map([[1, { key: wrongKey, iv }]]),
      fallback: { key: wrongKey, iv },
      defaultDescIndex: 1,
    };
    const goodKeyset: FragmentKeyset = {
      byDescIndex: new Map([[1, { key, iv }]]),
      fallback: { key, iv },
      defaultDescIndex: 1,
    };

    let keyRefreshed = false;
    const decryptedFragments: Uint8Array[] = [];
    for await (const res of decryptFragmentsStream(stream, {
      mode: "passthrough",
      keys: badKeyset,
      plausibilityCheck: plausibilityChecker("alac"),
      onBadKey: async () => {
        keyRefreshed = true;
        return goodKeyset;
      },
    })) {
      expect(res.fragmentBytes).toBeDefined();
      decryptedFragments.push(res.fragmentBytes!);
    }

    expect(keyRefreshed).toBe(true);
    expect(decryptedFragments.length).toBe(encryptedFragments.length);

    // Verify tfdt rebasing helper
    const rebased = rebaseFragmentTfdt(decryptedFragments[0]!, 88200n);
    const rebasedCheck = decryptFragmentDetailed(rebased, goodKeyset, { extractSamples: false, emitFragmentBytes: true });
    expect(rebasedCheck.baseDecodeTime).toBe(88200n);

    // Valid minimal 1x1 red PNG so ffmpeg validates both audio stream AND embedded covr artwork!
    const validPng = fromB64(
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
    );
    const muxed = muxProgressiveM4A(
      cleanInit,
      decryptedFragments,
      {
        title: "Test Lossless Track",
        artist: "Hiro Test Artist",
        album: "Zero-Dep Suite",
        albumArtist: "Hiro Test Artist",
        genre: "Electronic",
        date: "2026-01-01",
        trackNumber: 3,
        trackTotal: 10,
        discNumber: 1,
        discTotal: 1,
        advisory: 1,
        catalogId: 123456789,
        lyrics: "[00:00.00]Hello Pure-TS World",
        cover: validPng,
        custom: { ISRC: "USRC12345678" },
      },
      { faststart: true, repairAlac: true },
    );

    // Verify faststart: moov must appear BEFORE mdat!
    const topTypes: string[] = [];
    eachBox(muxed.data, 0, muxed.data.length, (b) => topTypes.push(b.type));
    expect(topTypes.indexOf("moov")).toBeGreaterThan(-1);
    expect(topTypes.indexOf("mdat")).toBeGreaterThan(-1);
    expect(topTypes.indexOf("moov")).toBeLessThan(topTypes.indexOf("mdat"));

    // Write out and validate with real ffmpeg + ffprobe!
    const outM4a = join(tmpDir, "progressive-faststart.m4a");
    writeFileSync(outM4a, muxed.data);
    execFileSync("ffmpeg", ["-v", "error", "-i", outM4a, "-f", "null", "-"], { stdio: "pipe" });

    const probeJson = execFileSync(
      "ffprobe",
      ["-v", "error", "-show_format", "-show_streams", "-of", "json", outM4a],
      { encoding: "utf8" },
    );
    const probe = JSON.parse(probeJson) as {
      format: { tags?: Record<string, string> };
      streams: Array<{ codec_name: string }>;
    };
    expect(probe.streams[0]?.codec_name).toBe("alac");
    expect(probe.format.tags?.title).toBe("Test Lossless Track");
    expect(probe.format.tags?.artist).toBe("Hiro Test Artist");
    expect(probe.format.tags?.album).toBe("Zero-Dep Suite");
    expect(probe.format.tags?.lyrics).toBe("[00:00.00]Hello Pure-TS World");

    // Also verify non-faststart layout (mdat before moov)
    const nonFast = muxProgressiveM4A(cleanInit, decryptedFragments, { title: "Tail Moov" }, { faststart: false });
    const nonFastTypes: string[] = [];
    eachBox(nonFast.data, 0, nonFast.data.length, (b) => nonFastTypes.push(b.type));
    expect(nonFastTypes.indexOf("mdat")).toBeLessThan(nonFastTypes.indexOf("moov"));

    // Verify enca -> alac stripping on synthetic sinf/frma/pssh init
    const fakeFrma = writeBox("frma", utf8("alac"));
    const fakeSinf = writeBox("sinf", fakeFrma);
    const encaHeader = new Uint8Array(28);
    const fakeEnca = writeBox("enca", concat(encaHeader, fakeSinf));
    const stsdPayload = new Uint8Array(8);
    putU32be(stsdPayload, 4, 1);
    const syntheticInit = writeBox(
      "moov",
      concat(writeBox("pssh", new Uint8Array(16)), writeBox("stsd", concat(stsdPayload, fakeEnca))),
    );
    const cleaned = transformInitSegment(syntheticInit, 0);
    const cleanedMoov = findChild(cleaned, 0, cleaned.length, "moov")!;
    expect(findChild(cleaned, cleanedMoov.dataStart, cleanedMoov.end, "pssh")).toBeNull();
    const cleanedStsd = findChild(cleaned, cleanedMoov.dataStart, cleanedMoov.end, "stsd")!;
    expect(findChild(cleaned, cleanedStsd.dataStart + 8, cleanedStsd.end, "alac")).not.toBeNull();
  });
});
