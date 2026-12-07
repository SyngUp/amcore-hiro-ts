import { describe, expect, it } from "vitest";
import {
  ActivityEvent,
  ActivityReporter,
  ContainerType,
  EndReason,
} from "../../src/activity/index.js";
import {
  DEFAULT_ALBUM_PATH_TEMPLATE,
  DEFAULT_TRACK_TEMPLATE,
  FileSystemWritableSink,
  MemorySink,
  renderPathTemplate,
  sanitizePathSegment,
} from "../../src/downloader/index.js";
import { buildQualityCandidates, parseQualityAsk } from "../../src/playback/index.js";
import {
  HeapPcmRingBuffer,
  SabPcmRingBuffer,
  computeLogSpectrum24,
  computeSoundCheck,
  volumeToLinearGain,
} from "../../src/player/index.js";
import { Aes128CbcDecrypter } from "../../src/crypto/aes.js";
import { RadioStreamController } from "../../src/player/radio-stream.js";
import { Manager } from "../../src/manager.js";
import { writeBox } from "../../src/mp4/box.js";
import type { HttpClient, HttpRequest, HttpResponse } from "../../src/net/http.js";
import { concat, putU32be, putU64be, utf8 } from "../../src/util/bytes.js";

describe("PlaybackResolver quality ladder", () => {
  it("parses quality asks and orders fallback candidates", () => {
    expect(parseQualityAsk("hires+headphones")).toEqual({
      level: "hires",
      atmos: "headphones",
      directAtmos: false,
    });
    const hiresHeadphones = buildQualityCandidates(parseQualityAsk("hires+headphones"));
    expect(hiresHeadphones.map((c) => c.quality)).toEqual([
      "atmos-headphones",
      "hires",
      "lossless",
      "high",
      "efficient",
    ]);
    expect(hiresHeadphones[1]?.maxSampleRate).toBe(192_000);
    expect(hiresHeadphones[2]?.maxSampleRate).toBe(48_000);

    const eff = buildQualityCandidates(parseQualityAsk("efficient"));
    expect(eff.map((c) => c.quality)).toEqual(["efficient", "high"]);
  });
});

describe("ActivityReporter state machine", () => {
  it("emits exact MusicKit play-activity lifecycle events", async () => {
    const delivered: Array<Record<string, unknown>> = [];
    const noopHttp: HttpClient = {
      async do(req: HttpRequest): Promise<HttpResponse> {
        return { status: 200, headers: new Map(), body: new Uint8Array(0), url: req.url, via: "direct" };
      },
    };
    const reporter = new ActivityReporter({
      http: noopHttp,
      getAuth: async () => null,
      onDeliver: (payload) => {
        delivered.push(payload);
      },
    });
    reporter.setMode({ autoplay: true, shuffle: false, repeat: 1 });

    const albumA = { type: ContainerType.Album, ids: { albumId: "1001" } };
    reporter.start({ id: "track-1", durationSec: 210, container: albumA }, 0);
    reporter.scrub(15, 60);
    reporter.pause(90);
    reporter.start({ id: "track-2", durationSec: 180, container: albumA }, 0);
    reporter.skipForward(30);
    reporter.start({ id: "track-3", durationSec: 200, container: { type: ContainerType.Playlist, ids: { playlistId: "pl.1" } } }, 0);
    await reporter.flush(45);

    const events = delivered.map((p) => (p.events as Array<Record<string, unknown>>)[0]!);
    expect(events.map((e) => [e["item-id"], e["event-type"], e["end-reason-type"]])).toEqual([
      ["track-1", ActivityEvent.Start, undefined],
      ["track-1", ActivityEvent.End, EndReason.ScrubBegin],
      ["track-1", ActivityEvent.Start, EndReason.ScrubEnd],
      ["track-1", ActivityEvent.End, EndReason.Paused],
      ["track-2", ActivityEvent.Start, undefined],
      ["track-2", ActivityEvent.End, EndReason.SkippedForward],
      ["track-3", ActivityEvent.Start, undefined],
      ["track-3", ActivityEvent.End, EndReason.Exited],
    ]);

    // Container change hint: 1 on track-1 (new container), 0 on track-2 (same album), 1 on track-3 (new playlist)
    expect(events[0]!["start-reason-hint"]).toBe(1);
    expect(events[4]!["start-reason-hint"]).toBe(0);
    expect(events[6]!["start-reason-hint"]).toBe(1);
    expect(events[0]!["autoPlayMode"]).toBe(2);
    expect(events[0]!["shuffleMode"]).toBe(1);
    expect(events[0]!["repeatMode"]).toBe(3);
  });
});

describe("Downloader naming & sinks", () => {
  it("sanitizes illegal characters and Windows reserved names", () => {
    expect(sanitizePathSegment('A/B:C*D?"E<F>G|H')).toBe("A_B_C_D__E_F_G_H");
    expect(sanitizePathSegment("CON")).toBe("_CON");
    expect(sanitizePathSegment("  ...  ")).toBe("Unknown");
  });

  it("renders track and nested album templates", () => {
    const trackPath = renderPathTemplate(DEFAULT_TRACK_TEMPLATE, {
      track: 7,
      title: "Midnight: City / Live?",
      ext: "m4a",
    });
    expect(trackPath).toBe("07 - Midnight_ City _ Live_.m4a");

    const albumPath = renderPathTemplate(DEFAULT_ALBUM_PATH_TEMPLATE, {
      albumArtist: "M83",
      album: "Hurry Up, We're Dreaming",
      track: 2,
      title: "Midnight City",
      ext: "m4a",
    });
    expect(albumPath).toBe("M83/Hurry Up, We're Dreaming/02 - Midnight City.m4a");
  });

  it("writes cleanly to MemorySink and FileSystemWritableSink", async () => {
    const mem = new MemorySink();
    mem.write(new Uint8Array([1, 2, 3]));
    mem.write(new Uint8Array([4, 5]));
    mem.close();
    expect(mem.bytesWritten).toBe(5);
    expect([...mem.toUint8Array()]).toEqual([1, 2, 3, 4, 5]);

    const written: Uint8Array[] = [];
    let closed = false;
    const fsSink = new FileSystemWritableSink({
      async write(data) {
        written.push(new Uint8Array(data as Uint8Array));
      },
      async close() {
        closed = true;
      },
    });
    await fsSink.write(new Uint8Array([9, 8, 7]));
    await fsSink.close();
    expect(closed).toBe(true);
    expect(fsSink.bytesWritten).toBe(3);
    expect([...written[0]!]).toEqual([9, 8, 7]);
  });
});

describe("Player Sound Check, Spectrum, Ring Buffers, and Live Radio Controller", () => {
  it("computes Sound Check gain with true-peak headroom ceiling", () => {
    // Track at -10 LKFS needs -6 dB attenuation -> linear ~0.501, no peak limit
    const quiet = computeSoundCheck({ lkfs: -10, peak: 0.98 }, "track");
    expect(quiet.gainDb).toBeCloseTo(-6, 4);
    expect(quiet.peakLimited).toBe(false);

    // Quiet track at -24 LKFS with peak 0.8 would ask for +8 dB (2.51x -> 2.01 peak!), must clamp to 0.99/0.8
    const clamped = computeSoundCheck({ lkfs: -24, peak: 0.8 }, "track", { maxPeak: 0.99 });
    expect(clamped.peakLimited).toBe(true);
    expect(clamped.linearGain).toBeCloseTo(0.99 / 0.8, 6);

    // Album mode prefers album loudness when available
    const album = computeSoundCheck({ lkfs: -10, peak: 0.9, album: { lkfs: -14, peak: 0.95 } }, "album");
    expect(album.gainDb).toBeCloseTo(-2, 4);

    // Off mode returns unity
    expect(computeSoundCheck({ lkfs: -10, peak: 0.9 }, "off").linearGain).toBe(1);
    expect(volumeToLinearGain(0)).toBe(0);
    expect(volumeToLinearGain(1)).toBe(1);
    expect(volumeToLinearGain(0.5)).toBeCloseTo(0.125, 6);
  });

  it("computes 24-band log spectrum in [0, 1]", () => {
    const fft = new Uint8Array(1024);
    fft.fill(128);
    const bands = computeLogSpectrum24(fft, 48000);
    expect(bands.length).toBe(24);
    for (const v of bands) {
      expect(v).toBeGreaterThan(0.49);
      expect(v).toBeLessThan(0.51);
    }
  });

  it("reads and writes wrap-around planar frames in HeapPcmRingBuffer and SabPcmRingBuffer", () => {
    const verifyRing = (ring: HeapPcmRingBuffer | SabPcmRingBuffer) => {
      const a = new Float32Array(200).map((_, i) => i + 1);
      const b = new Float32Array(200).map((_, i) => -(i + 1));
      expect(ring.push([a, b])).toBe(200);
      expect(ring.availableRead).toBe(200);

      const out0 = [new Float32Array(150), new Float32Array(150)];
      expect(ring.pop(out0, 150)).toBe(150);
      expect(out0[0]![0]).toBe(1);
      expect(out0[1]![149]).toBe(-150);

      // Push again to force wrap-around across capacity (256)
      const c = new Float32Array(180).map((_, i) => 1000 + i);
      const d = new Float32Array(180).map((_, i) => -(1000 + i));
      expect(ring.push([c, d])).toBe(180);
      expect(ring.availableRead).toBe(230);

      const out1 = [new Float32Array(230), new Float32Array(230)];
      expect(ring.pop(out1, 230)).toBe(230);
      expect(out1[0]![0]).toBe(151);
      expect(out1[0]![50]).toBe(1000);
      expect(out1[1]![229]).toBe(-1179);
      expect(ring.availableRead).toBe(0);
    };

    verifyRing(new HeapPcmRingBuffer(2, 256));
    if (typeof SharedArrayBuffer !== "undefined") {
      verifyRing(new SabPcmRingBuffer({ channels: 2, capacityFrames: 256 }));
    }
  });

  it("rotates live radio skd://linear/ keys and rebases tfdt monotonically", async () => {
    // Helper to build a tiny valid moof+mdat fragment with 1 sample of 16 bytes and duration 1024.
    const makeMiniFrag = (tfdtVal: bigint): Uint8Array => {
      const tfhd = writeBox("tfhd", concat(new Uint8Array([0, 0, 0, 0x18]), new Uint8Array([0, 0, 0, 1]), new Uint8Array([0, 0, 4, 0]), new Uint8Array([0, 0, 0, 16])));
      const tfdtBody = new Uint8Array(12);
      tfdtBody[0] = 1;
      putU64be(tfdtBody, 4, tfdtVal);
      const tfdt = writeBox("tfdt", tfdtBody);
      const trunBody = new Uint8Array(8);
      putU32be(trunBody, 4, 1); // 1 sample using tfhd defaults
      const trun = writeBox("trun", trunBody);
      const traf = writeBox("traf", concat(tfhd, tfdt, trun));
      const moof = writeBox("moof", traf);
      const mdat = writeBox("mdat", new Uint8Array(16).fill(0x21));
      return concat(moof, mdat);
    };

    const initBytes = writeBox("moov", writeBox("mvhd", new Uint8Array(24)));
    const playlist = [
      "#EXTM3U",
      "#EXT-X-TARGETDURATION:6",
      "#EXT-X-MEDIA-SEQUENCE:10",
      '#EXT-X-MAP:URI="https://cdn.example.com/init.mp4"',
      '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://linear/k1",KEYFORMAT="com.apple.streamingkeydelivery"',
      "#EXTINF:6.0,",
      "https://cdn.example.com/seg10.m4s",
      '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://linear/k2",KEYFORMAT="com.apple.streamingkeydelivery"',
      "#EXTINF:6.0,",
      "https://cdn.example.com/seg11.m4s",
    ].join("\n");

    const http: HttpClient = {
      async do(req: HttpRequest): Promise<HttpResponse> {
        const ok = (body: Uint8Array): HttpResponse => ({
          status: 200,
          headers: new Map(),
          body,
          url: req.url,
          via: "direct",
        });
        if (req.url.endsWith("live.m3u8")) return ok(utf8(playlist));
        if (req.url.endsWith("init.mp4")) return ok(initBytes);
        if (req.url.endsWith("seg10.m4s")) return ok(makeMiniFrag(500_000n));
        if (req.url.endsWith("seg11.m4s")) return ok(makeMiniFrag(900_000n));
        return { status: 404, headers: new Map(), body: new Uint8Array(0), url: req.url, via: "direct" };
      },
    };

    const manager = await Manager.open({ http, directHttp: http });
    await manager.importAccount({
      device: {
        android_id: "0123456789abcdef",
        device_id: "0123456789ABCDEF",
        store_guid: "0123456789ABCDEF",
        guid: "0123456789ABCDEF",
        storefront: "143441-1,29",
        state: {
          profile: 0,
          profile_data: "",
          secondary: "",
          encrypted_seed: "",
          extra_data: "",
        },
      },
      session: {
        dsid: "123",
        passwordToken: "tok",
        storefront: "143441-1,29",
        cookies: [],
      },
      username: "radio@test",
    });

    // Pre-populate KeyStore cache for the two rotating linear radio keys so no network SPC is needed.
    const accId = manager.listAccounts()[0]!.id;
    const mkKey = (keyUri: string, kByte: number, ivByte: number) => {
      const key = new Uint8Array(16).fill(kByte);
      const iv = new Uint8Array(16).fill(ivByte);
      return { keyUri, key, iv, createDecrypter: () => new Aes128CbcDecrypter(key) };
    };
    await manager.keys.getOrFetch(accId, "skd://linear/k1", async () => mkKey("skd://linear/k1", 1, 2));
    await manager.keys.getOrFetch(accId, "skd://linear/k2", async () => mkKey("skd://linear/k2", 3, 4));

    const rotatedKeys: string[] = [];
    const seenTfdts: bigint[] = [];
    let initCount = 0;

    const ctrl = new RadioStreamController({
      manager,
      station: {
        stationId: "ra.978194965",
        name: "Apple Music 1",
        storefront: "us",
        isLive: true,
        kind: "radio",
        playParams: {},
      },
      asset: {
        hlsUrl: "https://cdn.example.com/live.m3u8",
        certUrl: "https://cdn.example.com/cert.der",
        keyServerUrl: "https://play.itunes.apple.com/fps",
      },
      onInitSegment: () => {
        initCount++;
      },
      onKeyRotated: (uri) => rotatedKeys.push(uri),
      onSegment: (res) => {
        seenTfdts.push(res.baseDecodeTime);
      },
    });

    const pollRes = await ctrl.pollOnce();
    expect(pollRes.newSegments).toBe(2);
    expect(initCount).toBe(1);
    expect(rotatedKeys).toEqual(["skd://linear/k1", "skd://linear/k2"]);
    // Monotonic tfdt rebasing starting from 0 -> 1024 (despite raw discontinuity 500_000 -> 900_000!)
    expect(seenTfdts).toEqual([0n, 1024n]);
    expect(ctrl.rebasedDecodeTime).toBe(2048n);
  });
});
