import { describe, expect, it } from "vitest";
import { Client } from "../../src/client.js";
import { Manager } from "../../src/manager.js";
import { MemoryStateStore } from "../../src/store/memory.js";
import { ClassicSeedContext, classicKeybag, classicSeed, classicSids } from "../../src/account/index.js";
import {
  deriveAssetKeys,
  describeClassicAsset,
  extractClassicAssets,
  normalizeVideoQuality,
  orderClassicAssets,
  selectClassicAsset,
  verifyClassicChunks,
  type ClassicAsset,
} from "../../src/fairplay/classic.js";
import { md5 } from "../../src/crypto/md5.js";
import { decryptClassicMp4 } from "../../src/mp4/classic.js";
import { Downloader } from "../../src/downloader/engine.js";
import { plistEncode } from "../../src/util/plist.js";
import type { DeviceProfileFile, StoreSessionFile } from "../../src/store/types.js";
import { fromHex, toHex, utf8 } from "../../src/util/bytes.js";

const golden = JSON.parse(
  (await import("node:fs")).readFileSync(new URL("../../goldens/py/vectors.json", import.meta.url), "utf8"),
) as any;

function makeSinf(tt: number, keyId = 0x05000006): Uint8Array {
  const out = new Uint8Array(400);
  out.set([0x04, 0x82, 0x01, 0x5c], 0);
  out[4] = (tt >>> 24) & 0xff;
  out[5] = (tt >>> 16) & 0xff;
  out[6] = (tt >>> 8) & 0xff;
  out[7] = tt & 0xff;
  out[12] = (keyId >>> 24) & 0xff;
  out[13] = (keyId >>> 16) & 0xff;
  out[14] = (keyId >>> 8) & 0xff;
  out[15] = keyId & 0xff;
  return out;
}

describe("Classic asset selection and chunk verification", () => {
  it("extracts, orders, and selects Classic video/audio assets by flavor", () => {
    const sinfV = makeSinf(0x25);
    const sinfA = makeSinf(0x24);
    const sinfS = makeSinf(0x23);
    const doc = {
      status: 0,
      songList: [{
        songId: 1718892420,
        assets: [
          {
            flavor: "SDMV",
            URL: "https://cdn.example.invalid/sdmv.m4v",
            "file-size": 1000,
            metadata: { fileExtension: "m4v", kind: "music-video", itemName: "Demo MV" },
            sinfs: [{ id: 1, sinf2: sinfV }, { id: 2, sinf2: sinfA }],
          },
          {
            flavor: "1080p",
            URL: "https://cdn.example.invalid/1080p.m4v",
            "file-size": 4000,
            metadata: { fileExtension: "m4v", kind: "music-video", itemName: "Demo MV" },
            sinfs: [{ id: 1, sinf2: sinfV }, { id: 2, sinf2: sinfA }, { id: 3, sinf2: sinfS }],
          },
          {
            flavor: "hdmv",
            URL: "https://cdn.example.invalid/720p.m4v",
            "file-size": 2500,
            metadata: { fileExtension: "m4v", kind: "music-video", itemName: "Demo MV" },
            sinfs: [{ id: 1, sinf2: sinfV }, { id: 2, sinf2: sinfA }],
          },
        ],
      }],
    };
    const assets = extractClassicAssets(doc);
    expect(assets).toHaveLength(3);
    expect(assets.every((a) => a.isVideo)).toBe(true);
    expect(selectClassicAsset(assets, { videoQuality: "best" }).flavor).toBe("1080p");
    expect(selectClassicAsset(assets, { videoQuality: "720p" }).flavor).toBe("hdmv");
    expect(selectClassicAsset(assets, { videoQuality: "sd" }).flavor).toBe("SDMV");
    expect(selectClassicAsset(assets, { videoQuality: "480p" }).flavor).toBe("SDMV");
    const ordered = orderClassicAssets(assets, { videoQuality: "720p" });
    expect(ordered.map((a) => a.flavor)).toEqual(["hdmv", "1080p", "SDMV"]);
    expect(normalizeVideoQuality("SDMV")).toBe("sd");
    expect(normalizeVideoQuality("HD")).toBe("720p");
    expect(normalizeVideoQuality(null)).toBe("best");
    expect(() => normalizeVideoQuality("8k")).toThrow(/invalid video quality/);

    const desc = describeClassicAsset(assets[1]!);
    expect(desc.protocol).toBe("classic");
    expect(desc.quality_tier).toBe("1080p");
    expect(desc.resolution).toBe("1920x1080");
    expect(desc.tracks).toEqual(["video", "audio", "subtitle"]);
    expect(desc.file_extension).toBe("m4v");
  });

  it("verifies Classic chunk hashes, MD5, and expected size", () => {
    const payload = Uint8Array.from({ length: 200 }, (_, i) => "ABCD".charCodeAt(i % 4));
    const expectedMd5 = toHex(md5(payload));
    const chunks = {
      chunkSize: 100,
      hashes: [
        toHex(md5(payload.slice(0, 100))),
        toHex(md5(payload.slice(100, 200))),
      ],
    };
    const ok = verifyClassicChunks(payload, chunks, { expectedMd5, expectedSize: payload.length });
    expect(ok.ok).toBe(true);
    expect(ok.md5Checked).toBe(true);
    expect(ok.chunksChecked).toBe(2);
    const bad = payload.slice();
    bad[199] = 0x5a;
    const fail = verifyClassicChunks(bad, chunks, { expectedMd5, expectedSize: payload.length });
    expect(fail.ok).toBe(false);
    expect(fail.errors.length).toBeGreaterThanOrEqual(2);
    const incomplete = verifyClassicChunks(payload, { chunkSize: 0 }, {});
    expect(incomplete.warnings).toContain("chunks metadata incomplete; skipped chunk hash check");
  });

  it("binds a valid subKeyBag into ClassicSeedContext and derives the bound seed", () => {
    const c = golden.classic_keybag;
    const mid18 = fromHex(c.mid18);
    const guid = toHex(mid18) + ".00000000000000.00000000000000.00000000000000.00000000000000.00000000000000";
    const mid60 = new Uint8Array(Array.from({ length: 60 }, (_, i) => i));
    const device: DeviceProfileFile = {
      android_id: "0123456789abcdef",
      device_id: "00000000-0000-4000-8000-000000000001",
      store_guid: "0123456789AB",
      guid,
      storefront: "143462-1,31",
      state: {
        profile: "0xffffffffffffffff",
        profile_data: toHex(mid60),
        secondary: "00".repeat(272),
        encrypted_seed: "00".repeat(32),
        extra_data: "00".repeat(8),
      },
    };
    const session: StoreSessionFile = {
      dsid: "12345",
      guid,
      passwordToken: "tok",
      storefront: "143462-1,31",
    };
    const client = new Client(device, session, {
      http: { do: async () => { throw new Error("unused"); } },
    });
    expect(client.classicSeedContext.hasAccountMaterial).toBe(false);
    const bound = client.bindClassicSubkeyBag(fromHex(c.bag), fromHex(c.pkt), {
      dsid: BigInt(c.dsid),
      guid,
    });
    expect(bound).toBe(true);
    expect(client.classicSeedContext.hasAccountMaterial).toBe(true);
    const seed = client.classicSeedContext.resolveSeed(fromHex(c.boundBlob));
    expect(toHex(seed!)).toBe(c.boundSeed);

    // Partial bags leave existing fields untouched and report false.
    const ctx = new ClassicSeedContext();
    expect(ctx.resolveSeed(makeSinf(0x25))).toBeNull();
    expect(() => new ClassicSeedContext({ fallbackSeed: new Uint8Array(383) })).toThrow(/fallback_seed/);
    expect(() => classicSeed.parseSinf2Metadata(fromHex("0482015c" + "00".repeat(20)))).toThrow();
  });

  it("derives asset keys from sinfs using an explicit seed provider", () => {
    const seed = new Uint8Array(384).fill(0x11);
    // deriveAssetKeys routes by sinf2 TT and rejects missing entries before touching crypto.
    expect(() =>
      deriveAssetKeys([], { isVideo: true, seedContext: { resolveSeed: () => seed } }),
    ).toThrow(/no sinf2 entries/);
    // A single audio sinf2 without a valid keybag-derived seed fails cleanly at the VM stage.
    expect(() =>
      deriveAssetKeys([[2, makeSinf(0x24)]], {
        isVideo: false,
        seedContext: { resolveSeed: () => seed },
      }),
    ).toThrow();
    void utf8;
    void classicKeybag;
  });

  it("rejects incomplete Classic chunk hash coverage", () => {
    const payload = Uint8Array.from([1, 2, 3, 4]);
    const report = verifyClassicChunks(
      payload,
      { chunkSize: 2, hashes: [toHex(md5(payload.slice(0, 2)))] },
      { expectedMd5: toHex(md5(payload)), expectedSize: 4 },
    );
    expect(report.ok).toBe(false);
    expect(report.errors).toContain("incomplete chunk hash coverage: 1 of 2 chunks");
  });

  it("does not let mutable cache results leak across callers or contexts", () => {
    const sidVec = golden.classic_sids;
    const aid = sidVec.androidId;
    const snapshot = fromHex(sidVec.snapshots.single);
    const x16 = classicSids.deriveX16(snapshot, new Uint8Array(0), aid);
    expect(toHex(x16)).toBe(sidVec.expected.singleX16);
    x16.fill(0);
    expect(toHex(classicSids.deriveAccountFields(snapshot, aid)[0])).toBe(sidVec.expected.singleX16);

    const c = golden.classic_keybag;
    const mid60 = new Uint8Array(Array.from({ length: 60 }, (_, i) => i));
    const fields = c.h3Fields as [string, string];
    const ctx = new ClassicSeedContext({
      accountFields: [fromHex(fields[0]), fromHex(fields[1]), mid60],
    });
    const blob = fromHex(c.boundBlob);
    const seed = ctx.resolveSeed(blob)!;
    expect(toHex(seed)).toBe(c.boundSeed);
    seed.fill(0);
    expect(toHex(ctx.resolveSeed(blob)!)).toBe(c.boundSeed);
  });

  it("preserves HLS dispatch when Classic assets are present and classifies bootstrap 3058", async () => {
    const mid18 = new Uint8Array(Array.from({ length: 18 }, (_, i) => i));
    const guid = toHex(mid18) + ".00000000000000.00000000000000.00000000000000.00000000000000.00000000000000";
    const device: DeviceProfileFile = {
      android_id: "0123456789abcdef",
      device_id: "00000000-0000-4000-8000-000000000001",
      store_guid: "0123456789AB",
      guid,
      storefront: "143462-1,31",
      state: {
        profile: "0xffffffffffffffff",
        profile_data: "00".repeat(60),
        secondary: "00".repeat(272),
        encrypted_seed: "00".repeat(32),
        extra_data: "00".repeat(8),
      },
    };
    const session: StoreSessionFile = {
      dsid: "12345",
      guid,
      passwordToken: "tok",
      storefront: "143462-1,31",
    };
    const classicDoc = {
      status: 0,
      songList: [{
        "mp-hls-playlist-url": "https://example.invalid/master.m3u8",
        assets: [{
          flavor: "1080p",
          URL: "https://cdn.example.invalid/video.m4v",
          "file-size": 123,
          metadata: { fileExtension: "m4v", kind: "music-video" },
          sinfs: [{ id: 1, sinf2: makeSinf(0x25) }],
        }],
      }],
    };
    const makeResp = (doc: Record<string, unknown>) => ({
      status: 200,
      url: "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/subPlaybackDispatch",
      headers: new Map<string, string[]>(),
      body: utf8(plistEncode(doc as any)),
      via: "custom" as any,
    });
    let calls = 0;
    const hlsClient = new Client(device, session, {
      http: {
        do: async () => {
          calls++;
          return makeResp(classicDoc);
        },
      },
    });
    const hlsResult = await hlsClient.dispatch("1896549225");
    expect(calls).toBe(1);
    expect(hlsResult.hlsUrl).toBe("https://example.invalid/master.m3u8");
    expect(hlsResult.classicAssets).toHaveLength(1);

    const noHlsDoc = {
      status: 0,
      songList: [{
        assets: [{
          flavor: "1080p",
          URL: "https://cdn.example.invalid/video.m4v",
          "file-size": 123,
          metadata: { fileExtension: "m4v", kind: "music-video" },
          sinfs: [{ id: 1, sinf2: makeSinf(0x25) }],
        }],
      }],
    };
    let retryCalls = 0;
    const failClient = new Client(device, session, {
      http: {
        do: async () => {
          retryCalls++;
          if (retryCalls === 1) return makeResp(noHlsDoc);
          return makeResp({ failureType: "3058" });
        },
      },
    });
    await expect(failClient.dispatch("1896549225")).rejects.toMatchObject({
      code: "deviceLimitReached",
      failureType: "3058",
    });
    expect(retryCalls).toBe(2);
  });

  it("propagates Manager Classic context factory errors instead of dropping accounts", async () => {
    const mid18 = new Uint8Array(Array.from({ length: 18 }, (_, i) => i));
    const guid = toHex(mid18) + ".00000000000000.00000000000000.00000000000000.00000000000000.00000000000000";
    const record = {
      id: "acct1",
      device: {
        android_id: "0123456789abcdef",
        device_id: "00000000-0000-4000-8000-000000000001",
        store_guid: "0123456789AB",
        guid,
        storefront: "143462-1,31",
        state: {
          profile: "0xffffffffffffffff",
          profile_data: "00".repeat(60),
          secondary: "00".repeat(272),
          encrypted_seed: "00".repeat(32),
          extra_data: "00".repeat(8),
        },
      },
      session: { dsid: "12345", guid, passwordToken: "tok", storefront: "143462-1,31" },
      updatedAt: 1,
    };
    const store = new MemoryStateStore();
    await store.set("accounts/acct1.json", JSON.stringify(record));
    const http = { do: async () => { throw new Error("unused"); } };
    await expect(
      Manager.open({
        http,
        stateStore: store,
        classicSeedContextFactory: () => {
          throw new Error("factory boom");
        },
      }),
    ).rejects.toThrow("factory boom");
  });

  it("falls back to full HTTP body when direct Classic fetch returns a partial 206", async () => {
    const mp4 = golden.classic_vms.mp4_classic;
    const enc = fromHex(mp4.enc);
    const keys: Record<string, [Uint8Array, Uint8Array]> = {
      video: [fromHex(mp4.keys.video[0]), fromHex(mp4.keys.video[1])],
      audio: [fromHex(mp4.keys.audio[0]), fromHex(mp4.keys.audio[1])],
      subtitle: [fromHex(mp4.keys.subtitle[0]), fromHex(mp4.keys.subtitle[1])],
    };
    let directCalls = 0;
    let fallbackCalls = 0;
    const direct = {
      do: async () => {
        directCalls++;
        return {
          status: 206,
          url: "https://cdn.example.invalid/video.m4v",
          headers: new Map<string, string[]>(),
          body: enc.slice(0, 100),
          via: "direct" as any,
        };
      },
    };
    const client = {
      directHttp: direct,
      userAgent: "test",
      mediaHeaders: () => ({ "User-Agent": "test" }),
      http: {
        do: async () => {
          fallbackCalls++;
          return {
            status: 200,
            url: "https://cdn.example.invalid/video.m4v",
            headers: new Map<string, string[]>(),
            body: enc,
            via: "fallback" as any,
          };
        },
      },
    };
    const downloader = new Downloader({ manager: { directHttp: direct } as any, directHttp: direct });
    const asset: ClassicAsset = {
      flavor: "1080p",
      url: "https://cdn.example.invalid/video.m4v",
      fileSize: enc.length,
      fileExtension: "m4v",
      kind: "music-video",
      md5: "",
      sinfs: [],
      chunks: null,
      metadata: {},
      artworkUrl: "",
      isVideo: true,
    };
    const result = await (downloader as any).downloadClassicAsset(
      client,
      {
        id: "1896549225",
        asset,
        assets: [asset],
        keysByTrack: {
          video: { trackId: 1, track: "video", key: keys.video![0], iv: keys.video![1], steps: 0 },
          audio: { trackId: 2, track: "audio", key: keys.audio![0], iv: keys.audio![1], steps: 0 },
          subtitle: { trackId: 3, track: "subtitle", key: keys.subtitle![0], iv: keys.subtitle![1], steps: 0 },
        },
        metadata: { explicit: 0, audioTraits: [] },
      },
      { embedCover: false, embedLyrics: false, filenameTemplate: "{sampleRate}-{bitDepth}.{ext}" },
      undefined,
      true,
    );
    expect(directCalls).toBe(1);
    expect(fallbackCalls).toBe(1);
    expect(result.data.byteLength).toBeGreaterThan(0);
    expect(result.suggestedPath).toBe("44100-16.mp4");
  });

  it("decrypts only the encrypted multi-audio track and rejects malformed stsc tables", () => {
    const mp4 = golden.classic_vms.mp4_classic;
    const multi = mp4.multiAudio;
    const enc = fromHex(multi.enc);
    const res = decryptClassicMp4(enc, { audio: [fromHex(multi.key), fromHex(multi.iv)] });
    expect(res.stats.tracks_decrypted).toEqual({ audio: 1 });
    expect(res.stats.boxes_patched).toEqual({ mp4a: 1, avc1: 0, free: 1 });
    const plain = fromHex(multi.plain);
    const [o1, o2] = multi.sampleOffsets as [number, number];
    expect(toHex(res.data.subarray(o1, o1 + plain.length))).toBe(multi.plain);
    expect(toHex(res.data.subarray(o2, o2 + plain.length))).toBe(multi.plain);
    expect(String.fromCharCode(...res.data.subarray(multi.secondTypeOffset, multi.secondTypeOffset + 4))).toBe("mp4a");
    expect(String.fromCharCode(...res.data.subarray(multi.sinfTypeOffset, multi.sinfTypeOffset + 4))).toBe("free");

    const invalid = mp4.invalidStsc;
    expect(() =>
      decryptClassicMp4(fromHex(invalid.enc), { audio: [fromHex(invalid.key), fromHex(invalid.iv)] }),
    ).toThrow(/inconsistent/);
  });
});
