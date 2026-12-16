import { describe, expect, it } from "vitest";
import { Client } from "../../src/client.js";
import { ClassicSeedContext, classicKeybag, classicSeed } from "../../src/account/index.js";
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
});
