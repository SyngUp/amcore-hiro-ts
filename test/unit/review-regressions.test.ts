import { describe, expect, it } from "vitest";
import { Client } from "../../src/client.js";
import { fetchHlsWebVtt, fetchHlsWebVttSegments } from "../../src/hls/subtitles.js";
import { Manager } from "../../src/manager.js";
import { MemoryRangeSource, openClassicMp4Stream } from "../../src/mp4/classic-stream.js";
import { eachBox, findChild, writeBox } from "../../src/mp4/box.js";
import { muxProgressiveMP4 } from "../../src/mp4/progressive.js";
import type { HttpClient, HttpRequest, HttpResponse } from "../../src/net/http.js";
import { EncryptedStateStore, MemoryStateStore, createAesGcmStorageCodec } from "../../src/store/index.js";
import type { DeviceProfileFile, StoreSessionFile } from "../../src/store/types.js";
import { concat, putU16be, putU32be, u32be, utf8 } from "../../src/util/bytes.js";

function makeDevice(guidSuffix: string): DeviceProfileFile {
  return {
    android_id: "0123456789abcdef",
    device_id: "11111111-2222-3333-4444-555555555555",
    store_guid: "AABBCCDDEEFF",
    guid: `guid-${guidSuffix}`,
    storefront: "143462-1,31",
    platform_name: "store",
    state: {
      profile: "0xffffffffffffffff",
      profile_data: "00".repeat(60),
      secondary: "00".repeat(272),
      encrypted_seed: "00".repeat(32),
      extra_data: "00".repeat(8),
    },
  };
}

function makeSession(token: string, extra?: Record<string, unknown>): StoreSessionFile {
  return {
    dsid: "12345",
    passwordToken: token,
    storefront: "143462-1,31",
    ...(extra ?? {}),
  } as StoreSessionFile;
}

function httpResp(status: number, url: string, body: string | Uint8Array): HttpResponse {
  return {
    status,
    url,
    headers: new Map(),
    body: typeof body === "string" ? utf8(body) : body,
    via: "custom",
  };
}

describe("Codex adversarial review regressions", () => {
  it("#2: stale Client onSessionUpdated cannot overwrite a newer login or resurrect a deleted account", async () => {
    const store = new MemoryStateStore();
    const stubHttp: HttpClient = {
      async do(req: HttpRequest) {
        if (req.url.includes("bag.xml")) {
          return httpResp(200, req.url, JSON.stringify({ urlBag: { "account-flags": "https://buy.itunes.apple.com/flags" } }));
        }
        return httpResp(200, req.url, JSON.stringify({ subscriptionStatus: { music: { status: "Enabled" } } }));
      },
    };
    const mgr = await Manager.open({ http: stubHttp, stateStore: store });
    await mgr.importAccount({
      username: "user@example.com",
      device: makeDevice("A"),
      session: makeSession("tok-A"),
    });
    const oldClient = mgr.client("user@example.com");

    // Simulate re-login replacing device A with device B
    await mgr.importAccount({
      username: "user@example.com",
      device: makeDevice("B"),
      session: makeSession("tok-B"),
    });
    // Old client runs online subscription check which invokes onSessionUpdated
    await oldClient.checkSubscriptionStatus({ allowOnline: true });
    const rawAfterRelogin = await store.get((await store.list("accounts/"))[0]!);
    expect(JSON.parse(rawAfterRelogin!).device.guid).toBe("guid-B");

    // Delete account; old client callback must not resurrect it
    await mgr.removeAccount("user@example.com");
    await oldClient.checkSubscriptionStatus({ allowOnline: true });
    expect(await store.list("accounts/")).toEqual([]);
  });

  it("#3 & #6: subtitle fetch strips credentials cross-origin, sanitizes error URLs, and handles mapless WebVTT playlists", async () => {
    const seen: HttpRequest[] = [];
    const http: HttpClient = {
      async do(req: HttpRequest) {
        seen.push(req);
        if (req.url.includes("subs.m3u8")) {
          return httpResp(
            200,
            req.url,
            "#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXTINF:5.0,\nhttps://other-cdn.example.net/seg0.vtt\n",
          );
        }
        if (req.url.includes("seg0.vtt")) {
          return httpResp(200, req.url, "WEBVTT\n\n00:00:01.000 --> 00:00:03.000\nMapless line\n");
        }
        return httpResp(403, req.url, "denied");
      },
    };
    const cues = await fetchHlsWebVtt("https://play.apple.com/subs.m3u8?sig=SECRET_TOKEN", {
      http,
      headers: {
        "User-Agent": "Music/6.0",
        Authorization: "Bearer TOP_SECRET",
        Cookie: "myacinfo=SECRET_COOKIE",
        "Media-User-Token": "MUT_SECRET",
      },
    });
    expect(cues).toEqual([{ startMs: 1000, endMs: 3000, text: "Mapless line" }]);
    expect(seen).toHaveLength(2);
    // Same-origin playlist fetch keeps headers; cross-origin segment strips credentials
    expect(seen[1]!.url).toBe("https://other-cdn.example.net/seg0.vtt");
    expect(seen[1]!.headers?.["User-Agent"]).toBe("Music/6.0");
    expect(seen[1]!.headers?.Authorization).toBeUndefined();
    expect(seen[1]!.headers?.Cookie).toBeUndefined();
    expect(seen[1]!.headers?.["Media-User-Token"]).toBeUndefined();

    // Error message must never leak signed query parameters
    await expect(
      fetchHlsWebVttSegments("https://play.apple.com/fail.m3u8?token=LEAK_ME", { http }),
    ).rejects.toThrow(/https:\/\/play\.apple\.com\/fail\.m3u8$/);
  });

  it("#4: EncryptedStateStore.migrateAll serializes with concurrent delete and never resurrects deleted keys", async () => {
    const inner = new MemoryStateStore();
    await inner.set("k1", "v1");
    await inner.set("k2", "v2");
    const baseCodec = await createAesGcmStorageCodec(new Uint8Array(32).fill(0x22));
    // Slow seal on k1 so delete("k2") races right behind migrateAll's initial list()
    const slowCodec = {
      async seal(plain: string) {
        if (plain === "v1") await new Promise((r) => setTimeout(r, 25));
        return baseCodec.seal(plain);
      },
      open: (raw: string) => baseCodec.open(raw),
    };
    const enc = new EncryptedStateStore(inner, slowCodec);
    const migPromise = enc.migrateAll();
    const delPromise = enc.delete("k2");
    await Promise.all([migPromise, delPromise]);
    expect(await enc.get("k2")).toBeUndefined();
    expect(await enc.get("k1")).toBe("v1");
  });

  it("#11: checkSubscriptionStatus performs online check when wrapper migration status is inferred", async () => {
    let calls = 0;
    const http: HttpClient = {
      async do(req: HttpRequest) {
        calls++;
        if (req.url.includes("bag.xml")) {
          return httpResp(200, req.url, JSON.stringify({ urlBag: { "account-flags": "https://buy.itunes.apple.com/flags" } }));
        }
        return httpResp(401, req.url, "Unauthorized");
      },
    };
    const sess = makeSession("tok", {
      subscriptionStatus: { music: { status: "Enabled" } },
      migration: { source: "wrapper", subscriptionStatusInferred: true },
    });
    const client = new Client(makeDevice("W"), sess, { http });
    // Offline precheck still sees active
    expect((await client.checkSubscriptionStatus({ allowOnline: false })).state).toBe("active");
    expect(calls).toBe(0);
    // Online checkSession must NOT short-circuit on inferred status
    const res = await client.checkSession();
    expect(calls).toBeGreaterThan(0);
    expect(res.valid).toBe(false);
  });

  it("#7 & #14: overlapping tx3g cues split into simultaneous active intervals and chunks sort by start time", () => {
    // Minimal synthetic single-sample audio init + 2 fragments (durations 1000 & 1000 at ts=1000)
    const mvhd = new Uint8Array(100);
    putU32be(mvhd, 12, 1000);
    putU32be(mvhd, 16, 2000);
    const tkhd = new Uint8Array(84);
    putU32be(tkhd, 12, 1);
    putU32be(tkhd, 20, 2000);
    putU32be(tkhd, 40, 0x00010000);
    putU32be(tkhd, 56, 0x00010000);
    putU32be(tkhd, 72, 0x40000000);
    const mdhd = new Uint8Array(24);
    putU32be(mdhd, 12, 1000);
    putU32be(mdhd, 16, 2000);
    const hdlr = concat(new Uint8Array(8), utf8("soun"), new Uint8Array(13));
    const mp4a = new Uint8Array(28);
    putU16be(mp4a, 6, 1);
    const stsd = writeBox("stsd", concat(new Uint8Array([0, 0, 0, 0, 0, 0, 0, 1]), writeBox("mp4a", mp4a)));
    const stbl = writeBox(
      "stbl",
      concat(stsd, writeBox("stts", new Uint8Array(8)), writeBox("stsc", new Uint8Array(8)), writeBox("stsz", new Uint8Array(12)), writeBox("stco", new Uint8Array(8))),
    );
    const dinf = writeBox("dinf", writeBox("dref", concat(new Uint8Array([0, 0, 0, 0, 0, 0, 0, 1]), writeBox("url ", new Uint8Array([0, 0, 0, 1])))));
    const trak = writeBox("trak", concat(writeBox("tkhd", tkhd), writeBox("mdia", concat(writeBox("mdhd", mdhd), writeBox("hdlr", hdlr), writeBox("minf", concat(writeBox("smhd", new Uint8Array(8)), dinf, stbl))))));
    const trex = new Uint8Array(24);
    putU32be(trex, 4, 1);
    putU32be(trex, 8, 1);
    putU32be(trex, 12, 1000);
    const init = concat(
      writeBox("ftyp", concat(utf8("iso5"), new Uint8Array(4), utf8("iso5"))),
      writeBox("moov", concat(writeBox("mvhd", mvhd), trak, writeBox("mvex", writeBox("trex", trex)))),
    );
    const makeFrag = (seq: number, byteVal: number) => {
      const payload = new Uint8Array(16).fill(byteVal);
      const mfhd = new Uint8Array(8);
      putU32be(mfhd, 4, seq);
      const tfhd = new Uint8Array(8);
      putU32be(tfhd, 0, 0x020000);
      putU32be(tfhd, 4, 1);
      const trun = new Uint8Array(12 + 8);
      putU32be(trun, 0, 0x000001 | 0x000100 | 0x000200);
      putU32be(trun, 4, 1);
      putU32be(trun, 12, 1000);
      putU32be(trun, 16, 16);
      const build = (off: number) => {
        putU32be(trun, 8, off);
        return writeBox("moof", concat(writeBox("mfhd", mfhd), writeBox("traf", concat(writeBox("tfhd", tfhd), writeBox("trun", trun)))));
      };
      const moof = build(build(0).byteLength + 8);
      return concat(moof, writeBox("mdat", payload));
    };

    const res = muxProgressiveMP4(
      [{ cleanInit: init, decryptedFragments: [makeFrag(1, 0xaa), makeFrag(2, 0xbb)], trackId: 1 }],
      {},
      {
        subtitleTracks: [
          {
            cues: [
              { startMs: 500, endMs: 3000, text: "Speaker A" },
              { startMs: 500, endMs: 3000, text: "Speaker B" },
            ],
            language: "en",
          },
        ],
      },
    );
    // Combined simultaneous text "Speaker A\nSpeaker B" must be present in mdat,
    // and audio chunk at t=0 must precede subtitle chunk at t=500ms!
    const mdat = findChild(res.data, 0, res.data.byteLength, "mdat")!;
    const mdatBytes = res.data.subarray(mdat.dataStart, mdat.end);
    const combinedText = utf8("Speaker A\nSpeaker B");
    let foundIdx = -1;
    for (let i = 0; i + combinedText.byteLength <= mdatBytes.byteLength; i++) {
      let ok = true;
      for (let j = 0; j < combinedText.byteLength; j++) {
        if (mdatBytes[i + j] !== combinedText[j]) {
          ok = false;
          break;
        }
      }
      if (ok) {
        foundIdx = i;
        break;
      }
    }
    expect(foundIdx).toBeGreaterThan(-1);
    // First 16 bytes of mdat must be the t=0 audio chunk (0xaa) or t=0 empty sub (2B), NOT the 500ms cue
    expect(foundIdx).toBeGreaterThanOrEqual(16);
  });

  it("#9 & #10: ClassicStreamReader preserves multi-stsd descIndex in fMP4 and never mutates Node Buffer input", async () => {
    const mp4a1 = new Uint8Array(28);
    putU16be(mp4a1, 6, 1);
    const drms2 = new Uint8Array(28);
    putU16be(drms2, 6, 1);
    const stsd = writeBox(
      "stsd",
      concat(new Uint8Array([0, 0, 0, 0, 0, 0, 0, 2]), writeBox("mp4a", mp4a1), writeBox("drms", drms2)),
    );
    const stts = new Uint8Array(16);
    putU32be(stts, 4, 1);
    putU32be(stts, 8, 2);
    putU32be(stts, 12, 1024);
    const stsc = new Uint8Array(8 + 24);
    putU32be(stsc, 4, 2);
    // Chunk 1 -> descIndex 1, Chunk 2 -> descIndex 2
    putU32be(stsc, 8, 1);
    putU32be(stsc, 12, 1);
    putU32be(stsc, 16, 1);
    putU32be(stsc, 20, 2);
    putU32be(stsc, 24, 1);
    putU32be(stsc, 28, 2);
    const stsz = new Uint8Array(12 + 8);
    putU32be(stsz, 8, 2);
    putU32be(stsz, 12, 16);
    putU32be(stsz, 16, 16);

    const buildFile = (chunk1Off: number, chunk2Off: number) => {
      const stco = new Uint8Array(8 + 8);
      putU32be(stco, 4, 2);
      putU32be(stco, 8, chunk1Off);
      putU32be(stco, 12, chunk2Off);
      const stbl = writeBox("stbl", concat(stsd, writeBox("stts", stts), writeBox("stsc", stsc), writeBox("stsz", stsz), writeBox("stco", stco)));
      const tkhd = new Uint8Array(84);
      putU32be(tkhd, 12, 1);
      const mdhd = new Uint8Array(24);
      putU32be(mdhd, 12, 44100);
      const hdlr = concat(new Uint8Array(8), utf8("soun"), new Uint8Array(13));
      const trak = writeBox("trak", concat(writeBox("tkhd", tkhd), writeBox("mdia", concat(writeBox("mdhd", mdhd), writeBox("hdlr", hdlr), writeBox("minf", stbl)))));
      const moov = writeBox("moov", concat(writeBox("mvhd", new Uint8Array(100)), trak));
      const ftyp = writeBox("ftyp", utf8("M4A \x00\x00\x00\x00M4A "));
      const mdat = writeBox("mdat", concat(new Uint8Array(16).fill(0x11), new Uint8Array(16).fill(0x22)));
      return { buf: concat(ftyp, moov, mdat), mdatPayloadStart: ftyp.byteLength + moov.byteLength + 8 };
    };
    const probe = buildFile(0, 0);
    const finalFile = buildFile(probe.mdatPayloadStart, probe.mdatPayloadStart + 16).buf;
    // Wrap in a Node Buffer to verify #10 (no in-place mutation of original Buffer)
    const nodeBuf = Buffer.from(finalFile);
    const snapshot = Buffer.from(finalFile);

    const reader = await openClassicMp4Stream(new MemoryRangeSource(nodeBuf), {
      audio: { key: new Uint8Array(16).fill(1), iv: new Uint8Array(16).fill(2) },
    });
    expect(Buffer.compare(nodeBuf, snapshot)).toBe(0);

    const seg = await reader.readFmp4Segment("soun", 0, 2, 1);
    const moof = findChild(seg, 0, seg.byteLength, "moof")!;
    const trafDescIndices: number[] = [];
    eachBox(seg, moof.dataStart, moof.end, (b) => {
      if (b.type === "traf") {
        const tfhd = findChild(seg, b.dataStart, b.end, "tfhd")!;
        trafDescIndices.push(u32be(seg, tfhd.dataStart + 8));
      }
    });
    expect(trafDescIndices).toEqual([1, 2]);
  });
});
