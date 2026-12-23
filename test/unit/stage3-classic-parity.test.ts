import { describe, expect, it } from "vitest";
import { aesCbcEncrypt } from "../../src/crypto/index.js";
import {
  MemoryRangeSource,
  decryptClassicMp4,
  findChild,
  openClassicMp4Stream,
  patchClassicCodecBoxes,
  writeBox,
} from "../../src/mp4/index.js";
import { Manager } from "../../src/manager.js";
import { MemoryStateStore } from "../../src/store/memory.js";
import type { DeviceProfileFile, StoreSessionFile } from "../../src/store/types.js";
import { concat, putU16be, putU32be, toB64, utf8 } from "../../src/util/bytes.js";

function buildSyntheticClassicMp4(opts: {
  codecTag: "drms" | "drmi";
  frmaCodec: string;
  handler: "soun" | "vide";
  samples: Uint8Array[];
  key: Uint8Array;
  iv: Uint8Array;
}): Uint8Array {
  const encryptedSamples = opts.samples.map((s) => {
    const out = s.slice();
    if (opts.handler === "soun") {
      const nblk = Math.floor(out.byteLength / 16) * 16;
      if (nblk > 0) out.set(aesCbcEncrypt(opts.key, opts.iv, out.subarray(0, nblk)), 0);
    } else {
      const chunks: Array<[number, number]> = [];
      for (let pos = 16; pos < out.byteLength; pos += 512) {
        const nblk = Math.floor(Math.min(32, out.byteLength - pos) / 16) * 16;
        if (nblk > 0) chunks.push([pos, nblk]);
      }
      if (chunks.length > 0) {
        const plain = new Uint8Array(chunks.reduce((n, [, l]) => n + l, 0));
        let off = 0;
        for (const [p, l] of chunks) {
          plain.set(out.subarray(p, p + l), off);
          off += l;
        }
        const ct = aesCbcEncrypt(opts.key, opts.iv, plain);
        let cur = 0;
        for (const [p, l] of chunks) {
          out.set(ct.subarray(cur, cur + l), p);
          cur += l;
        }
      }
    }
    return out;
  });

  const ftyp = writeBox("ftyp", concat(utf8("M4A "), new Uint8Array(4), utf8("M4A "), utf8("mp42")));
  const mdatPayload = concat(...encryptedSamples);
  const sinf = writeBox("sinf", writeBox("frma", utf8(opts.frmaCodec)));
  const entryHead = new Uint8Array(opts.handler === "vide" ? 78 : 28);
  putU16be(entryHead, 6, 1);
  if (opts.handler === "soun") {
    putU16be(entryHead, 16, 2);
    putU16be(entryHead, 18, 16);
    putU32be(entryHead, 24, 44100 << 16);
  }
  const sampleEntry = writeBox(opts.codecTag, concat(entryHead, sinf));
  const stsdPrefix = new Uint8Array(8);
  putU32be(stsdPrefix, 4, 1);
  const stsd = writeBox("stsd", concat(stsdPrefix, sampleEntry));

  const sttsBody = new Uint8Array(16);
  putU32be(sttsBody, 4, 1);
  putU32be(sttsBody, 8, opts.samples.length);
  putU32be(sttsBody, 12, 1024);

  const stscBody = new Uint8Array(20);
  putU32be(stscBody, 4, 1);
  putU32be(stscBody, 8, 1);
  putU32be(stscBody, 12, opts.samples.length);
  putU32be(stscBody, 16, 1);

  const stszBody = new Uint8Array(12 + opts.samples.length * 4);
  putU32be(stszBody, 8, opts.samples.length);
  opts.samples.forEach((s, i) => putU32be(stszBody, 12 + i * 4, s.byteLength));

  const makeMoov = (mdatDataOffset: number): Uint8Array => {
    const stcoBody = new Uint8Array(12);
    putU32be(stcoBody, 4, 1);
    putU32be(stcoBody, 8, mdatDataOffset);
    const stbl = writeBox(
      "stbl",
      concat(
        stsd,
        writeBox("stts", sttsBody),
        writeBox("stsc", stscBody),
        writeBox("stsz", stszBody),
        writeBox("stco", stcoBody),
      ),
    );
    const minf = writeBox("minf", concat(writeBox(opts.handler === "vide" ? "vmhd" : "smhd", new Uint8Array(opts.handler === "vide" ? 12 : 8)), stbl));
    const mdhd = new Uint8Array(24);
    putU32be(mdhd, 12, 44100);
    putU32be(mdhd, 16, opts.samples.length * 1024);
    const hdlr = new Uint8Array(25);
    hdlr.set(utf8(opts.handler), 8);
    const mdia = writeBox("mdia", concat(writeBox("mdhd", mdhd), writeBox("hdlr", hdlr), minf));
    const tkhd = new Uint8Array(84);
    putU32be(tkhd, 0, 3);
    putU32be(tkhd, 12, 1);
    const trak = writeBox("trak", concat(writeBox("tkhd", tkhd), mdia));
    const mvhd = new Uint8Array(100);
    putU32be(mvhd, 12, 1000);
    putU32be(mvhd, 96, 2);
    return writeBox("moov", concat(writeBox("mvhd", mvhd), trak));
  };

  const probe = makeMoov(0);
  const moov = makeMoov(ftyp.byteLength + probe.byteLength + 8);
  return concat(ftyp, moov, writeBox("mdat", mdatPayload));
}

describe("Stage 3: Classic sinf/frma preservation, streaming decrypt, and fMP4 segmenter", () => {
  it("preserves sinf/frma original codec (e.g. hvc1 inside drmi) on decrypt", () => {
    const key = new Uint8Array(16).fill(0x21);
    const iv = new Uint8Array(16).fill(0x43);
    const sample = new Uint8Array(64).fill(0xaa);
    const classic = buildSyntheticClassicMp4({
      codecTag: "drmi",
      frmaCodec: "hvc1",
      handler: "vide",
      samples: [sample],
      key,
      iv,
    });

    const patchedCopy = classic.slice();
    const counts = patchClassicCodecBoxes(patchedCopy, { handlers: ["vide"], onlyEncrypted: true });
    expect(counts["hvc1"]).toBe(1);
    expect(counts.free).toBe(1);
  });

  it("opens Classic MP4 via random-access reader, builds fMP4 init+segments, and matches decryptClassicMp4", async () => {
    const key = new Uint8Array(16).fill(0x19);
    const iv = new Uint8Array(16).fill(0x88);
    const samples = [
      new Uint8Array(32).map((_, i) => i),
      new Uint8Array(48).map((_, i) => (i + 33) & 0xff),
      new Uint8Array(32).map((_, i) => (i + 99) & 0xff),
    ];
    const classic = buildSyntheticClassicMp4({
      codecTag: "drms",
      frmaCodec: "mp4a",
      handler: "soun",
      samples,
      key,
      iv,
    });

    const source = new MemoryRangeSource(classic);
    const reader = await openClassicMp4Stream(source, { audio: { key, iv } });
    expect(reader.tracks).toHaveLength(1);
    expect(reader.tracks[0]!.codec).toBe("mp4a");
    expect(reader.tracks[0]!.samples).toHaveLength(3);

    // On-demand single sample decryption
    const s1 = await reader.readDecryptedSample("soun", 1);
    expect(s1).toEqual(samples[1]);

    // fMP4 init + segment generation
    const init = reader.buildInitSegment("soun");
    expect(findChild(init, 0, init.byteLength, "ftyp")).not.toBeNull();
    const moov = findChild(init, 0, init.byteLength, "moov")!;
    expect(findChild(init, moov.dataStart, moov.end, "mvex")).not.toBeNull();

    const seg = await reader.readFmp4Segment("soun", 0, 2, 1);
    expect(findChild(seg, 0, seg.byteLength, "moof")).not.toBeNull();
    const mdat = findChild(seg, 0, seg.byteLength, "mdat")!;
    expect(seg.subarray(mdat.dataStart, mdat.end)).toEqual(concat(samples[0]!, samples[1]!));

    // Streaming full-file decryption matches in-memory decryptClassicMp4 byte-for-byte
    const fullChunks: Uint8Array[] = [];
    for await (const chunk of reader.streamDecryptedMp4(64)) fullChunks.push(chunk);
    const streamed = concat(...fullChunks);
    const direct = decryptClassicMp4(classic, { audio: { key, iv } }).data;
    expect(streamed).toEqual(direct);
  });
});

describe("Stage 3: Manager IC-Info.sids persistence, reload, export, and hot-loading", () => {
  function makeValidSids(): Uint8Array {
    // Minimal structurally framed SIDS (header 0x000a0002, n=4, 16B ciphertext, pad=1, 20B HMAC)
    const out = new Uint8Array(4 + 4 + 16 + 1 + 20);
    out[1] = 0x0a;
    out[3] = 0x02;
    out[4] = 4; // n
    out[4 + 4 + 16] = 1; // pad
    return out;
  }

  it("persists, exports, reloads, and hot-loads IC-Info.sids into ClassicSeedContext", async () => {
    const store = new MemoryStateStore();
    const dummyHttp = {
      do: async () => ({
        status: 200,
        url: "",
        headers: new Map<string, string[]>(),
        body: new Uint8Array(0),
        via: "direct" as const,
      }),
    };
    const device: DeviceProfileFile = {
      android_id: "0123456789abcdef",
      device_id: "dev1",
      store_guid: "0011223344556677",
      guid: "0011223344556677",
      storefront: "143462-1,31",
      state: {
        profile: "android",
        profile_data: toB64(new Uint8Array(60).fill(0x5a)),
        secondary: "",
        encrypted_seed: "",
        extra_data: "",
      },
    };
    const session: StoreSessionFile = {
      dsid: "123456789",
      passwordToken: "tok",
      storefront: "143462-1,31",
    };

    const sids = makeValidSids();
    const mgr1 = await Manager.open({ http: dummyHttp, stateStore: store });
    await mgr1.importAccount({ device, session, sids, username: "test@example.com", region: "jp" });
    expect(mgr1.client("jp").classicSeedContext.hasAccountMaterial).toBe(true);
    expect(mgr1.exportAccount("jp").sids).toEqual(sids);

    // Reopen manager from store and verify auto-load of SIDS into ClassicSeedContext
    const mgr2 = await Manager.open({ http: dummyHttp, stateStore: store });
    expect(mgr2.client("jp").classicSeedContext.hasAccountMaterial).toBe(true);
    expect(mgr2.exportAccount("jp").sids).toEqual(sids);

    // Hot-load via setAccountSids on an account imported without SIDS
    await mgr2.importAccount({ device, session: { ...session, dsid: "999" }, username: "no-sids@example.com", region: "us" });
    expect(mgr2.client("us").classicSeedContext.hasAccountMaterial).toBe(false);
    await mgr2.setAccountSids("us", sids);
    expect(mgr2.client("us").classicSeedContext.hasAccountMaterial).toBe(true);
  });
});
