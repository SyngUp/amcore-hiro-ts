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
  codecTag: "drms" | "drmi" | "c608";
  frmaCodec: string;
  handler: "soun" | "vide" | "clcp";
  samples: Uint8Array[];
  key: Uint8Array;
  iv: Uint8Array;
  stz2FieldSize?: 4 | 8 | 16;
}): Uint8Array {
  const encryptedSamples = opts.samples.map((s) => {
    const out = s.slice();
    if (opts.handler === "soun" || opts.handler === "clcp") {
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
  const entryHead = new Uint8Array(opts.handler === "vide" ? 78 : opts.handler === "soun" ? 28 : 8);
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

  let sizeBox: Uint8Array;
  if (opts.stz2FieldSize === undefined) {
    const stszBody = new Uint8Array(12 + opts.samples.length * 4);
    putU32be(stszBody, 8, opts.samples.length);
    opts.samples.forEach((s, i) => putU32be(stszBody, 12 + i * 4, s.byteLength));
    sizeBox = writeBox("stsz", stszBody);
  } else if (opts.stz2FieldSize === 16) {
    const stz2Body = new Uint8Array(12 + opts.samples.length * 2);
    stz2Body[7] = 16;
    putU32be(stz2Body, 8, opts.samples.length);
    opts.samples.forEach((s, i) => putU16be(stz2Body, 12 + i * 2, s.byteLength));
    sizeBox = writeBox("stz2", stz2Body);
  } else if (opts.stz2FieldSize === 8) {
    const stz2Body = new Uint8Array(12 + opts.samples.length);
    stz2Body[7] = 8;
    putU32be(stz2Body, 8, opts.samples.length);
    opts.samples.forEach((s, i) => {
      stz2Body[12 + i] = s.byteLength;
    });
    sizeBox = writeBox("stz2", stz2Body);
  } else {
    const stz2Body = new Uint8Array(12 + Math.ceil(opts.samples.length / 2));
    stz2Body[7] = 4;
    putU32be(stz2Body, 8, opts.samples.length);
    for (let i = 0; i < opts.samples.length; i += 2) {
      const hi = opts.samples[i]!.byteLength & 0x0f;
      const lo = i + 1 < opts.samples.length ? opts.samples[i + 1]!.byteLength & 0x0f : 0;
      stz2Body[12 + (i >>> 1)] = (hi << 4) | lo;
    }
    sizeBox = writeBox("stz2", stz2Body);
  }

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
        sizeBox,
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

  it("decrypts Classic MP4 with compact stz2 sample tables (4/8/16-bit) across direct and streaming paths", async () => {
    const key = new Uint8Array(16).fill(0x2a);
    const iv = new Uint8Array(16).fill(0x7c);
    const cases: Array<{ fieldSize: 4 | 8 | 16; samples: Uint8Array[] }> = [
      {
        fieldSize: 16,
        samples: [
          new Uint8Array(320).map((_, i) => i & 0xff),
          new Uint8Array(291).map((_, i) => (i + 71) & 0xff),
        ],
      },
      {
        fieldSize: 8,
        samples: [
          new Uint8Array(64).map((_, i) => (i + 11) & 0xff),
          new Uint8Array(9).map((_, i) => i + 1),
          new Uint8Array(35).map((_, i) => (i + 55) & 0xff),
        ],
      },
      {
        fieldSize: 4,
        samples: [
          new Uint8Array(15).map((_, i) => i + 1),
          new Uint8Array(6).map((_, i) => i + 20),
          new Uint8Array(9).map((_, i) => i + 40),
        ],
      },
    ];

    for (const tc of cases) {
      const classic = buildSyntheticClassicMp4({
        codecTag: "drms",
        frmaCodec: "mp4a",
        handler: "soun",
        samples: tc.samples,
        key,
        iv,
        stz2FieldSize: tc.fieldSize,
      });

      const direct = decryptClassicMp4(classic, { audio: { key, iv } });
      expect(direct.stats.boxes_patched["mp4a"]).toBe(1);
      expect(direct.stats.boxes_patched["free"]).toBe(1);

      const reader = await openClassicMp4Stream(new MemoryRangeSource(classic), { audio: { key, iv } });
      expect(reader.tracks).toHaveLength(1);
      expect(reader.tracks[0]!.samples).toHaveLength(tc.samples.length);
      for (let i = 0; i < tc.samples.length; i++) {
        expect(await reader.readDecryptedSample("soun", i)).toEqual(tc.samples[i]);
      }

      const chunks: Uint8Array[] = [];
      for await (const chunk of reader.streamDecryptedMp4(64)) chunks.push(chunk);
      expect(concat(...chunks)).toEqual(direct.data);
    }

    // Invalid field_size and truncated stz2 must fail cleanly in both paths.
    const base = buildSyntheticClassicMp4({
      codecTag: "drms",
      frmaCodec: "mp4a",
      handler: "soun",
      samples: [new Uint8Array(32).fill(0x55)],
      key,
      iv,
      stz2FieldSize: 16,
    });
    const stz2Tag = utf8("stz2");
    let stz2Pos = -1;
    for (let i = 0; i + 4 <= base.length; i++) {
      if (base[i] === stz2Tag[0] && base[i + 1] === stz2Tag[1] && base[i + 2] === stz2Tag[2] && base[i + 3] === stz2Tag[3]) {
        stz2Pos = i;
        break;
      }
    }
    expect(stz2Pos).toBeGreaterThan(0);

    const badField = base.slice();
    badField[stz2Pos + 4 + 7] = 12;
    expect(() => decryptClassicMp4(badField, { audio: { key, iv } })).toThrow();
    await expect(openClassicMp4Stream(new MemoryRangeSource(badField), { audio: { key, iv } })).rejects.toThrow();

    const truncated = base.slice();
    putU32be(truncated, stz2Pos + 4 + 8, 999);
    expect(() => decryptClassicMp4(truncated, { audio: { key, iv } })).toThrow();
    await expect(openClassicMp4Stream(new MemoryRangeSource(truncated), { audio: { key, iv } })).rejects.toThrow();

    // Missing stz2/stsz, under/over-mapped stsc, invalid descIndex, and crafted huge stsc/stco counts must fail cleanly.
    const twoSample = buildSyntheticClassicMp4({
      codecTag: "drms",
      frmaCodec: "mp4a",
      handler: "soun",
      samples: [new Uint8Array(32).fill(0x11), new Uint8Array(32).fill(0x22)],
      key,
      iv,
      stz2FieldSize: 16,
    });
    const findTag = (buf: Uint8Array, tag: string): number => {
      const t = utf8(tag);
      for (let i = 0; i + 4 <= buf.length; i++) {
        if (buf[i] === t[0] && buf[i + 1] === t[1] && buf[i + 2] === t[2] && buf[i + 3] === t[3]) return i;
      }
      return -1;
    };

    const missingSize = twoSample.slice();
    const pSize = findTag(missingSize, "stz2");
    missingSize.set(utf8("free"), pSize);
    expect(() => decryptClassicMp4(missingSize, { audio: { key, iv } })).toThrow();
    await expect(openClassicMp4Stream(new MemoryRangeSource(missingSize), { audio: { key, iv } })).rejects.toThrow();

    const overMapped = twoSample.slice();
    putU32be(overMapped, findTag(overMapped, "stz2") + 4 + 8, 1);
    expect(() => decryptClassicMp4(overMapped, { audio: { key, iv } })).toThrow();
    await expect(openClassicMp4Stream(new MemoryRangeSource(overMapped), { audio: { key, iv } })).rejects.toThrow();

    const underMapped = twoSample.slice();
    putU32be(underMapped, findTag(underMapped, "stsc") + 4 + 12, 1);
    expect(() => decryptClassicMp4(underMapped, { audio: { key, iv } })).toThrow();
    await expect(openClassicMp4Stream(new MemoryRangeSource(underMapped), { audio: { key, iv } })).rejects.toThrow();

    const badDesc = twoSample.slice();
    putU32be(badDesc, findTag(badDesc, "stsc") + 4 + 16, 9);
    expect(() => decryptClassicMp4(badDesc, { audio: { key, iv } })).toThrow();
    await expect(openClassicMp4Stream(new MemoryRangeSource(badDesc), { audio: { key, iv } })).rejects.toThrow();

    const hugeStsc = twoSample.slice();
    putU32be(hugeStsc, findTag(hugeStsc, "stsc") + 4 + 4, 250_000);
    expect(() => decryptClassicMp4(hugeStsc, { audio: { key, iv } })).toThrow();
    await expect(openClassicMp4Stream(new MemoryRangeSource(hugeStsc), { audio: { key, iv } })).rejects.toThrow();

    // Pure plaintext stz2 audio track must NOT be decrypted/corrupted even if an audio key is supplied.
    const plaintext = decryptClassicMp4(twoSample, { audio: { key, iv } }).data;
    expect(() => decryptClassicMp4(plaintext, { audio: { key, iv } })).toThrow(/no matching encrypted tracks/);

    // Subtitle c608 + sinf + stz2 must be recognized as encrypted in both direct and streaming paths.
    const subPlain = new Uint8Array(32).map((_, i) => (i + 7) & 0xff);
    const subBuf = buildSyntheticClassicMp4({
      codecTag: "c608",
      frmaCodec: "c608",
      handler: "clcp",
      samples: [subPlain],
      key,
      iv,
      stz2FieldSize: 16,
    });
    const subDirect = decryptClassicMp4(subBuf, { subtitle: { key, iv } });
    const subReader = await openClassicMp4Stream(new MemoryRangeSource(subBuf), { subtitle: { key, iv } });
    expect(await subReader.readDecryptedSample("clcp", 0)).toEqual(subPlain);
    const subStreamChunks: Uint8Array[] = [];
    for await (const c of subReader.streamDecryptedMp4(64)) subStreamChunks.push(c);
    expect(concat(...subStreamChunks)).toEqual(subDirect.data);

    // Valid unencrypted fixed-size stsz track with >10M samples (e.g. 210s 48kHz PCM) must not fail openClassicMp4Stream.
    const pcmStsd = writeBox("stsd", concat(new Uint8Array([0, 0, 0, 0, 0, 0, 0, 1]), writeBox("sowt", new Uint8Array(28))));
    const pcmStsz = new Uint8Array(12);
    putU32be(pcmStsz, 4, 2);
    putU32be(pcmStsz, 8, 10_080_000);
    const pcmStsc = new Uint8Array(20);
    putU32be(pcmStsc, 4, 1);
    putU32be(pcmStsc, 8, 1);
    putU32be(pcmStsc, 12, 10_080_000);
    putU32be(pcmStsc, 16, 1);
    const pcmStco = new Uint8Array(12);
    putU32be(pcmStco, 4, 1);
    putU32be(pcmStco, 8, 0);
    const pcmHdlr = new Uint8Array(25);
    pcmHdlr.set(utf8("soun"), 8);
    const pcmMdhd = new Uint8Array(24);
    putU32be(pcmMdhd, 12, 48000);
    putU32be(pcmMdhd, 16, 10_080_000);
    const pcmTkhd = new Uint8Array(84);
    putU32be(pcmTkhd, 12, 1);
    const pcmStbl = writeBox(
      "stbl",
      concat(pcmStsd, writeBox("stts", new Uint8Array(8)), writeBox("stsc", pcmStsc), writeBox("stsz", pcmStsz), writeBox("stco", pcmStco)),
    );
    const pcmMoov = writeBox(
      "moov",
      writeBox("trak", concat(writeBox("tkhd", pcmTkhd), writeBox("mdia", concat(writeBox("mdhd", pcmMdhd), writeBox("hdlr", pcmHdlr), writeBox("minf", pcmStbl))))),
    );
    const pcmMov = concat(writeBox("ftyp", concat(utf8("qt  "), new Uint8Array(4), utf8("qt  "))), pcmMoov);
    await expect(openClassicMp4Stream(new MemoryRangeSource(pcmMov), {})).resolves.toBeDefined();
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
