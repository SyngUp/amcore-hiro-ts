import { describe, expect, it } from "vitest";
import {
  MP4_ALAC_BROKEN_KEY,
  alacNeedsRepair,
  buildIlstBox,
  decryptFragmentDetailed,
  formatAlacBrokenTag,
  inspectAlacPacket,
  isAlacCleanTerminator,
  isAlacDamagedEscape,
  readMP4Lyrics,
  readMP4Tags,
  repairAlacPacketsInPlace,
  writeBox,
  type AlacParams,
} from "../../src/mp4/index.js";
import { parseTTML, parseTimestampMs, toLRC, ttmlSidecar } from "../../src/lyrics/index.js";
import { concat, putU16be, putU32be, utf8 } from "../../src/util/bytes.js";

function writeBits(buf: Uint8Array, bitPos: number, val: number, nBits: number): void {
  for (let i = nBits - 1; i >= 0; i--) {
    const p = bitPos + (nBits - 1 - i);
    const byteIdx = p >>> 3;
    const shift = 7 - (p & 7);
    const bit = (val >>> i) & 1;
    if (bit) buf[byteIdx] = buf[byteIdx]! | (1 << shift);
    else buf[byteIdx] = buf[byteIdx]! & ~(1 << shift);
  }
}

describe("Stage 1: ALAC element/FIL(0)/AlacBroken parity with Go #6/#13 and Hiro #14", () => {
  it("preserves overwritten <=10-bit END slot when damaged tail mimics empty FIL(0) (Go #13)", () => {
    const params: AlacParams = {
      maxSamplesPerFrame: 3,
      sampleSize: 16,
      riceHistoryMult: 40,
      riceInitialHistory: 10,
      riceLimit: 14,
      channels: 3,
      sampleRate: 44100,
    };
    // Build 3-channel verbatim packet: SCE(0) (23 + 3*16 = 71 bits) + CPE(1) (23 + 3*2*16 = 119 bits) => audioEnd = 190 bits.
    // Packet is 25 bytes = 200 bits => 10 bits remaining!
    const base = new Uint8Array(25);
    writeBits(base, 0, (0 << 20) | 1, 23); // SCE escape
    writeBits(base, 71, (1 << 20) | 1, 23); // CPE escape

    // Valid 10-bit FIL(0) + ID_END (110_0000_111) -> clean END at 197
    const validFil0End = base.slice();
    writeBits(validFil0End, 190, 0b110_0000_111, 10);
    const stValid = inspectAlacPacket(validFil0End, params);
    expect(stValid.bodyEndBit).toBe(197);
    expect(isAlacCleanTerminator(stValid)).toBe(true);
    expect(alacNeedsRepair(stValid)).toBe(false);

    // Overwritten 10-bit FIL(0) + 000 (110_0000_000) -> stays at audioEnd=190, repairable!
    const damaged10 = base.slice();
    writeBits(damaged10, 190, 0b110_0000_000, 10);
    const stDamaged = inspectAlacPacket(damaged10, params);
    expect(stDamaged.bodyEndBit).toBe(190);
    expect(stDamaged.trailingPadBits).toBe(7);
    expect(isAlacDamagedEscape(stDamaged)).toBe(true);
    expect(alacNeedsRepair(stDamaged)).toBe(true);
  });

  it("formats Hiro/AMDL-compatible AlacBroken diagnostic tags", () => {
    const params: AlacParams = {
      maxSamplesPerFrame: 4,
      sampleSize: 16,
      riceHistoryMult: 40,
      riceInitialHistory: 10,
      riceLimit: 14,
      channels: 2,
      sampleRate: 44100,
    };
    // Stereo verbatim packet: 23 + 4*2*16 = 151 bits -> 20 bytes (160 bits), 9 bits tail.
    const cleanPkt = new Uint8Array(20);
    writeBits(cleanPkt, 0, (1 << 20) | 1, 23);
    writeBits(cleanPkt, 151, 0b111, 3);

    const noEndPkt = cleanPkt.slice();
    writeBits(noEndPkt, 151, 0b010, 3);

    const hiddenPkt = cleanPkt.slice();
    writeBits(hiddenPkt, 154, 0b001001, 6);

    const report = repairAlacPacketsInPlace([cleanPkt, noEndPkt, hiddenPkt], params, {
      concealEscape: false,
      packageInfo: { packagedAt: "2025-01-02T03:04:05Z", packager: "Apple;Packager=1" },
    });
    expect(report.totalPackets).toBe(3);
    expect(report.escapeFrames).toBe(3);
    expect(report.damagedEscapeFrames).toBe(2);
    expect(report.invisibleDamagedFrames).toBe(1);
    expect(report.damagedFrames).toEqual([
      { index: 2, verdict: "noEnd" },
      { index: 3, verdict: "hidden" },
    ]);

    const tag = formatAlacBrokenTag(report, {
      checkedAt: new Date("2026-12-23T01:02:03Z"),
      by: "hiro",
    });
    expect(tag).toBe(
      "result=damaged; noEnd=1; hidden=1; oversize=0; frames=3; escapes=3; format=16/44100; " +
        "bad=#1@0.000:noEnd,#2@0.000:hidden; packaged=2025-01-02T03:04:05Z; packager=Apple Packager 1; " +
        "endTagRepair=on; checked=2026-12-23T01:02:03Z; by=hiro",
    );

    // Clean track produces empty string
    const cleanReport = repairAlacPacketsInPlace([cleanPkt.slice()], params, { concealEscape: false });
    expect(formatAlacBrokenTag(cleanReport)).toBe("");
  });
});

describe("Stage 1: MP4 tags UTF-16BE, case-preserving AlacBroken, and decrypt multi-stsd", () => {
  it("preserves mixed-case AlacBroken freeform key and decodes UTF-16BE + 4-byte trkn/disk", () => {
    const ilst = buildIlstBox({
      title: "Hello",
      custom: { [MP4_ALAC_BROKEN_KEY]: "result=damaged; noEnd=1" },
    });
    const moov = writeBox("moov", writeBox("udta", writeBox("meta", concat(new Uint8Array(4), ilst))));
    const parsed = readMP4Tags(moov);
    expect(parsed.custom?.[MP4_ALAC_BROKEN_KEY]).toBe("result=damaged; noEnd=1");

    // Synthetic UTF-16BE title & lyrics + 4-byte short trkn
    const encodeUtf16Be = (s: string) => {
      const out = new Uint8Array(2 + s.length * 2);
      out[0] = 0xfe;
      out[1] = 0xff;
      for (let i = 0; i < s.length; i++) putU16be(out, 2 + i * 2, s.charCodeAt(i));
      return out;
    };
    const makeData = (dt: number, payload: Uint8Array) => {
      const body = new Uint8Array(8 + payload.byteLength);
      putU32be(body, 0, dt);
      body.set(payload, 8);
      return writeBox("data", body);
    };
    const rawBox = (b0: number, s3: string, payload: Uint8Array) => {
      const out = new Uint8Array(8 + payload.byteLength);
      putU32be(out, 0, out.byteLength);
      out[4] = b0;
      out.set(utf8(s3), 5);
      out.set(payload, 8);
      return out;
    };
    const trknPayload = new Uint8Array(4);
    putU16be(trknPayload, 2, 7);
    const customIlst = writeBox(
      "ilst",
      concat(
        rawBox(0xa9, "nam", makeData(0x02, encodeUtf16Be("星屑"))),
        rawBox(0xa9, "lyr", makeData(0x02, encodeUtf16Be("[00:01.00]夜空"))),
        writeBox("trkn", makeData(0x00, trknPayload)),
      ),
    );
    const utf16Moov = writeBox("moov", writeBox("udta", writeBox("meta", concat(new Uint8Array(4), customIlst))));
    const tags = readMP4Tags(utf16Moov);
    expect(tags.title).toBe("星屑");
    expect(tags.lyrics).toBe("[00:01.00]夜空");
    expect(tags.trackNumber).toBe(7);
    expect(tags.trackTotal).toBeUndefined();
    expect(readMP4Lyrics(utf16Moov)).toEqual({ lyrics: "[00:01.00]夜空", ok: true });
  });

  it("does not inherit stsd[1] tenc constantIv for desc > 1 fragments without tenc entry (Go #55)", () => {
    const tfhdBody = new Uint8Array(12);
    putU32be(tfhdBody, 0, 0x000002); // sample_description_index present
    putU32be(tfhdBody, 4, 1); // track_id
    putU32be(tfhdBody, 8, 2); // descIndex = 2
    const trunBody = new Uint8Array(12);
    putU32be(trunBody, 0, 0x000200); // sample_size_present
    putU32be(trunBody, 4, 1);
    putU32be(trunBody, 8, 16);
    const moof = writeBox("moof", writeBox("traf", concat(writeBox("tfhd", tfhdBody), writeBox("trun", trunBody))));
    const mdat = writeBox("mdat", new Uint8Array(16));
    const frag = concat(moof, mdat);

    const key = new Uint8Array(16).fill(0x11);
    const iv2 = new Uint8Array(16).fill(0x22);
    const badConstIv1 = new Uint8Array(16).fill(0x99);
    const res = decryptFragmentDetailed(frag, {
      byDescIndex: new Map([[2, { key, iv: iv2 }]]),
      fallback: { key, iv: iv2 },
      tencByDescIndex: new Map([
        [
          1,
          {
            version: 1,
            isProtected: true,
            ivSize: 0,
            kid: new Uint8Array(16),
            cryptByteBlock: 1,
            skipByteBlock: 9,
            constantIv: badConstIv1,
          },
        ],
      ]),
    });
    expect(res.samples).toHaveLength(1);
    // Must match full-sample decryption with iv2 (NOT 1:9 pattern with badConstIv1)
    const ref = decryptFragmentDetailed(frag, {
      byDescIndex: new Map([[2, { key, iv: iv2 }]]),
      fallback: { key, iv: iv2 },
    });
    expect(res.samples[0]!.data).toEqual(ref.samples[0]!.data);
  });
});

describe("Stage 1: Lyrics third-party compatibility (Go #10)", () => {
  it("supports m/h timestamps, rejects malformed/multi-root TTML sidecars, and keeps ELRC monotonic", () => {
    expect(parseTimestampMs("1m")).toBe(60_000);
    expect(parseTimestampMs("1h")).toBe(3_600_000);

    expect(ttmlSidecar("<tt><body>")).toBe("");
    expect(ttmlSidecar("<tt><body><div><p>no begin attr</p></div></body></tt>")).toBe("");
    expect(ttmlSidecar('<html><body><p begin="1s">not ttml</p></body></html>')).toBe("");
    expect(ttmlSidecar('<bad/><tt><body><div><p begin="1s">dual</p></div></body></tt>')).toBe("");
    expect(ttmlSidecar('<tt><body><div><p begin="1s">ok</p></div></body></tt>junk')).toBe("");
    const validUnits = '<tt><body><div><p begin="1m" end="62s">hello</p><p begin="1h" end="3605s">hour</p></div></body></tt>';
    expect(ttmlSidecar(validUnits)).toBe(validUnits);
    expect(parseTTML(validUnits).rootTag).toBe("tt");

    const ttml =
      '<tt xmlns="http://www.w3.org/ns/ttml" xmlns:itunes="http://music.apple.com/lyric-ttml-internal" xmlns:ttm="http://www.w3.org/ns/ttml#metadata" itunes:timing="Word"><body><div>' +
      '<p begin="10.000" end="14.000" itunes:key="L2"><span begin="10.000" end="13.500">Main</span> <span begin="13.500" end="14.000">end</span> <span ttm:role="x-bg"><span begin="12.500" end="13.800">(yeah)</span></span></p>' +
      '<p begin="05.000" end="06.000" itunes:key="L1"><span begin="5.000" end="5.500">Early</span>\u00a0(adlib)</p>' +
      '<p begin="01.000" end="04.000" itunes:key="L0"><span begin="1.000" end="2.000">first</span> <span begin="3.000">last</span>\n(tail)</p>' +
      "</div></body></tt>";
    expect(toLRC(ttml, { wordTiming: true })).toBe(
      "[00:01.00]<00:01.00>first <00:03.00>last<00:03.00> (tail)\n" +
        "[00:05.00]<00:05.00>Early<00:05.50> (adlib)\n" +
        "[00:10.00]<00:10.00>Main <00:13.50>end <00:13.50>(yeah)<00:14.00>",
    );
  });
});
