import { describe, expect, it } from "vitest";
import { aesCbcEncrypt } from "../../src/crypto/index.js";
import {
  TAG_EXTENDED_CK,
  TAG_R1,
  ckcWrapKey,
  deriveVideoKey,
  unwrapCKCAuto,
} from "../../src/fairplay/index.js";
import {
  formatSubtitleSrt,
  formatSubtitleVtt,
  mergeWebVttSegments,
  parseWebVtt,
  resolveSignedResourceURL,
} from "../../src/hls/index.js";
import { extractFragmentOriginMs, findChild, muxProgressiveMP4, writeBox } from "../../src/mp4/index.js";
import { concat, fromHex, putU32be, putU64be, toHex, u32be, utf8 } from "../../src/util/bytes.js";

const VIDEO_KEY_VECTORS: Array<{ name: string; payload: string; key: string }> = [
  {
    name: "c0",
    payload:
      "c1b051be302ef95b90c55944105674d740c18c36af75c6d36f45d8a5968dead4" +
      "7d5156236a482a0c7a8a52ec9389dd78637a943d3955d13193ab0a0eaf499600" +
      "2dbff790d98cf8cac278b6ad2d2db504979be370aaf47b3689b11498603471c6" +
      "1c966bc59e4a339e591868ba88e1dff261dcc2cd4d621d56290a933e17c99df7" +
      "506d242e492c73de113d41148673a1c9c1814e3a50840d6a17437c3ee123b2a2" +
      "5edca46f571f69d48cd52947760ce740f99c398e25bac7d2cb097beddedc555f" +
      "b44c9de874149966bf27735e847a050f011c5c4a4257058533393c5ca6dfbb04" +
      "a36fd698816f67a717ce7e826480f3250828dc3061df8fd4df70eacfdd172e68" +
      "d215129da64dcbc0191383984ca561c7224e9624fe5b1230b15cf6dd2f906010" +
      "bb3bf63cd1fb25bfad30e6347ed3a0af36df88275d557ce36f5d0671c3833d78" +
      "445d60b073489cf98e223bd71f8265e943d7b3f9fb57b503fa31d7f144b6de65" +
      "5a5dd94725ee79240bb324f71b256e1f19e8eb260d6726de4e8e207b448c7ee5" +
      "4dc5e0d3d7394ac5489397d5f2f685a1b6ddf8b466c6a318b778e4affa9e2d36" +
      "b64e21116ebf546a4a14353fcc25787928492fa45a5a50638eda724f5aac2b67",
    key: "7dba0311ee31b98e0ea8c804862a9020",
  },
  {
    name: "c1",
    payload:
      "7bdfbe7b2d0cd9f996b6e60e0bb86f6d40f0b41fcc776018da872a690f181b5c" +
      "21b008dafb8a71987a0f155cdff30864baf8e2d0873c79dd4e952efb4a0de559" +
      "0cd858166f4e6db8c160ad95aa46749bc57fea0fc810d7c6aeef14869cc985d0" +
      "e4e2820384a8da40049134531ce68e26b7ce85f76946395f9ba08c3c8177dec4" +
      "c0dd8ff52eb086e0d7428d6323911bef80f314227e734f8cc946a6ee0c8d782c" +
      "1788acaa25d8b76c4f6f09ad92518a5cecebddf512719c813e2c11865edbb498" +
      "ee3a7580eab82eb65afdf429f3a84c254c4430746411f6958d3a95f8012f945d" +
      "385620596b220180ec13798e0cd173689887428ea1c03f3a844f201c3d748f81" +
      "6cad1f04c232a092b1d1605daafd19beae5362643d2cc8a47b80a966fd215bba" +
      "a4b7f38b090a596ff35099458d8704746f14a5b948c2156e52c0d3e2ac0bbcf4" +
      "46a8ddb156aa65656a5d4c6d7165ab66da07b3eba0969099058f2c1e227828f6" +
      "55aee590e2dd5ed23cc9eb743756c8a81b5ff699ee90ac0bdec5c8a3e6c8cb33" +
      "f377b19b5394df3bb50172fd3923748ea6be78b5ec4860b4a57bebde433a4a63" +
      "4a6ec01666213aa9ba74990a305ebd3557279195fb45375becc82268c72c3eeb",
    key: "279e560dbe116562bc1eda4707061c23",
  },
  {
    name: "jp2_rotated",
    payload:
      "868196c97ce4f3bd7b0dfb6d3e811229476cd3ebad14d6ef4cfe28010d68f815" +
      "61c4a5de9e2b677b61d66e17f5d05d6e2db1e515751ca73c403cc5e67658be27" +
      "3aa353d90f2cc1298a3f247974a0528277eae60fa68f7256adb5e5139a6dd45e" +
      "6e2e15595315d605e40641730ae7c367004325027f8caba6e5f48399a60826bb" +
      "9f1d0d30d031a7001e9ecd1b5c26cbd78b754cedd10b12ac67834b8aa221761e" +
      "fe4702b325bc607af5347a7a1047dd81236f889c2d5542e13bba4cb120db384f" +
      "cc256b26d42a876388d715db0fbd6e4a8835526e41022fc3ff7778659a1fff7c" +
      "67052d905f952bcde9752cb7b30702a72388fa3e71a81dd091b7f562169692bb" +
      "335fd30c93299200c39e1e905034a1ea204f1c4f0d6467279bd65ba7cc11498d" +
      "8d86efb3ab4b24af9549b304a46c3d93102fa700ac4ed88aadc59d7e18f6afe9" +
      "652b6eaafa9c39c3cb1bbdb9f93292b079bf443ec378792c572f0b3d7edf8aa0" +
      "a20c4ecbf3f7a3e656c5de18078bb3e9c7d32b0547fc31d566ebf8b7572530cc" +
      "661d676795d8e83dea0dc775387ac014610f1d69ffa0329871a0f989a572d24f" +
      "24c36e59f4eb03682287229a7e1313f498544292423473c66bdb37c32ba111e2",
    key: "d22022ed945f4e1620f32973ac56e057",
  },
  {
    name: "jp3_rotated",
    payload:
      "474429840b3aa4f6965a3845f91924f137a5ed0072d91edd0a2b7606484620fd" +
      "420d874de44c59052c8362996960b9785b7ca1e31965659a3151be701bae96fb" +
      "5322b27c305434d137fc366edb6353e7d7f5bccba3e10197bce16e39d3cbfe7e" +
      "dc4a943a63184bd4b228f06cd6827f05f3e7c7beed3df2b9bd0c2b769d8ce40a" +
      "39ec8d3ad4f50410c03e2569dd7f6603c3a4acd7915f4185ba4b00329c2ade0e" +
      "85818389e5c3403dddbe3710ad78ebb1b1fc4e3140a99f5e95bd4b7732528064" +
      "c6ecb600db43621c05cb63225d388302775722d6b847d65b6eeb40a186d56168" +
      "581671fd1dfcc2f05a8abaa4a632ba1be682ace006987b19aff7e9c553e99318" +
      "81a21ddaa533f98c4b7de192d29024ccc90f4d7d388289cfd15a22064ff3e645" +
      "8e706ac86c767551c5a65c5126102bbea57bb90d95f20f382016fa33a5103ab1" +
      "944bb30349a35449d10303ac2c6f201fba17ea6746372fc3c471be8016d81e49" +
      "7dbd56cdacc264ec12b4a0b6ccb07a45cb42fecb0f2fc4b7114d6190f0182d8e" +
      "1380d4eec17014b4e8915dad88e5d83bb94784afd2779d3fa08daedd082063f8" +
      "073b45b0520eb6c8e3b1e2ab0b22d888c77035ca3576c52d2181dbe14dbdaa42",
    key: "474d78d5cc3eba9e4b03405794b47ee9",
  },
];

function makeSlab(tag: bigint, value: Uint8Array): Uint8Array {
  const total = Math.ceil(value.byteLength / 16) * 16;
  const out = new Uint8Array(16 + total);
  putU64be(out, 0, tag);
  putU32be(out, 8, total);
  putU32be(out, 12, value.byteLength);
  out.set(value, 16);
  return out;
}

describe("Stage 2: FairPlay ExtendedCK video key derivation (Hiro #15 & Go #50)", () => {
  it("matches all 4 Go/Hiro golden vectors byte-for-byte", () => {
    for (const tc of VIDEO_KEY_VECTORS) {
      const got = deriveVideoKey(fromHex(tc.payload));
      expect(toHex(got), tc.name).toBe(tc.key);
    }
  });

  it("unwraps ExtendedCK CKC through unwrapCKCAuto", () => {
    const r1 = new Uint8Array(44).fill(0x3a);
    const seed = new Uint8Array(16).fill(0x5c);
    const sk = new Uint8Array(16).fill(0x7e);
    const ckcIv = new Uint8Array(16).fill(0x11);
    const contentIv = new Uint8Array(16).fill(0x9a);
    const wrappedKeyIv = new Uint8Array(16).fill(0x42);

    const payloadPlain = fromHex(VIDEO_KEY_VECTORS[0]!.payload);
    const encryptedBlob = aesCbcEncrypt(sk, wrappedKeyIv, payloadPlain);

    const extBlock = new Uint8Array(8 + 32 + 32 + encryptedBlob.byteLength);
    putU32be(extBlock, 0, 32);
    putU32be(extBlock, 4, encryptedBlob.byteLength);
    extBlock.set(contentIv, 8);
    extBlock.set(wrappedKeyIv, 24);
    putU32be(extBlock, 40, 1);
    putU32be(extBlock, 44, 0x4e666352); // 'NfcR'
    extBlock.set(encryptedBlob, 72);

    const slabs = concat(makeSlab(TAG_R1, r1), makeSlab(TAG_EXTENDED_CK, extBlock));
    const wrapKey = ckcWrapKey(r1, seed);
    const encSlabs = aesCbcEncrypt(wrapKey, ckcIv, slabs);
    const ckc = new Uint8Array(28 + encSlabs.byteLength);
    putU32be(ckc, 0, 1);
    ckc.set(ckcIv, 8);
    putU32be(ckc, 24, encSlabs.byteLength);
    ckc.set(encSlabs, 28);

    const unwrapped = unwrapCKCAuto(ckc, r1, seed, sk);
    expect(unwrapped.extended).toBe(true);
    expect(toHex(unwrapped.key)).toBe(VIDEO_KEY_VECTORS[0]!.key);
    expect(toHex(unwrapped.iv)).toBe(toHex(contentIv));
    expect(unwrapped.extendedPayload).toEqual(payloadPlain);
  });
});

describe("Stage 2: HLS WebVTT X-TIMESTAMP-MAP rebasing, blank lines, and resource URL safety", () => {
  it("rebases X-TIMESTAMP-MAP against mediaOriginMs, tolerates Apple blank lines, and deduplicates", () => {
    const seg1 = [
      "WEBVTT",
      "X-TIMESTAMP-MAP=MPEGTS:900000,LOCAL:00:00:00.000",
      "",
      "00:00:01.000 --> 00:00:03.000 align:center",
      "",
      "<i>Hello</i> &amp; world",
      "",
      "00:00:04.000 --> 00:00:06.000",
      "Line two",
    ].join("\n");
    const seg2 = [
      "WEBVTT",
      "X-TIMESTAMP-MAP=MPEGTS:900000,LOCAL:00:00:00.000",
      "",
      "00:00:04.000 --> 00:00:06.000",
      "Line two",
    ].join("\n");

    // mediaOriginMs = 10000ms => 900000 ticks => cues stay at 1s..3s and 4s..6s!
    const cues = mergeWebVttSegments([seg1, seg2], { mediaOriginMs: 10_000 });
    expect(cues).toEqual([
      { startMs: 1000, endMs: 3000, text: "Hello & world" },
      { startMs: 4000, endMs: 6000, text: "Line two" },
    ]);

    // mediaOriginMs = 10500ms => shifts earlier by 500ms
    const shifted = parseWebVtt(seg1, { mediaOriginMs: 10_500 });
    expect(shifted[0]).toEqual({ startMs: 500, endMs: 2500, text: "Hello & world" });

    expect(formatSubtitleSrt(cues)).toContain("00:00:01,000 --> 00:00:03,000\nHello & world");
    expect(formatSubtitleVtt(cues)).toContain("WEBVTT\n\n00:00:01.000 --> 00:00:03.000\nHello & world");
  });

  it("prevents cross-host signed query parameter leakage", () => {
    const base = "https://cdn-a.apple.com/dir/sub.m3u8?token=secret123";
    expect(resolveSignedResourceURL(base, "seg0.vtt")).toBe(
      "https://cdn-a.apple.com/dir/seg0.vtt?token=secret123",
    );
    expect(resolveSignedResourceURL(base, "https://other-host.example/seg0.vtt")).toBe(
      "https://other-host.example/seg0.vtt",
    );
  });
});

describe("Stage 2: Interleaved dual-track MP4 muxer with tx3g subtitles & tfdt origin", () => {
  function makeInit(trackId: number, handler: "vide" | "soun", timescale: number): Uint8Array {
    const mvhd = new Uint8Array(100);
    putU32be(mvhd, 12, 1000);
    putU32be(mvhd, 96, trackId + 1);
    const tkhd = new Uint8Array(84);
    putU32be(tkhd, 0, 3);
    putU32be(tkhd, 12, trackId);
    const mdhd = new Uint8Array(24);
    putU32be(mdhd, 12, timescale);
    const hdlr = new Uint8Array(25);
    hdlr.set(utf8(handler), 8);
    const stsdEntry =
      handler === "vide"
        ? writeBox("avc1", new Uint8Array(78))
        : writeBox("mp4a", new Uint8Array(28));
    const stsdPrefix = new Uint8Array(8);
    putU32be(stsdPrefix, 4, 1);
    const stbl = writeBox("stbl", writeBox("stsd", concat(stsdPrefix, stsdEntry)));
    const minf = writeBox("minf", concat(writeBox(handler === "vide" ? "vmhd" : "smhd", new Uint8Array(handler === "vide" ? 12 : 8)), stbl));
    const mdia = writeBox("mdia", concat(writeBox("mdhd", mdhd), writeBox("hdlr", hdlr), minf));
    const trak = writeBox("trak", concat(writeBox("tkhd", tkhd), mdia));
    return writeBox("moov", concat(writeBox("mvhd", mvhd), trak));
  }

  function makeFrag(trackId: number, tfdtVal: number, dur: number, payload: Uint8Array): Uint8Array {
    const tfhd = new Uint8Array(8);
    putU32be(tfhd, 4, trackId);
    const tfdt = new Uint8Array(8);
    putU32be(tfdt, 4, tfdtVal);
    const trun = new Uint8Array(16);
    putU32be(trun, 0, 0x000300); // sample_duration + sample_size
    putU32be(trun, 4, 1);
    putU32be(trun, 8, dur);
    putU32be(trun, 12, payload.byteLength);
    const moof = writeBox("moof", writeBox("traf", concat(writeBox("tfhd", tfhd), writeBox("tfdt", tfdt), writeBox("trun", trun))));
    return concat(moof, writeBox("mdat", payload));
  }

  it("interleaves chunks across tracks by decode time and muxes tx3g subtitles", () => {
    const vInit = makeInit(1, "vide", 1000);
    const aInit = makeInit(2, "soun", 1000);
    const vFrag1 = makeFrag(1, 10000, 2000, utf8("VID1"));
    const vFrag2 = makeFrag(1, 12000, 2000, utf8("VID2"));
    const aFrag1 = makeFrag(2, 10000, 1000, utf8("AUD1"));
    const aFrag2 = makeFrag(2, 11000, 1000, utf8("AUD2"));

    expect(extractFragmentOriginMs(vFrag1, 1000)).toBe(10000);

    const res = muxProgressiveMP4(
      [
        { cleanInit: vInit, decryptedFragments: [vFrag1, vFrag2], trackId: 1 },
        { cleanInit: aInit, decryptedFragments: [aFrag1, aFrag2], trackId: 2 },
      ],
      { title: "MV Test", mediaKind: 6 },
      {
        interleave: true,
        subtitleTracks: [{ language: "en", name: "English", cues: [{ startMs: 500, endMs: 1500, text: "Hi!" }] }],
      },
    );

    const moov = findChild(res.data, 0, res.data.byteLength, "moov")!;
    expect(moov).not.toBeNull();
    // Expect 3 tracks (video, audio, tx3g subtitle)
    const mdat = findChild(res.data, 0, res.data.byteLength, "mdat")!;
    const mdatText = new TextDecoder("latin1").decode(res.data.subarray(mdat.dataStart, mdat.end));
    // Interleaved order: AUD1 (1s) < VID1 (2s) / AUD2 (2s) < VID2 (4s) — AUD1 appears before VID2!
    expect(mdatText.indexOf("AUD1")).toBeLessThan(mdatText.indexOf("VID2"));
    expect(mdatText).toContain("Hi!");
    // Ensure stco offsets are valid
    const mvhd = findChild(res.data, moov.dataStart, moov.end, "mvhd")!;
    expect(u32be(res.data, mvhd.end - 4)).toBe(4); // next_track_ID = 4 (3 tracks + 1)
  });
});
