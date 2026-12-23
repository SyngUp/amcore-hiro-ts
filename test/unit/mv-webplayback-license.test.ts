import { describe, expect, it } from "vitest";
import {
  AmpApiClient,
  KEY_SYSTEM_PLAYREADY,
  KEY_SYSTEM_WIDEVINE,
  PlaybackApiError,
} from "../../src/ampapi/client.js";
import { aesCbcEncrypt, aesEcbEncrypt, sha1 } from "../../src/crypto/index.js";
import {
  TAG_EXTENDED_CK,
  TAG_R1,
  deriveVideoKey,
  parseCkcMessage,
  unwrapCkcAny,
  unwrapCkcVideo,
} from "../../src/fairplay/index.js";
import type { HttpClient, HttpRequest, HttpResponse } from "../../src/net/http.js";
import { concat, fromHex, putU32be, toB64, toHex, utf8 } from "../../src/util/bytes.js";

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

function buildSlab(tag: bigint, value: Uint8Array): Uint8Array {
  const total = Math.ceil(value.length / 16) * 16;
  const out = new Uint8Array(16 + total);
  putU32be(out, 0, Number((tag >> 32n) & 0xffffffffn));
  putU32be(out, 4, Number(tag & 0xffffffffn));
  putU32be(out, 8, total);
  putU32be(out, 12, value.length);
  out.set(value, 16);
  return out;
}

describe("FairPlay ExtendedCK video key derivation", () => {
  for (const vec of VIDEO_KEY_VECTORS) {
    it(`derives exact AES-128 key for vector ${vec.name}`, () => {
      const got = deriveVideoKey(fromHex(vec.payload));
      expect(toHex(got)).toBe(vec.key);
    });
  }

  it("rejects short or singular ExtendedCK payloads", () => {
    expect(() => deriveVideoKey(utf8("short"))).toThrow(/448/);
    expect(() => deriveVideoKey(new Uint8Array(448))).toThrow(/singular/);
  });

  it("unwraps a synthetic ExtendedCK CKC end-to-end via unwrapCkcVideo and unwrapCkcAny", () => {
    const vec = VIDEO_KEY_VECTORS[0]!;
    const payload = fromHex(vec.payload);
    const r1 = fromHex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabb");
    const antiReplaySeed = fromHex("102030405060708090a0b0c0d0e0f001");
    const sk = fromHex("cafebabedeadbeef0123456789abcdef");
    const contentIv = fromHex("0102030405060708090a0b0c0d0e0f10");
    const wrappedKey = fromHex("fedcba98765432100123456789abcdef");
    const extendedBlob = aesCbcEncrypt(sk, wrappedKey, payload);

    const extVal = new Uint8Array(8 + 32 + 32 + extendedBlob.length);
    putU32be(extVal, 0, 32);
    putU32be(extVal, 4, extendedBlob.length);
    extVal.set(contentIv, 8);
    extVal.set(wrappedKey, 24);
    extVal.set(extendedBlob, 72);

    const plainSlabs = concat(buildSlab(TAG_R1, r1), buildSlab(TAG_EXTENDED_CK, extVal));
    const ckcIv = fromHex("a1a2a3a4a5a6a7a8a9aaabacadaeafb0");
    const wrapKey = aesEcbEncrypt(sha1(r1).slice(0, 16), antiReplaySeed);
    const encSlabs = aesCbcEncrypt(wrapKey, ckcIv, plainSlabs);

    const rawCkc = new Uint8Array(28 + encSlabs.length);
    putU32be(rawCkc, 0, 1);
    putU32be(rawCkc, 4, 0);
    rawCkc.set(ckcIv, 8);
    putU32be(rawCkc, 24, encSlabs.length);
    rawCkc.set(encSlabs, 28);

    const parsed = parseCkcMessage(rawCkc);
    const videoRes = unwrapCkcVideo(parsed, r1, antiReplaySeed, sk);
    expect(toHex(videoRes.key.key)).toBe(vec.key);
    expect(toHex(videoRes.key.iv)).toBe(toHex(contentIv));

    const anyRes = unwrapCkcAny(rawCkc, r1, antiReplaySeed, sk);
    expect(anyRes.extended).toBe(true);
    expect(toHex(anyRes.key)).toBe(vec.key);
    expect(toHex(anyRes.iv)).toBe(toHex(contentIv));
  });
});

describe("AmpApiClient webPlayback & acquireWebPlaybackLicense", () => {
  function makeJsonResp(req: HttpRequest, doc: unknown, status = 200): HttpResponse {
    return {
      status,
      url: req.url,
      via: "direct",
      headers: new Map([["content-type", ["application/json"]]]),
      body: utf8(JSON.stringify(doc)),
    };
  }

  function makeMockHttp(handler: (req: HttpRequest) => HttpResponse): HttpClient {
    return {
      async do(req: HttpRequest): Promise<HttpResponse> {
        return handler(req);
      },
    };
  }

  it("resolves MV hls-playlist-url with keyServerUrl and keyCertUrl", async () => {
    const seen: HttpRequest[] = [];
    const amp = new AmpApiClient({
      http: makeMockHttp((req) => {
        seen.push(req);
        return makeJsonResp(req, {
          songList: [
            {
              "hls-playlist-url": "https://mvod.itunes.apple.com/mv/master.m3u8",
              "hls-key-server-url": "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/acquireWebPlaybackLicense",
              "hls-key-cert-url": "https://s.mzstatic.com/mv-cert.der",
            },
          ],
        });
      }),
      developerTokenProvider: async () => ({ token: "dev-jwt" }),
    });

    const res = await amp.getWebPlayback("mut-123", "1440857781");
    expect(res).toEqual({
      adamId: "1440857781",
      m3u8: "https://mvod.itunes.apple.com/mv/master.m3u8",
      hlsPlaylistUrl: "https://mvod.itunes.apple.com/mv/master.m3u8",
      keyServerUrl: "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/acquireWebPlaybackLicense",
      keyCertUrl: "https://s.mzstatic.com/mv-cert.der",
    });
    expect(seen[0]?.headers?.["X-Apple-Music-User-Token"]).toBe("mut-123");
  });

  it("falls back to 28:ctrp256 when hls-playlist-url is absent", async () => {
    const amp = new AmpApiClient({
      http: makeMockHttp((req) =>
        makeJsonResp(req, {
          songList: [
            {
              assets: [
                { flavor: "30:cbcp256", URL: "https://aod.itunes.apple.com/cbcp.m3u8" },
                { flavor: "28:ctrp256", URL: "https://aod.itunes.apple.com/ctrp.m3u8" },
              ],
            },
          ],
        }),
      ),
      developerTokenProvider: async () => ({ token: "dev-jwt" }),
    });

    const res = await amp.getWebPlayback("mut-123", "12345");
    expect(res.m3u8).toBe("https://aod.itunes.apple.com/ctrp.m3u8");
    expect(res.keyServerUrl).toBeUndefined();
  });

  it("exchanges PlayReady and Widevine challenges and classifies 2002 / 3076 rejections", async () => {
    let mode: "ok" | "2002" | "3076" = "ok";
    const bodies: unknown[] = [];
    const amp = new AmpApiClient({
      http: makeMockHttp((req) => {
        const rawBody =
          typeof req.body === "string"
            ? req.body
            : req.body
              ? new TextDecoder().decode(req.body)
              : "{}";
        bodies.push(JSON.parse(rawBody));
        if (mode === "2002") {
          return makeJsonResp(req, { status: 2002, customerMessage: "Session ended" });
        }
        if (mode === "3076") {
          return makeJsonResp(req, { failureType: "3076", customerMessage: "Region unavailable" });
        }
        return makeJsonResp(req, { status: 0, license: toB64(utf8("LIC-PAYLOAD")), "renew-after": 3600 });
      }),
      developerTokenProvider: async () => ({ token: "dev-jwt" }),
    });

    const ok = await amp.acquireWebPlaybackLicense("mut-123", {
      adamId: "1440857781",
      keySystem: KEY_SYSTEM_PLAYREADY,
      keyUri: "data:text/plain;base64,AAAA",
      challenge: utf8("CHAL"),
    });
    expect(ok.licenseBase64).toBe(toB64(utf8("LIC-PAYLOAD")));
    expect(ok.renewAfter).toBe(3600);
    expect(bodies[0]).toMatchObject({
      adamId: "1440857781",
      "key-system": KEY_SYSTEM_PLAYREADY,
      uri: "data:text/plain;base64,AAAA",
      isLibrary: false,
      "user-initiated": true,
    });

    mode = "2002";
    await expect(
      amp.acquireWebPlaybackLicense("mut-123", {
        adamId: "1440857781",
        keySystem: KEY_SYSTEM_WIDEVINE,
        keyUri: "data:text/plain;base64,BBBB",
        challenge: toB64(utf8("CHAL")),
      }),
    ).rejects.toThrow(PlaybackApiError);

    mode = "3076";
    await expect(
      amp.acquireWebPlaybackLicense("mut-123", {
        adamId: "1440857781",
        keySystem: KEY_SYSTEM_WIDEVINE,
        keyUri: "data:text/plain;base64,BBBB",
        challenge: toB64(utf8("CHAL")),
      }),
    ).rejects.toMatchObject({ code: "regionUnavailable" });
  });
});
