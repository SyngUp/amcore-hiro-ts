import { describe, expect, it, vi } from "vitest";
import {
  AMD_ACTION_HEADER,
  AMD_DATA_HEADER,
  AuthoritativeClock,
  StoreAuthClient,
  XP_REGISTER_URL,
  classifySessionFailure,
  deviceProfileUserAgent,
  evaluateSubscriptionStatus,
  formatDispatchFailure,
  isAmdClockRetryable,
  isClockAuthoritativeResponse,
  openSAPSession,
  provisionStore,
  provisionStoreFromChallenge,
  StoreProvisioningSession,
  serviceErrorHint,
  storefrontRegion,
} from "../../src/account/index.js";
import {
  ANDROID_DEVICE_MODELS,
  androidClientInfo,
  androidUserAgent,
  buildIdentity,
  identityFromUsername,
  normalizeAndroidUserAgent,
} from "../../src/fairplay/identity.js";
import { sha256 } from "../../src/crypto/sha256.js";
import { toHex } from "../../src/util/bytes.js";
import {
  AmpApiClient,
  ArtworkCache,
  formatArtworkUrl,
  parseAppleMusicUrl,
  parseBatchManifest,
  resolveStorefrontLanguage,
  storefrontCountryCode,
  storefrontLanguage,
} from "../../src/ampapi/index.js";
import { Client } from "../../src/client.js";
import { aesCbcEncrypt } from "../../src/crypto/aes.js";
import {
  Downloader,
  renderM3u8Playlist,
  validatePathTemplate,
} from "../../src/downloader/index.js";
import { Tag, buildTLLVStream } from "../../src/fairplay/primitives.js";
import {
  CodecNotFoundError,
  isAudioGroupQuality,
  parseAlacAudioGroup,
  parseAudioMaster,
  parseDualTrackMaster,
  selectAudioRenditionForVideo,
  selectAudioVariant,
  selectVideoVariant,
  validateAudioGroupName,
  validateQualityPriority,
} from "../../src/hls/index.js";
import { lyricsSidecarName, renderLyrics } from "../../src/lyrics/index.js";
import { sampleEntryChildStart } from "../../src/mp4/box.js";
import { Manager } from "../../src/manager.js";
import {
  StreamingMp4Parser,
  buildIlstBox,
  computeResumeOffset,
  decryptSubsamples,
  eachBox,
  findChild,
  inspectAlacPacket,
  isAlacCleanTerminator,
  isAlacDamagedEscape,
  isAlacInvisibleDamagedEscape,
  muxDualTrackFmp4,
  muxProgressiveM4A,
  muxProgressiveMP4,
  parseTencEntries,
  parseTopLevelBoxes,
  repairAlacPacketsInPlace,
  transformInitSegment,
  writeBox,
  type AlacParams,
} from "../../src/mp4/index.js";
import {
  StreamIdleTimeoutError,
  StreamRangeError,
  streamBytesFromOffset,
  streamWithIdleTimeout,
  withConservativeRetry,
  type HttpClient,
  type HttpRequest,
  type HttpResponse,
  type StreamingHttpClient,
} from "../../src/net/http.js";
import {
  buildRadioLicensePayload,
  classifyStation,
  extractRadioLicenseCkc,
  isAllowedRadioCertUrl,
  isAllowedRadioKeyServer,
  isGeoblockedRadioUrl,
  radioLicenseFormat,
  radioStationToTags,
  type RadioStationInfo,
} from "../../src/radio.js";
import type { DeviceProfileFile, StoreSessionFile } from "../../src/store/types.js";
import { concat, fromHex, putU16be, putU32be, putU64be, toB64, u32be, u64be, utf8 } from "../../src/util/bytes.js";
import { plistEncode } from "../../src/util/plist.js";

function makeResp(
  status: number,
  body: Uint8Array | string,
  headersObj: Record<string, string | string[]> = {},
  url = "https://play.itunes.apple.com/test",
): HttpResponse {
  const headers = new Map<string, string[]>();
  for (const [k, v] of Object.entries(headersObj)) {
    headers.set(k.toLowerCase(), Array.isArray(v) ? v : [v]);
  }
  return {
    status,
    url,
    headers,
    body: typeof body === "string" ? utf8(body) : body,
    via: "custom",
  };
}

function makeFakeDevice(): DeviceProfileFile {
  return {
    android_id: "0123456789abcdef",
    device_id: "00000000-0000-4000-8000-000000000001",
    store_guid: "0123456789AB",
    guid: "00112233445566778899aabbccddeeff0011.22334455.66778899.aabbccdd.eeff0011.22334455",
    storefront: "143462-1,31",
    state: {
      profile: 0x33,
      profile_data: "aa".repeat(60),
      secondary: "bb".repeat(272),
      encrypted_seed: "cc".repeat(32),
      extra_data: "00".repeat(8),
    },
  };
}

function makeFakeSession(): StoreSessionFile {
  return {
    dsid: "123456789",
    passwordToken: "tok-test-secret",
    storefront: "143462-1,31",
    guid: makeFakeDevice().guid,
    apiToken: "eyJhbGciOiJFUzI1NiJ9.eyJleHAiOjQxMDI0NDQ4MDB9.sig",
    apiTokenExpiresAt: 4102444800,
    mediaUserToken: "mut-test-secret",
    ampAcquiredAt: 1700000000,
  };
}

function writeBitsInto(buf: Uint8Array, bitPos: number, val: number, nBits: number): void {
  for (let i = nBits - 1; i >= 0; i--) {
    const p = bitPos + (nBits - 1 - i);
    const byteIdx = p >>> 3;
    const shift = 7 - (p & 7);
    const bit = (val >>> i) & 1;
    if (bit) buf[byteIdx] = buf[byteIdx]! | (1 << shift);
    else buf[byteIdx] = buf[byteIdx]! & ~(1 << shift);
  }
}

function buildAlacEscapePacket(
  left: number[],
  right: number[] | null,
  sampleBits: 16 | 24,
  frameLength = 4096,
): Uint8Array {
  const channels = right ? 2 : 1;
  const n = left.length;
  const hasSize = n !== frameLength;
  const hdrBits = hasSize ? 55 : 23;
  const bodyBits = n * channels * sampleBits;
  const totalBits = hdrBits + bodyBits + 3;
  const totalBytes = Math.ceil(totalBits / 8);
  const buf = new Uint8Array(totalBytes);
  let pos = 0;
  writeBitsInto(buf, pos, channels === 2 ? 1 : 0, 3);
  pos += 3;
  pos += 16; // tag/unused
  writeBitsInto(buf, pos, hasSize ? 1 : 0, 1);
  pos += 1;
  pos += 2; // extraBytes = 0
  writeBitsInto(buf, pos, 1, 1); // notCompressed = 1
  pos += 1;
  if (hasSize) {
    writeBitsInto(buf, pos, n >>> 0, 32);
    pos += 32;
  }
  const mask = ((1 << sampleBits) - 1) >>> 0;
  for (let i = 0; i < n; i++) {
    writeBitsInto(buf, pos, (left[i]! >>> 0) & mask, sampleBits);
    pos += sampleBits;
    if (right) {
      writeBitsInto(buf, pos, (right[i]! >>> 0) & mask, sampleBits);
      pos += sampleBits;
    }
  }
  writeBitsInto(buf, pos, 0b111, 3); // TYPE_END
  return buf;
}

function buildMinimalInit(opts: {
  trackId?: number;
  handler?: "soun" | "vide";
  timescale?: number;
  sampleEntryType?: string;
  frmaCodec?: string;
  cryptSkip?: number;
  ivSize?: number;
  constantIv?: Uint8Array;
}): Uint8Array {
  const trackId = opts.trackId ?? 1;
  const handler = opts.handler ?? "soun";
  const timescale = opts.timescale ?? (handler === "vide" ? 90000 : 44100);
  const entryType = opts.sampleEntryType ?? (handler === "vide" ? "avc1" : "mp4a");

  const ftyp = writeBox("ftyp", concat(utf8("isom"), new Uint8Array([0, 0, 2, 0]), utf8("isom"), utf8("mp41")));
  const mvhdBody = new Uint8Array(100);
  putU32be(mvhdBody, 12, 1000);
  putU32be(mvhdBody, 96, trackId + 1);
  const mvhd = writeBox("mvhd", mvhdBody);

  const tkhdBody = new Uint8Array(84);
  tkhdBody[3] = 3;
  putU32be(tkhdBody, 12, trackId);
  const tkhd = writeBox("tkhd", tkhdBody);

  const mdhdBody = new Uint8Array(24);
  putU32be(mdhdBody, 12, timescale);
  const mdhd = writeBox("mdhd", mdhdBody);

  const hdlrBody = new Uint8Array(25);
  hdlrBody.set(utf8(handler), 8);
  const hdlr = writeBox("hdlr", hdlrBody);

  const fixedHeaderLen = handler === "vide" ? 78 : 28;
  const entryFixed = new Uint8Array(fixedHeaderLen);
  const entryChildren: Uint8Array[] = [];
  if (opts.frmaCodec) {
    const frma = writeBox("frma", utf8(opts.frmaCodec));
    const tencPayload = new Uint8Array(24 + (opts.constantIv ? 1 + opts.constantIv.byteLength : 0));
    tencPayload[0] = 1; // version 1
    tencPayload[5] = opts.cryptSkip ?? 0;
    tencPayload[6] = 1; // isProtected
    tencPayload[7] = opts.ivSize ?? 0;
    if (opts.constantIv) {
      tencPayload[24] = opts.constantIv.byteLength;
      tencPayload.set(opts.constantIv, 25);
    }
    const schi = writeBox("schi", writeBox("tenc", tencPayload));
    entryChildren.push(writeBox("sinf", concat(frma, schi)));
  }
  const sampleEntry = writeBox(entryType, concat(entryFixed, ...entryChildren));
  const stsdHeader = new Uint8Array(8);
  putU32be(stsdHeader, 4, 1);
  const stsd = writeBox("stsd", concat(stsdHeader, sampleEntry));
  const emptyFull = new Uint8Array(8);
  const stbl = writeBox(
    "stbl",
    concat(
      stsd,
      writeBox("stts", emptyFull),
      writeBox("stsc", emptyFull),
      writeBox("stsz", new Uint8Array(12)),
      writeBox("stco", emptyFull),
    ),
  );
  const dinf = writeBox(
    "dinf",
    writeBox("dref", concat(new Uint8Array([0, 0, 0, 0, 0, 0, 0, 1]), writeBox("url ", new Uint8Array([0, 0, 0, 1])))),
  );
  const mediaHdr = writeBox(handler === "vide" ? "vmhd" : "smhd", new Uint8Array(handler === "vide" ? 12 : 8));
  const minf = writeBox("minf", concat(mediaHdr, dinf, stbl));
  const mdia = writeBox("mdia", concat(mdhd, hdlr, minf));
  const trak = writeBox("trak", concat(tkhd, mdia));

  const trexBody = new Uint8Array(24);
  putU32be(trexBody, 4, trackId);
  putU32be(trexBody, 8, 1);
  putU32be(trexBody, 12, handler === "vide" ? 3000 : 1024);
  const mvex = writeBox("mvex", writeBox("trex", trexBody));
  const moov = writeBox("moov", concat(mvhd, trak, mvex));
  return concat(ftyp, moov);
}

function buildMinimalFragment(opts: {
  trackId?: number;
  tfdt?: bigint;
  samples: Uint8Array[];
  sampleDuration?: number;
  sampleFlags?: number[];
}): Uint8Array {
  const trackId = opts.trackId ?? 1;
  const dur = opts.sampleDuration ?? 1024;
  const tfhdBody = new Uint8Array(8);
  putU32be(tfhdBody, 4, trackId);
  const tfhd = writeBox("tfhd", tfhdBody);

  const tfdtBody = new Uint8Array(12);
  tfdtBody[0] = 1;
  putU64be(tfdtBody, 4, opts.tfdt ?? 0n);
  const tfdt = writeBox("tfdt", tfdtBody);

  const hasFlags = Boolean(opts.sampleFlags && opts.sampleFlags.length === opts.samples.length);
  const trunFlags = 0x000001 | 0x000100 | 0x000200 | (hasFlags ? 0x000400 : 0);
  const entryStride = hasFlags ? 12 : 8;
  const trunBody = new Uint8Array(12 + opts.samples.length * entryStride);
  putU32be(trunBody, 0, trunFlags);
  putU32be(trunBody, 4, opts.samples.length);
  for (let i = 0; i < opts.samples.length; i++) {
    const off = 12 + i * entryStride;
    putU32be(trunBody, off, dur);
    putU32be(trunBody, off + 4, opts.samples[i]!.byteLength);
    if (hasFlags) putU32be(trunBody, off + 8, opts.sampleFlags![i]!);
  }
  const mfhd = writeBox("mfhd", new Uint8Array(8));
  const trunPlaceholder = writeBox("trun", trunBody);
  const trafPlaceholder = writeBox("traf", concat(tfhd, tfdt, trunPlaceholder));
  const moofSize = 8 + mfhd.byteLength + trafPlaceholder.byteLength;
  // data_offset points to mdat payload = moofSize + 8
  putU32be(trunBody, 8, moofSize + 8);
  const trun = writeBox("trun", trunBody);
  const traf = writeBox("traf", concat(tfhd, tfdt, trun));
  const moof = writeBox("moof", concat(mfhd, traf));
  const mdat = writeBox("mdat", concat(...opts.samples));
  return concat(moof, mdat);
}

describe("Hiro feature alignment", () => {
  describe("net: Range resume, idle-timeout watchdog, conservative retries", () => {
    it("aborts stalled streams with StreamIdleTimeoutError", async () => {
      const stalled = new ReadableStream<Uint8Array>({
        start() {
          // intentionally never enqueues
        },
      });
      const guarded = streamWithIdleTimeout(stalled, 40);
      const reader = guarded.getReader();
      await expect(reader.read()).rejects.toBeInstanceOf(StreamIdleTimeoutError);
    });

    it("enforces Range 206 on non-zero resume offset and handles 416 cleanly", async () => {
      const seenRanges: string[] = [];
      const mockStreamClient: StreamingHttpClient = {
        async do() {
          throw new Error("unexpected do()");
        },
        async stream(req) {
          seenRanges.push(req.headers?.["Range"] ?? "");
          if (req.url.includes("ignore-range")) {
            return {
              status: 200,
              url: req.url,
              headers: new Map(),
              body: new ReadableStream({
                start(c) {
                  c.enqueue(utf8("full"));
                  c.close();
                },
              }),
              via: "custom",
            };
          }
          if (req.url.includes("eof")) {
            return {
              status: 416,
              url: req.url,
              headers: new Map(),
              body: new ReadableStream({ start(c) { c.close(); } }),
              via: "custom",
            };
          }
          return {
            status: 206,
            url: req.url,
            headers: new Map(),
            body: new ReadableStream({
              start(c) {
                c.enqueue(utf8("tail"));
                c.close();
              },
            }),
            via: "custom",
          };
        },
      };

      const chunks: Uint8Array[] = [];
      for await (const c of streamBytesFromOffset({ client: mockStreamClient, url: "https://cdn.example/ok", start: 100 })) {
        chunks.push(c);
      }
      expect(seenRanges[0]).toBe("bytes=100-");
      expect(concat(...chunks)).toEqual(utf8("tail"));

      const eofChunks: Uint8Array[] = [];
      for await (const c of streamBytesFromOffset({ client: mockStreamClient, url: "https://cdn.example/eof", start: 100 })) {
        eofChunks.push(c);
      }
      expect(eofChunks).toHaveLength(0);

      await expect(async () => {
        for await (const _ of streamBytesFromOffset({ client: mockStreamClient, url: "https://cdn.example/ignore-range", start: 100 })) {
          // should throw
        }
      }).rejects.toBeInstanceOf(StreamRangeError);
    });

    it("retries transient errors and stops immediately on non-retryable errors", async () => {
      let tries = 0;
      const val = await withConservativeRetry(
        async () => {
          tries++;
          if (tries < 3) throw new StreamIdleTimeoutError(10);
          return "ok";
        },
        { retries: 3, baseDelayMs: 10 },
      );
      expect(val).toBe("ok");
      expect(tries).toBe(3);

      let nonRetryTries = 0;
      await expect(
        withConservativeRetry(
          async () => {
            nonRetryTries++;
            throw new StreamRangeError(10, 200);
          },
          { retries: 3, baseDelayMs: 10 },
        ),
      ).rejects.toBeInstanceOf(StreamRangeError);
      expect(nonRetryTries).toBe(1);
    });
  });

  describe("account: authoritative clock, login hardening, subscription status & AMD retry", () => {
    it("isolates authoritative Store/Auth clock from stale CDN responses", () => {
      const clock = new AuthoritativeClock();
      const baseMs = Date.parse("2026-12-09T12:00:00Z");

      // Non-authoritative CDN host must be rejected.
      const cdnHeaders = new Map([["date", ["Wed, 09 Dec 2026 11:00:00 GMT"]]]);
      expect(isClockAuthoritativeResponse("https://aod-ssl.itunes.apple.com/seg.m4s", cdnHeaders)).toBe(false);
      expect(clock.updateFromResponse("https://aod-ssl.itunes.apple.com/seg.m4s", cdnHeaders, baseMs)).toBe(false);

      // Cached Store response (Age > 0 or X-Cache: HIT) must be rejected.
      const cachedHeaders = new Map([
        ["date", ["Wed, 09 Dec 2026 11:00:00 GMT"]],
        ["age", ["42"]],
      ]);
      expect(clock.updateFromResponse("https://play.itunes.apple.com/test", cachedHeaders, baseMs)).toBe(false);
      const hitHeaders = new Map([
        ["date", ["Wed, 09 Dec 2026 11:00:00 GMT"]],
        ["x-cache", ["TCP_HIT from akamai"]],
      ]);
      expect(clock.updateFromResponse("https://play.itunes.apple.com/test", hitHeaders, baseMs)).toBe(false);

      // Fresh authoritative Store response updates offset cleanly (+120s).
      const authHeaders = new Map([
        ["date", ["Wed, 09 Dec 2026 12:02:00 GMT"]],
        ["x-cache", ["TCP_MISS"]],
      ]);
      expect(clock.updateFromResponse("https://p42-play.itunes.apple.com/test", authHeaders, baseMs)).toBe(true);
      expect(clock.offsetSeconds).toBe(120);
      expect(clock.nowSeconds(baseMs)).toBe(Math.floor(baseMs / 1000) + 120);
    });

    it("trusts live Enabled status and Family Sharing over stale expirationDate", () => {
      const nowMs = Date.parse("2026-12-09T12:00:00Z");
      const staleExp = Date.parse("2025-01-01T00:00:00Z");

      const enabledRes = evaluateSubscriptionStatus(
        { music: { status: "Enabled", expirationDate: staleExp } },
        nowMs,
        "getSubscriptionStatusSrv",
      );
      expect(enabledRes.active).toBe(true);
      expect(enabledRes.state).toBe("active");
      expect(enabledRes.expiresAtMs).toBeUndefined();

      const familyRes = evaluateSubscriptionStatus(
        {
          subscriptionStatus: {
            music: {
              status: "Enabled",
              reason: "Member",
              isFamilySubscription: true,
              isPurchaser: false,
              expirationDate: staleExp,
            },
          },
        },
        nowMs,
        "session",
      );
      expect(familyRes.active).toBe(true);
      expect(familyRes.state).toBe("active");
      expect(familyRes.isFamily).toBe(true);
      expect(familyRes.expiresAtMs).toBeUndefined();

      const expiredRes = evaluateSubscriptionStatus(
        { music: { status: "Enabled", expirationDate: staleExp } },
        nowMs,
        "session",
      );
      expect(expiredRes.active).toBe(false);
      expect(expiredRes.state).toBe("expired");
      expect(expiredRes.rawStatus).toBe("Enabled");

      const canceledRes = evaluateSubscriptionStatus(
        { music: { status: "Canceled" } },
        nowMs,
        "session",
      );
      expect(canceledRes.active).toBe(false);
      expect(canceledRes.state).toBe("inactive");
      expect(canceledRes.rawStatus).toBe("Canceled");
    });

    it("accepts direct native login without SetUserAndReset, merges body cookies, and surfaces dialog rejections", async () => {
      const device = makeFakeDevice();
      let mode: "direct-ok" | "dialog-reject" = "direct-ok";
      const http: HttpClient = {
        async do(req: HttpRequest): Promise<HttpResponse> {
          if (req.url.includes("bag.xml")) {
            return makeResp(
              200,
              plistEncode({
                urlBag: {
                  authenticateAccount: "https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate",
                  "sign-sap-setup-cert": "https://buy.itunes.apple.com/cert",
                  "sign-sap-setup": "https://buy.itunes.apple.com/sap",
                },
              }),
              {},
              req.url,
            );
          }
          if (req.url.includes("authenticate")) {
            if (mode === "direct-ok") {
              return makeResp(
                200,
                plistEncode({
                  "m-allowed": true,
                  dsPersonId: "99887766",
                  passwordToken: "pw-direct-tok",
                  cookies: {
                    myacinfo: { value: "body-cookie-val", domain: ".apple.com", path: "/" },
                  },
                  subscriptionStatus: { status: "Enabled" },
                }),
                { "x-set-apple-store-front": "143462-1,31" },
                req.url,
              );
            }
            return makeResp(
              200,
              plistEncode({
                "m-allowed": false,
                status: 2038,
                dialog: { kind: "terms", message: "Please accept updated iTunes terms." },
              }),
              {},
              req.url,
            );
          }
          throw new Error(`unexpected URL ${req.url}`);
        },
      };

      const auth = new StoreAuthClient(http, device);
      // Inject a mock ready SAP session so we test login response handling directly without live SAP handshake.
      (auth as unknown as { sap: { ready: () => boolean; base64Sign: () => string } }).sap = {
        ready: () => true,
        base64Sign: () => "c2ln",
      };

      const session = await auth.login("user@example.com", "secret");
      expect(session.dsid).toBe("99887766");
      expect(Array.isArray(session.cookies)).toBe(true);
      expect((session.cookies as Array<{ name: string; value: string }>).some((c) => c.name === "myacinfo" && c.value === "body-cookie-val")).toBe(true);
      expect(session.subscriptionStatus).toEqual({ status: "Enabled" });

      mode = "dialog-reject";
      await expect(auth.login("user@example.com", "secret")).rejects.toThrow(/failure unknown.*status 2038.*dialog terms.*updated iTunes terms/);

      // Restricted account flags and additional Hiro service error hints
      const restricted = evaluateSubscriptionStatus({ accountFlags: { isDisabledAccount: true } });
      expect(restricted.active).toBe(false);
      expect(restricted.state).toBe("restricted");
      expect(restricted.rawStatus).toBe("restricted");
      expect(serviceErrorHint("-29004")).toContain("invalid device state");
      expect(serviceErrorHint("5113")).toContain("FairPlay subscription keybag/sbsync refresh refused");
      expect(serviceErrorHint("3006")).toContain("account authorization refused");
      expect(serviceErrorHint("", "", "", "AMD-Action::SM")).toContain("system clock");
      expect(serviceErrorHint("", "", "", "AMD-Action::RP")).toContain("re-provision");
    });

    it("syncs authoritative clock across GSA/GSD and SP challenge provisioning and emits uint64-max store profile", async () => {
      // gsas.apple.com and gsd.apple.com are authoritative provisioning hosts.
      expect(isClockAuthoritativeResponse("https://gsas.apple.com/grandslam/lookup", new Map())).toBe(true);
      expect(isClockAuthoritativeResponse("https://gsd.apple.com/grandslam/MidService/startMachineProvisioning", new Map())).toBe(true);

      // 1. provisionStore updates X-Apple-I-Client-Time from authoritative bag.xml Date header.
      const provId = buildIdentity("4b83c5e60a33f2d6");
      let gsaClientTime = "";
      const gsaClock = new AuthoritativeClock();
      const gsaHttp: HttpClient = {
        async do(req: HttpRequest): Promise<HttpResponse> {
          if (req.url.includes("bag.xml")) {
            return makeResp(
              200,
              plistEncode({ urlBag: { "amd-finish-provisioning": "https://auth.itunes.apple.com/finish" } }),
              { date: "Fri, 01 Jan 2027 00:00:00 GMT" },
              req.url,
            );
          }
          gsaClientTime = req.headers?.["X-Apple-I-Client-Time"] ?? "";
          return makeResp(500, "", {}, req.url);
        },
      };
      await expect(provisionStore(gsaHttp, provId, "143462-1,29", undefined, { clock: gsaClock })).rejects.toThrow(/HTTP 500/);
      expect(gsaClientTime).toMatch(/^2027-01-01T00:00:0[0-5]Z$/);

      // 2. StoreProvisioningSession matches Hiro reference CPIM/PTM vector and emits uint64-max profile.
      const pattern = (len: number, seed: number, step: number) =>
        Uint8Array.from({ length: len }, (_, i) => (seed + i * step) & 0xff);
      const refSpim = fromHex(
        "00000004000000f03ea2f4301b83567fe95f547db9efbfbe3469df821bcb33a10f792796f813c50e3ad0da465d682a191f8d81ad5a3ee4fdbcf97073bcf887e9bec4bfd976fa01d015b02b4e41be97b059acfbf69e1bf6146215c7259170758868c3178777d0053fbcec8cbbe9ffef573c1d7254126ba4a5eace963902fe1e314ce8c160c0a89aa3ed88603bc04ee00758bff7795d878fb2df56203bf0c9f8fa852a473726695953c4abc7f4b22062087823c5cc3c4cb360032ae54125b6330a2c932da1118a5ce8e2eddb51e60e0ab1851bbfda47c6d035a9597de9cf18e8534fa41e574037ba32af251e870365ca54f7b26af45bb0415c44494e53585d62676c71767b80858a8f00000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8896f603cf15dcb7461b423f2c6070ac5a9838a16aabbcc",
      );
      const refCpim = fromHex(
        "00000004c0c3c6c9cccfd2d5d8dbdee1e4e7eaed00000090162556ff5d7674d8e1d9af045b4f86d7e39b37a9649bbd8508916f4f302781ce1de1c7fa08a3fbb74865dc8d2d7d564f2df374268f7e0c7d194d187d48028814c8d251b6cd677b1aa343e98a90ceff3f0bd689b4e0aa765006560bf33800ccc4c0dc2385007cd99652b43ecb751f561974a9212979e73bc7cdff9cbe7fd227d88f71c92d096c2aca191254e55c631f0d5a9a1d5fd14daed212464968a243857d24f2dc3cb4e493d194bf1d78f81c207600000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8",
      );
      const refPtm = fromHex(
        "00000004b1b6bbc0c5cacfd4d9dee3e8edf2f7fc000001400e447b6ed068030790ee636c7ce50a6784011c52726a6de417e022c4641259fb6fb844fd741c64e37817e5d259589e88ac7b0dd606da826f957e3d3a69329a639f1c7143504ed026d79525b30315498a893e228fb0ace2cba69f531ea2462f46b14d6a5b13e97aea77fe099ac2b51e160b51e62eb5ebcfb17f114589aa6df535f45e4a6fba1eaa580d4d530f08aa6a6ce2e1c110bdb6bed63ed24801b19090a7b576b91e1494459d781138ce233c50bf3d390bd8ff863995b715b1bd1ee4c8dfa89cfed6c4edbb093e36a316e250f00982f90eeff1e04f114a883c87c296d022521ac5deb7c8c318b97819b409a58c56fe95cd100cc5201ed622f13762405cfe4258a4dd3e3a88ebe9235379d37aae68c7b8a3673cccb73fa5a316ce38114a0da49864a2f37a282654229ce2682c845f3ae7e311976d792afda1263f291287afed9281d83ae7b4e259ef8b06e0265b542a2f7d2890a5743e50515253545556",
      );
      const entBody = pattern(84, 0x30, 0x05);
      const sess = new StoreProvisioningSession(
        refSpim,
        fromHex(
          "050c001a21282f363d4400525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7be",
        ),
        pattern(20, 0x61, 0x07),
        {
          sessionRandom: entBody.subarray(0, 32),
          firstNonce: entBody.subarray(32, 52),
          secondNonce: entBody.subarray(52, 72),
          padding: entBody.subarray(72, 84),
        },
        pattern(16, 0xc0, 0x03),
        1743703500,
      );
      expect(toHex(sess.request())).toBe(toHex(refCpim));
      const state = sess.finish(refPtm, pattern(16, 0xe1, 0x03));
      expect(state.profile).toBe("0xffffffffffffffff");

      // 3. provisionStoreFromChallenge uses shared AuthoritativeClock and storefront Accept-Language,
      // and updates clock from the finish endpoint Date header.
      const spClock = new AuthoritativeClock();
      spClock.offsetSeconds = 600;
      const nowSpy = vi.spyOn(spClock, "nowSeconds");
      let finishAcceptLanguage = "";
      const spHttp: HttpClient = {
        async do(req: HttpRequest): Promise<HttpResponse> {
          finishAcceptLanguage = req.headers?.["Accept-Language"] ?? "";
          return makeResp(
            500,
            "",
            { date: "Sat, 02 Jan 2027 12:00:00 GMT" },
            req.url,
          );
        },
      };
      await expect(
        provisionStoreFromChallenge(spHttp, provId, refSpim, {
          storefront: "143462-1,31",
          finishUrl: "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish",
          clock: spClock,
        }),
      ).rejects.toThrow(/HTTP 500/);
      expect(nowSpy).toHaveBeenCalled();
      expect(finishAcceptLanguage).toBe("ja-JP");
      const syncedNow = spClock.nowSeconds();
      expect(Math.abs(syncedNow - Math.floor(Date.parse("2027-01-02T12:00:00Z") / 1000))).toBeLessThanOrEqual(5);
    });

    it("guards GSA provisioning redirects and endpoint hosts across arbitrary HttpClients", async () => {
      const id = identityFromUsername("gsa-guard@example.com");

      // 1. Refuse GSA lookup redirect to non-GSA target
      const badRedirectHttp: HttpClient = {
        async do(req: HttpRequest): Promise<HttpResponse> {
          if (req.url.includes("bag.xml")) {
            return makeResp(
              200,
              plistEncode({ urlBag: { "amd-finish-provisioning": "https://buy.itunes.apple.com/finish" } }),
              {},
              req.url,
            );
          }
          return makeResp(302, "", { location: "https://example.com/hijack" }, req.url);
        },
      };
      await expect(provisionStore(badRedirectHttp, id)).rejects.toThrow(/refusing GSA redirect to non-GSA target/);

      // 2. Refuse non-Apple amd-finish-provisioning URL
      const badFinishHttp: HttpClient = {
        async do(req: HttpRequest): Promise<HttpResponse> {
          return makeResp(
            200,
            plistEncode({ urlBag: { "amd-finish-provisioning": "https://evil.example.com/finish" } }),
            {},
            req.url,
          );
        },
      };
      await expect(provisionStore(badFinishHttp, id)).rejects.toThrow(/unexpected amd-finish-provisioning URL/);

      // 3. Allow GSA-to-GSA HTTPS redirect (gsa.apple.com -> gsas.apple.com)
      const visited: string[] = [];
      const gsaToGsaHttp: HttpClient = {
        async do(req: HttpRequest): Promise<HttpResponse> {
          visited.push(req.url);
          if (req.url.includes("bag.xml")) {
            return makeResp(
              200,
              plistEncode({ urlBag: { "amd-finish-provisioning": "https://buy.itunes.apple.com/finish" } }),
              {},
              req.url,
            );
          }
          if (req.url.startsWith("https://gsa.apple.com/")) {
            return makeResp(302, "", { location: "https://gsas.apple.com/grandslam/lookup" }, req.url);
          }
          if (req.url.startsWith("https://gsas.apple.com/")) {
            return makeResp(500, "", {}, req.url);
          }
          throw new Error(`unexpected ${req.url}`);
        },
      };
      await expect(provisionStore(gsaToGsaHttp, id)).rejects.toThrow(/GSA lookup failed \(HTTP 500\)/);
      expect(visited).toContain("https://gsas.apple.com/grandslam/lookup");
    });

    it("sends Android UA, storefront locale/bag JSON query, xp register probe, first-boot SP bootstrap, and Android provisioning headers", async () => {
      // 1. StoreAuthClient bag JSON query, per-device UA, storefront Accept-Language, and first-boot AMD-Action::SP bootstrap
      const firstBootId = identityFromUsername("firstboot@example.com");
      const wantUA = androidUserAgent(firstBootId.androidId);
      const wantSpim = utf8("SPIM-CHALLENGE-347");
      let seenBagUrl = "";
      let seenBagUa = "";
      let authAttempt = 0;
      let firstHeaders: Record<string, string> = {};
      let secondHeaders: Record<string, string> = {};
      let capturedSpim: Uint8Array | null = null;

      const spHttp: HttpClient = {
        async do(req: HttpRequest): Promise<HttpResponse> {
          if (req.url.includes("bag.xml")) {
            seenBagUrl = req.url;
            seenBagUa = req.headers?.["User-Agent"] ?? "";
            return makeResp(
              200,
              JSON.stringify({
                urlBag: {
                  authenticateAccount: "https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate",
                  "amd-finish-provisioning": "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish",
                  storeFrontId: "143462",
                },
              }),
              {},
              req.url,
            );
          }
          authAttempt++;
          if (authAttempt === 1) {
            firstHeaders = { ...(req.headers ?? {}) };
            return makeResp(
              200,
              plistEncode({ "m-allowed": false, customerMessage: "AMD-Action::SP" }),
              { [AMD_DATA_HEADER]: toB64(wantSpim), [AMD_ACTION_HEADER]: "SP" },
              req.url,
            );
          }
          secondHeaders = { ...(req.headers ?? {}) };
          return makeResp(
            200,
            plistEncode({
              "m-allowed": true,
              dsPersonId: "777888",
              passwordToken: "pt-after-sp",
            }),
            { "x-set-apple-store-front": "143462-1,31" },
            req.url,
          );
        },
      };

      const firstBootClient = new StoreAuthClient(spHttp, null, {
        guid: firstBootId.guid,
        userAgent: wantUA,
        storefront: "143462-1,29",
        provisioner: (spim) => {
          capturedSpim = spim;
          return {
            ...makeFakeDevice(),
            android_id: firstBootId.androidId,
            guid: firstBootId.guid,
            device_id: firstBootId.deviceId,
            storefront: "143462-1,29",
            user_agent: wantUA,
          };
        },
      });
      (firstBootClient as unknown as { sap: { ready: () => boolean; base64Sign: () => string } }).sap = {
        ready: () => true,
        base64Sign: () => "c2ln",
      };

      const sess = await firstBootClient.login("firstboot@example.com", "secret");
      expect(seenBagUrl).toContain("format=json&locale=ja-JP");
      expect(seenBagUa).toBe(wantUA);
      expect(firstHeaders["X-Apple-AMD"]).toBeUndefined();
      expect(firstHeaders["X-Apple-AMD-M"]).toBeUndefined();
      expect(firstHeaders["Accept-Language"]).toBe("ja-JP");
      expect(capturedSpim).toEqual(wantSpim);
      expect(secondHeaders["X-Apple-AMD"]).toBeTruthy();
      expect(secondHeaders["X-Apple-AMD-M"]).toBeTruthy();
      expect(sess.dsid).toBe("777888");
      expect(sess.userAgent).toBe(wantUA);
      expect(sess.machine_id).toBeTruthy();

      // 2. openSAPSession best-effort xp.apple.com/register probe
      const sapUrls: string[] = [];
      const sapHttp: HttpClient = {
        async do(req: HttpRequest): Promise<HttpResponse> {
          sapUrls.push(req.url);
          if (req.url === XP_REGISTER_URL) throw new Error("probe failure must be ignored");
          throw new Error("stop at cert");
        },
      };
      await expect(
        openSAPSession(
          sapHttp,
          { "sign-sap-setup-cert": "https://buy.itunes.apple.com/cert", "sign-sap-setup": "https://buy.itunes.apple.com/sap" },
          { "User-Agent": wantUA },
        ),
      ).rejects.toThrow(/stop at cert/);
      expect(sapUrls).toEqual([XP_REGISTER_URL, "https://buy.itunes.apple.com/cert"]);

      // 3. provisionStore Android control headers (gsd.apple.com + AppleMusic/6.0 + SHA-256 LU + storefront locale/tz)
      const provId = buildIdentity("4b83c5e60a33f2d6");
      const provUA = androidUserAgent(provId.androidId);
      const provCI = androidClientInfo(provId.androidId);
      const provLU = toHex(sha256(utf8(provId.deviceId)));
      const provReqs: HttpRequest[] = [];
      const provHttp: HttpClient = {
        async do(req: HttpRequest): Promise<HttpResponse> {
          provReqs.push(req);
          if (req.url.includes("bag.xml")) {
            return makeResp(
              200,
              plistEncode({ urlBag: { "amd-finish-provisioning": "https://auth.itunes.apple.com/finish" } }),
              {},
              req.url,
            );
          }
          if (req.url.startsWith("https://gsa.apple.com/")) {
            return makeResp(
              200,
              plistEncode({ urls: { midStartProvisioning: "https://gsd.apple.com/grandslam/MidService/startMachineProvisioning" } }),
              {},
              req.url,
            );
          }
          return makeResp(418, "", {}, req.url);
        },
      };
      await expect(provisionStore(provHttp, provId, "143465-2,29")).rejects.toThrow(/HTTP 418/);
      expect(provReqs).toHaveLength(3);
      expect(provReqs[0]!.headers?.["User-Agent"]).toBe(provUA);
      expect(provReqs[0]!.headers?.["Accept-Language"]).toBe("zh-CN");
      for (const ctrlReq of provReqs.slice(1)) {
        expect(ctrlReq.headers?.["User-Agent"]).toBe("AppleMusic/6.0");
        expect(ctrlReq.headers?.["X-Apple-Client-App-Name"]).toBe("Music");
        expect(ctrlReq.headers?.["X-MMe-Client-Info"]).toBe(provCI);
        expect(ctrlReq.headers?.["X-Apple-I-MD-LU"]).toBe(provLU);
        expect(ctrlReq.headers?.["X-Apple-Locale"]).toBe("zh_CN");
        expect(ctrlReq.headers?.["X-Apple-I-TimeZone"]).toBe("Asia/Shanghai");
      }
    });

    it("retries Client.dispatch once on AMD-Action refusal and formats dispatch failures", async () => {
      expect(
        isAmdClockRetryable({ "m-allowed": false, customerMessage: "AMD-Action:subPlaybackDispatch:sync" }),
      ).toBe(true);
      const formatted = formatDispatchFailure({
        "m-allowed": false,
        status: 3058,
        dialog: { message: "Too many devices" },
      });
      expect(formatted.message).toContain("status=3058");
      expect(formatted.message).toContain("Too many devices");
      expect(formatted.message).toContain("10-device slot limit");

      let dispatchCalls = 0;
      const http: HttpClient = {
        async do(req) {
          dispatchCalls++;
          if (dispatchCalls === 1) {
            return makeResp(
              200,
              plistEncode({
                "m-allowed": false,
                customerMessage: "AMD-Action:subPlaybackDispatch",
              }),
              { date: "Wed, 09 Dec 2026 12:05:00 GMT" },
              req.url,
            );
          }
          return makeResp(
            200,
            plistEncode({
              songList: [
                {
                  "hls-playlist-url": "https://cdn.example/master.m3u8",
                  "hls-key-cert-url": "https://s.mzstatic.com/cert.bin",
                },
              ],
            }),
            {},
            req.url,
          );
        },
      };

      const client = new Client(makeFakeDevice(), makeFakeSession(), { http });
      const res = await client.dispatch("123456");
      expect(dispatchCalls).toBe(2);
      expect(res.masterUrl).toBe("https://cdn.example/master.m3u8");
    });

    it("supports Manager.ensurePlaybackLease single-flight and prefers defaultAccount by region", async () => {
      let leaseStarts = 0;
      const http: HttpClient = {
        async do(req) {
          leaseStarts++;
          return makeResp(200, JSON.stringify({ leaseDurationInSeconds: 1800, offlineSlotAvailable: true }), {}, req.url);
        },
      };
      const mgr = await Manager.open({ http });
      await mgr.importAccount({ device: makeFakeDevice(), session: { ...makeFakeSession(), dsid: "111" }, username: "a@jp", region: "jp", setDefault: false });
      await mgr.importAccount({ device: makeFakeDevice(), session: { ...makeFakeSession(), dsid: "222" }, username: "b@jp", region: "jp", setDefault: true });

      // Region selector "jp" must pick defaultAccount ("222").
      expect(String(mgr.client("jp").session.dsid)).toBe("222");

      // Concurrent ensurePlaybackLease collapses into 1 HTTP request.
      const [l1, l2] = await Promise.all([mgr.ensurePlaybackLease("jp"), mgr.ensurePlaybackLease("jp")]);
      expect(leaseStarts).toBe(1);
      expect(l1.active).toBe(true);
      expect(l2.durationMs).toBe(1_800_000);

      mgr.stopLease("jp");
      expect(l1.active).toBe(false);
    });
  });

  describe("fairplay: SPC TLLV options passthrough", () => {
    it("encodes optional SupportedKeyFormats and keeps 16-byte alignment", () => {
      let seed = 0x12345678;
      const detRand = (n: number) => {
        const b = new Uint8Array(n);
        for (let i = 0; i < n; i++) {
          seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
          b[i] = (seed >>> 24) & 0xff;
        }
        return b;
      };
      const { stream } = buildTLLVStream(
        "skd://itunes.apple.com/P123/s1/e1",
        123n,
        detRand,
        new Uint8Array(21),
        new Uint8Array(112),
        new Uint8Array(16),
        new Uint8Array(20),
        1700000000,
        {
          protocolVersionUsed: 1,
          protocolVersionsSupported: [1],
          supportedKeyFormats: [0x1122334455667788n],
        },
      );
      expect(stream.byteLength % 16).toBe(0);
      // Verify Tag.SupportedKeyFormats appears in the TLLV stream.
      let found = false;
      for (let off = 0; off < stream.byteLength;) {
        const tag = u64be(stream, off);
        const total = u32be(stream, off + 8);
        if (tag === Tag.SupportedKeyFormats) found = true;
        off += 16 + total;
      }
      expect(found).toBe(true);
    });
  });

  describe("mp4: StreamingMp4Parser, CBCS compact decrypt-scatter & 1:9 pattern, 64-bit tags", () => {
    it("parses chunked ISO-BMFF identically to full buffer and computes safe resume offset", () => {
      const b1 = writeBox("ftyp", utf8("isom\x00\x00\x02\x00"));
      const uuidUserType = new Uint8Array(16).fill(0x5a);
      const b2 = writeBox("uuid", concat(uuidUserType, utf8("hello-uuid")));
      const b3 = writeBox("mdat", utf8("payload-bytes-123456"));
      const full = concat(b1, b2, b3);

      const single = parseTopLevelBoxes(full);
      expect(single.map((e) => e.type)).toEqual(["ftyp", "uuid", "mdat"]);
      expect(single[1]!.usertype).toEqual(uuidUserType);
      expect(single[1]!.payload).toEqual(utf8("hello-uuid"));

      const streamed: ReturnType<StreamingMp4Parser["feed"]> = [];
      const parser = new StreamingMp4Parser();
      for (let i = 0; i < full.byteLength; i += 3) {
        streamed.push(...parser.feed(full.subarray(i, i + 3)));
      }
      streamed.push(...parser.finish());
      expect(parser.complete).toBe(true);
      expect(streamed).toEqual(single);

      // Truncating inside b3 must resume at exact start of b3 (b1 + b2).
      const partial = full.subarray(0, b1.byteLength + b2.byteLength + 5);
      expect(computeResumeOffset(partial)).toBe(b1.byteLength + b2.byteLength);
    });

    it("decrypts multi-subsample unpatterned CBCS via compact decrypt-scatter and 1:9 patterned video CBCS", () => {
      const key = new Uint8Array(16).map((_, i) => i + 1);
      const iv = new Uint8Array(16).map((_, i) => 0xf0 - i);

      // Compact decrypt-scatter: 32 bytes encrypted split across two subsamples (10 + 22 bytes) with clear gaps.
      const clearA = Uint8Array.from([0xaa, 0xbb, 0xcc]);
      const clearB = Uint8Array.from([0xdd, 0xee]);
      const plainEnc = new Uint8Array(32).map((_, i) => (i * 7 + 3) & 0xff);
      const cipherEnc = aesCbcEncrypt(key, iv, plainEnc);
      const sample = concat(clearA, cipherEnc.subarray(0, 10), clearB, cipherEnc.subarray(10, 32));
      const dec = decryptSubsamples(
        sample,
        iv,
        key,
        [
          { clearBytes: 3, encryptedBytes: 10 },
          { clearBytes: 2, encryptedBytes: 22 },
        ],
        0,
        0,
      );
      expect(dec).toEqual(concat(clearA, plainEnc.subarray(0, 10), clearB, plainEnc.subarray(10, 32)));

      // 1:9 patterned video CBCS: block 0 encrypted, blocks 1..9 clear, block 10 encrypted (chained IV).
      const patPlain = new Uint8Array(11 * 16).map((_, i) => (i * 13 + 5) & 0xff);
      const patSample = patPlain.slice();
      const blk0 = aesCbcEncrypt(key, iv, patPlain.subarray(0, 16));
      const blk10 = aesCbcEncrypt(key, blk0, patPlain.subarray(10 * 16, 11 * 16));
      patSample.set(blk0, 0);
      patSample.set(blk10, 10 * 16);
      const patDec = decryptSubsamples(patSample, iv, key, [{ clearBytes: 0, encryptedBytes: patSample.byteLength }], 1, 9);
      expect(patDec).toEqual(patPlain);
    });

    it("parses encv tenc and strips encv protection back to avc1", () => {
      const constIv = new Uint8Array(16).fill(0x42);
      const rawInit = buildMinimalInit({
        handler: "vide",
        sampleEntryType: "encv",
        frmaCodec: "avc1",
        cryptSkip: (1 << 4) | 9,
        ivSize: 0,
        constantIv: constIv,
      });
      const tencMap = parseTencEntries(rawInit);
      expect(tencMap.size).toBe(1);
      expect(tencMap.get(1)?.cryptByteBlock).toBe(1);
      expect(tencMap.get(1)?.skipByteBlock).toBe(9);
      expect(tencMap.get(1)?.constantIv).toEqual(constIv);

      const cleanInit = transformInitSegment(rawInit);
      expect(parseTencEntries(cleanInit).size).toBe(0);
      // Verify avc1 exists inside stsd.
      const moov = findChild(cleanInit, 0, cleanInit.byteLength, "moov")!;
      const trak = findChild(cleanInit, moov.dataStart, moov.end, "trak")!;
      const mdia = findChild(cleanInit, trak.dataStart, trak.end, "mdia")!;
      const minf = findChild(cleanInit, mdia.dataStart, mdia.end, "minf")!;
      const stbl = findChild(cleanInit, minf.dataStart, minf.end, "stbl")!;
      const stsd = findChild(cleanInit, stbl.dataStart, stbl.end, "stsd")!;
      expect(findChild(cleanInit, stsd.dataStart + 8, stsd.end, "avc1")).not.toBeNull();
    });

    it("encodes 64-bit cnID/plID/atID and extended iTunes tags without truncation", () => {
      const bigId = 5_000_000_000n;
      const ilst = buildIlstBox({
        title: "Test MV",
        catalogId: bigId,
        itunesAlbumId: bigId + 1n,
        itunesArtistId: bigId + 2n,
        composerId: 42,
        genreId: 14,
        storefrontId: 143462,
        mediaKind: 6,
        hdVideo: 2,
        purchaseDate: "2026-12-09",
        barcode: "0123456789012",
      });
      const atoms = new Map<string, Uint8Array>();
      eachBox(ilst, 8, ilst.byteLength, (b) => {
        atoms.set(b.type, ilst.subarray(b.dataStart, b.end));
      });
      expect(atoms.has("cnID")).toBe(true);
      expect(atoms.has("plID")).toBe(true);
      expect(atoms.has("atID")).toBe(true);
      expect(atoms.has("cmID")).toBe(true);
      expect(atoms.has("geID")).toBe(true);
      expect(atoms.has("sfID")).toBe(true);
      expect(atoms.has("stik")).toBe(true);
      expect(atoms.has("hdvd")).toBe(true);
      expect(atoms.has("purd")).toBe(true);
      expect(atoms.has("----")).toBe(true);

      // cnID > 2^31-1 must be encoded as 8-byte big-endian int inside `data` (8B box hdr + 8B type/locale + 8B val = 24B).
      const cnData = atoms.get("cnID")!;
      expect(cnData.byteLength).toBe(24);
      expect(u64be(cnData, 16)).toBe(bigId);
    });
  });

  describe("mp4: ALAC escape-frame detection & bilateral VAR(16) / AR(24) concealment", () => {
    it("detects damaged & invisible-damaged stereo escape frames and conceals boundary click", () => {
      const params: AlacParams = {
        maxSamplesPerFrame: 4096,
        sampleSize: 16,
        riceHistoryMult: 40,
        riceInitialHistory: 10,
        riceLimit: 14,
        channels: 2,
        sampleRate: 44100,
      };
      // Smooth correlated stereo sine wave across two 4096-sample escape packets.
      const makeWave = (offset: number, n: number) => {
        const l: number[] = [];
        const r: number[] = [];
        for (let i = 0; i < n; i++) {
          const t = (offset + i) * 0.05;
          l.push(Math.round(12000 * Math.sin(t)));
          r.push(Math.round(11500 * Math.sin(t + 0.08)));
        }
        return { l, r };
      };
      const w0 = makeWave(0, 4096);
      const w1 = makeWave(4096, 4096);
      const pkt0Clean = buildAlacEscapePacket(w0.l, w0.r, 16, 4096);
      const pkt1Clean = buildAlacEscapePacket(w1.l, w1.r, 16, 4096);

      // Corrupt last 4 bytes of pkt0 with heap metadata (0x4010 LE32 = 10 40 00 00) -> missing END + impulse click!
      const pkt0Dmg = pkt0Clean.slice();
      pkt0Dmg.set([0x10, 0x40, 0x00, 0x00], pkt0Dmg.byteLength - 4);
      const stBefore = inspectAlacPacket(pkt0Dmg, params);
      expect(isAlacDamagedEscape(stBefore)).toBe(true);

      // Also verify invisible damage detection (END bits = 0b111, but trailing pad bit non-zero).
      const pktInvisible = pkt0Clean.slice();
      pktInvisible[pktInvisible.byteLength - 1] = pktInvisible[pktInvisible.byteLength - 1]! | 0x01;
      const stInv = inspectAlacPacket(pktInvisible, params);
      expect(isAlacInvisibleDamagedEscape(stInv)).toBe(true);

      const report = repairAlacPacketsInPlace([pkt0Dmg, pkt1Clean], params, { concealEscape: true });
      expect(report.bitPerfect).toBe(false);
      expect(report.escapeFrames).toBe(2);
      expect(report.damagedEscapeFrames).toBe(1);
      expect(report.concealedEscapeFrames).toBe(1);
      expect(report.patchedPackets).toBe(1);
      expect(report.damagedFrameIndices).toEqual([1]);

      const stAfter = inspectAlacPacket(pkt0Dmg, params);
      expect(isAlacCleanTerminator(stAfter)).toBe(true);

      // Compare repaired final sample against true clean sample (should be dramatically closer than heap garbage).
      const readLast16 = (buf: Uint8Array) => {
        const lastBit = 23 + 4095 * 2 * 16;
        const read16 = (bpos: number) => {
          let v = 0;
          for (let i = 0; i < 16; i++) {
            const p = bpos + i;
            v = (v << 1) | ((buf[p >>> 3]! >>> (7 - (p & 7))) & 1);
          }
          return (v << 16) >> 16;
        };
        return { l: read16(lastBit), r: read16(lastBit + 16) };
      };
      const cleanLast = readLast16(pkt0Clean);
      const repairedLast = readLast16(pkt0Dmg);
      expect(Math.abs(repairedLast.l - cleanLast.l)).toBeLessThan(64);
      expect(Math.abs(repairedLast.r - cleanLast.r)).toBeLessThan(64);
    });
  });

  describe("mp4: pure-TS dual-track MV muxer & multi-moof progressive defrag", () => {
    it("muxes video + audio fMP4 with renumbered track IDs, rebased timestamps, and tags", () => {
      const vInit = buildMinimalInit({ trackId: 5, handler: "vide", timescale: 90000 });
      const aInit = buildMinimalInit({ trackId: 9, handler: "soun", timescale: 44100 });
      const vFrag1 = buildMinimalFragment({ trackId: 5, tfdt: 90000n, samples: [utf8("VID1")], sampleDuration: 3000 });
      const vFrag2 = buildMinimalFragment({ trackId: 5, tfdt: 180000n, samples: [utf8("VID2")], sampleDuration: 3000 });
      const aFrag1 = buildMinimalFragment({ trackId: 9, tfdt: 44100n, samples: [utf8("AUD1")], sampleDuration: 1024 });

      const fmp4 = muxDualTrackFmp4(vInit, aInit, [vFrag1, vFrag2], [aFrag1], {
        rebaseTimestamps: true,
        tags: { title: "Dual MV", mediaKind: 6 },
      });
      expect(fmp4.videoFragments).toBe(2);
      expect(fmp4.audioFragments).toBe(1);

      const boxes = parseTopLevelBoxes(fmp4.data, false);
      expect(boxes.map((b) => b.type)).toEqual(["ftyp", "moov", "moof", "mdat", "moof", "mdat", "moof", "mdat"]);

      // Also verify progressive dual-track MP4 defrag with stss sync samples & faststart!
      const vFragSync = buildMinimalFragment({
        trackId: 5,
        samples: [utf8("IDR1"), utf8("PFRM")],
        sampleDuration: 3000,
        sampleFlags: [0x02000000, 0x00010000], // sample 1 sync, sample 2 non-sync
      });
      const tracks = [
        { cleanInit: vInit, decryptedFragments: [vFragSync], trackId: 1 },
        { cleanInit: aInit, decryptedFragments: [aFrag1], trackId: 2 },
      ];
      const untagged = muxProgressiveMP4(tracks);
      expect(parseTopLevelBoxes(untagged.data, false).map((b) => b.type)).toEqual(["ftyp", "moov", "free", "mdat"]);
      const prog = muxProgressiveMP4(
        tracks,
        { title: "Progressive MV", mediaKind: 6 },
        { faststart: true },
      );
      const progBoxes = parseTopLevelBoxes(prog.data, false);
      expect(progBoxes.map((b) => b.type)).toEqual(["ftyp", "moov", "mdat"]);
      const moov = findChild(prog.data, 0, prog.data.byteLength, "moov")!;
      const udta = findChild(prog.data, moov.dataStart, moov.end, "udta")!;
      const meta = findChild(prog.data, udta.dataStart, udta.end, "meta")!;
      const ilst = findChild(prog.data, meta.dataStart + 4, meta.end, "ilst")!;
      const free = findChild(prog.data, meta.dataStart + 4, meta.end, "free")!;
      expect(free.start).toBe(ilst.end);
      expect(free.size).toBe(16 * 1024);
      let trakCount = 0;
      let foundStss = false;
      eachBox(prog.data, moov.dataStart, moov.end, (b) => {
        if (b.type === "trak") {
          trakCount++;
          const mdia = findChild(prog.data, b.dataStart, b.end, "mdia")!;
          const minf = findChild(prog.data, mdia.dataStart, mdia.end, "minf")!;
          const stbl = findChild(prog.data, minf.dataStart, minf.end, "stbl")!;
          if (findChild(prog.data, stbl.dataStart, stbl.end, "stss")) foundStss = true;
        }
      });
      expect(trakCount).toBe(2);
      expect(foundStss).toBe(true);
    });

    it("flattens multi-moof segments in muxProgressiveM4A without dropping trailing moofs", () => {
      const aInit = buildMinimalInit({ trackId: 1, handler: "soun", timescale: 44100 });
      const f1 = buildMinimalFragment({ trackId: 1, samples: [utf8("AAAA"), utf8("BBBB")], sampleDuration: 1024 });
      const f2 = buildMinimalFragment({ trackId: 1, samples: [utf8("CCCC")], sampleDuration: 1024 });
      const multiMoof = concat(f1, f2);
      const res = muxProgressiveM4A(aInit, [multiMoof], { title: "MultiMoof" }, { faststart: true, repairAlac: false });
      const moov = findChild(res.data, 0, res.data.byteLength, "moov")!;
      const trak = findChild(res.data, moov.dataStart, moov.end, "trak")!;
      const mdia = findChild(res.data, trak.dataStart, trak.end, "mdia")!;
      const minf = findChild(res.data, mdia.dataStart, mdia.end, "minf")!;
      const stbl = findChild(res.data, minf.dataStart, minf.end, "stbl")!;
      const stsz = findChild(res.data, stbl.dataStart, stbl.end, "stsz")!;
      // Sample count must be 3 (2 from first moof + 1 from second moof).
      expect(u32be(res.data, stsz.dataStart + 8)).toBe(3);
    });
  });

  describe("hls & lyrics: audio group IDs, video/subtitle master, lyrics formats", () => {
    it("parses and validates HLS audio group IDs with exact selection and priority chains", () => {
      expect(parseAlacAudioGroup("audio-alac-stereo-96000-24")).toEqual({ sampleRate: 96000, bitDepth: 24 });
      expect(parseAlacAudioGroup("audio-alac-44-16")).toEqual({ sampleRate: 44100, bitDepth: 16 });
      expect(parseAlacAudioGroup("audio-alac-999999-24")).toBeNull();
      expect(isAudioGroupQuality("audio-atmos-256")).toBe(true);
      expect(validateAudioGroupName("audio-HE-stereo-64")).toBe("audio-HE-stereo-64");
      expect(() => validateAudioGroupName("audio-badtoken-999999")).toThrow();
      expect(validateQualityPriority("audio-alac-stereo-96000-24, alac, aac, alac")).toEqual([
        "audio-alac-stereo-96000-24",
        "alac",
        "aac",
      ]);

      const master = [
        "#EXTM3U",
        '#EXT-X-STREAM-INF:BANDWIDTH=3000000,CODECS="alac",AUDIO="audio-alac-stereo-96000-24"',
        "hires.m3u8",
        '#EXT-X-STREAM-INF:BANDWIDTH=256000,CODECS="mp4a.40.2",AUDIO="audio-stereo-256"',
        "aac.m3u8",
      ].join("\n");
      const variants = parseAudioMaster(master, "https://cdn.example/master.m3u8");
      expect(selectAudioVariant(variants, "audio-alac-stereo-96000-24").uri).toBe("https://cdn.example/hires.m3u8");
      expect(() => selectAudioVariant(variants, "audio-alac-stereo-192000-24")).toThrow(CodecNotFoundError);
    });

    it("parses dual-track video master playlists and selects video + audio rendition", () => {
      const mvMaster = [
        "#EXTM3U",
        '#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio-aac-256",NAME="Stereo",DEFAULT=YES,URI="audio.m3u8"',
        '#EXT-X-STREAM-INF:BANDWIDTH=8000000,RESOLUTION=1920x1080,CODECS="avc1.640028",AUDIO="audio-aac-256",VIDEO-RANGE=SDR',
        "v1080.m3u8",
        '#EXT-X-STREAM-INF:BANDWIDTH=4000000,RESOLUTION=1280x720,CODECS="avc1.64001f",AUDIO="audio-aac-256",VIDEO-RANGE=SDR',
        "v720.m3u8",
      ].join("\n");
      const parsed = parseDualTrackMaster(mvMaster, "https://cdn.example/mv/master.m3u8");
      const v720 = selectVideoVariant(parsed, "720p");
      expect(v720.height).toBe(720);
      const audio = selectAudioRenditionForVideo(parsed, v720);
      expect(audio?.uri).toBe("https://cdn.example/mv/audio.m3u8");
    });

    it("renders TTML lyrics across all Hiro formats and sidecar names", () => {
      const ttml = `<tt xmlns="http://www.w3.org/ns/ttml"><body><div><p begin="1.0s" end="3.0s"><span begin="1.0s" end="2.0s">Hello </span><span begin="2.0s" end="3.0s">world</span></p></div></body></tt>`;
      expect(renderLyrics(ttml, "plain")).toBe("Hello world");
      expect(renderLyrics(ttml, "lrc")).toContain("[00:01.00]Hello world");
      expect(renderLyrics(ttml, "karaoke")).toContain("<00:01.00>");
      expect(renderLyrics(ttml, "ttml")).toBe(ttml);
      expect(lyricsSidecarName("/music/01 - Song.m4a", "karaoke")).toBe("/music/01 - Song.lrc");
      expect(lyricsSidecarName("/music/01 - Song.m4a", "plain")).toBe("/music/01 - Song.txt");
    });
  });

  describe("ampapi, radio & downloader: URL/ISRC/artist/lookup, all radio kinds, batch & M3U8", () => {
    it("parses ISRC links, batch manifests, storefront mappings, and artwork variants", () => {
      expect(parseAppleMusicUrl("isrc:usrc17607839")).toEqual({
        raw: "isrc:usrc17607839",
        storefront: "",
        type: "isrc",
        id: "USRC17607839",
      });
      expect(() => parseAppleMusicUrl("isrc:INVALID")).toThrow();
      expect(parseBatchManifest("# comment\n\nisrc:USRC17607839\nhttps://music.apple.com/jp/song/x/1\n")).toEqual([
        "isrc:USRC17607839",
        "https://music.apple.com/jp/song/x/1",
      ]);
      expect(storefrontCountryCode("143462-1,31")).toBe("jp");
      expect(storefrontLanguage("143462-1,31")).toBe("ja-JP");
      expect(resolveStorefrontLanguage("zz").warning).toContain("falling back");

      const tpl = "https://is1-ssl.mzstatic.com/image/thumb/Music/v4/aa/bb/cc/cover.jpg/{w}x{h}bb.{f}";
      expect(formatArtworkUrl(tpl, { variant: "max" })).toContain("/10000x0w-999.jpg");
      expect(formatArtworkUrl(tpl, { variant: "original" })).toBe(
        "https://a5.mzstatic.com/us/r1000/0/Music/v4/aa/bb/cc/cover.jpg",
      );
    });

    it("classifies all 4 radio station kinds, validates multi-endpoint licenses, and detects /nogeo/", () => {
      const base: RadioStationInfo = {
        stationId: "ra.1",
        name: "Test",
        storefront: "us",
        isLive: false,
        kind: "",
        playParams: {},
      };
      expect(classifyStation({ ...base, isLive: true })).toEqual({ stationType: "live", isVideo: false });
      expect(classifyStation({ ...base, streamingRadioSubtype: "Episode", mediaKind: "video" })).toEqual({
        stationType: "episode",
        isVideo: true,
      });
      expect(classifyStation({ ...base, playParams: { format: "tracks" } })).toEqual({
        stationType: "tracks",
        isVideo: false,
      });
      expect(classifyStation({ ...base, kind: "artistSeeded" })).toEqual({ stationType: "tracks", isVideo: false });

      expect(isAllowedRadioKeyServer("https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/fpsRequest")).toBe(true);
      expect(isAllowedRadioKeyServer("https://evil.example.com/v1/radio/streaming-key-delivery")).toBe(false);
      expect(isAllowedRadioCertUrl("https://s.mzstatic.com/cert.bin")).toBe(true);
      expect(isAllowedRadioCertUrl("https://evil.example.com/cert.bin")).toBe(false);
      expect(isGeoblockedRadioUrl("https://events.applemusic.com/nogeo/master.m3u8")).toBe(true);

      const spc = utf8("SPC-BYTES");
      const streamingUrl = "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/fpsRequest";
      expect(radioLicenseFormat(streamingUrl)).toBe("streaming");
      const streamingPayload = JSON.parse(
        buildRadioLicensePayload(spc, "skd://vod/key1", { keyServerUrl: streamingUrl, queryParameters: { foo: "bar" } }),
      );
      expect(streamingPayload["streaming-request"]["streaming-keys"][0].foo).toBe("bar");
      expect(
        extractRadioLicenseCkc(
          { "streaming-response": { "streaming-keys": [{ status: 0, license: toB64(utf8("CKC-OK")) }] } },
          "streaming",
        ),
      ).toEqual(utf8("CKC-OK"));

      const podcastUrl = "https://play.itunes.apple.com/WebObjects/MZPlay.woa/podcast/hls/license/streaming/start";
      expect(radioLicenseFormat(podcastUrl)).toBe("podcast");
      expect(
        extractRadioLicenseCkc(
          { "license-responses": [{ status: 0, ckc: toB64(utf8("POD-CKC")) }] },
          "podcast",
        ),
      ).toEqual(utf8("POD-CKC"));

      const epTags = radioStationToTags({
        ...base,
        name: "Episode 5",
        streamingRadioSubtype: "Episode",
        showName: "Night Show",
        showHost: "DJ Hiro",
        episodeNumber: 5,
        airTimeStart: "2026-12-09T10:00:00Z",
      });
      expect(epTags.album).toBe("Night Show");
      expect(epTags.artist).toBe("DJ Hiro");
      expect(epTags.trackNumber).toBe(5);
    });

    it("supports AmpApiClient ISRC, artist, iTunes lookup fallback, ArtworkCache, and M3U8 export", async () => {
      let artFetches = 0;
      const http: HttpClient = {
        async do(req) {
          if (req.url.includes("filter%5Bisrc%5D=USRC17607839")) {
            return makeResp(200, JSON.stringify({
              data: [{ id: "1001", type: "songs", attributes: { name: "ISRC Hit", artistName: "Artist A", isrc: "USRC17607839" } }],
            }), {}, req.url);
          }
          if (req.url.includes("/albums/999")) {
            return makeResp(500, "err", {}, req.url);
          }
          if (req.url.includes("itunes.apple.com/lookup")) {
            return makeResp(200, JSON.stringify({
              results: [
                { wrapperType: "collection", collectionName: "Lookup Album", artistName: "Artist B", trackCount: 1 },
                { wrapperType: "track", trackId: 2002, trackName: "Lookup Track", artistName: "Artist B", collectionName: "Lookup Album", trackNumber: 1 },
              ],
            }), {}, req.url);
          }
          if (req.url.includes("mzstatic.com")) {
            artFetches++;
            return makeResp(200, Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a]), { "content-type": "image/png" }, req.url);
          }
          return makeResp(404, "not found", {}, req.url);
        },
      };

      const amp = new AmpApiClient({
        http,
        developerTokenProvider: async () => ({ token: "dev-tok" }),
      });

      const isrcCol = await amp.getSongByIsrc("us", "USRC17607839");
      expect(isrcCol.tracks[0]?.id).toBe("1001");

      const fallbackAlbum = await amp.getAlbumWithFallback("us", "999");
      expect(fallbackAlbum.name).toBe("Lookup Album");
      expect(fallbackAlbum.tracks[0]?.id).toBe("2002");

      const cache = new ArtworkCache(8);
      const art1 = await cache.fetch("https://is1-ssl.mzstatic.com/image/thumb/a/{w}x{h}bb.{f}", { http });
      const art2 = await cache.fetch("https://is1-ssl.mzstatic.com/image/thumb/a/{w}x{h}bb.{f}", { http });
      expect(art1?.mime).toBe("image/png");
      expect(art2?.data).toEqual(art1?.data);
      expect(artFetches).toBe(1);

      expect(validatePathTemplate("{track:02} - {artist} - {title}.{ext}")).toBe("{track:02} - {artist} - {title}.{ext}");
      expect(() => validatePathTemplate("{bogus}.{ext}")).toThrow();

      const m3u8 = renderM3u8Playlist([
        { path: "01 - Track One.m4a", durationSec: 215.4, artist: "Artist", title: "Track One" },
      ]);
      expect(m3u8).toBe("#EXTM3U\n#EXTINF:215,Artist - Track One\n01 - Track One.m4a\n");

      // Smoke-test Downloader clear-radio recording end-to-end with muxer: "fmp4" and "progressive".
      const aInit = buildMinimalInit({ trackId: 1, handler: "soun", timescale: 44100 });
      const aFrag = buildMinimalFragment({ trackId: 1, samples: [utf8("RADIODATA")], sampleDuration: 44100 });
      const radioHttp: HttpClient = {
        async do(req) {
          if (req.url.includes("/catalog/jp/stations/ra.999")) {
            return makeResp(200, JSON.stringify({
              data: [{
                id: "ra.999",
                attributes: {
                  name: "Hiro Show Ep 1",
                  isLive: false,
                  streamingRadioSubType: "Episode",
                  playParams: { id: "ra.999", format: "stream", hasDrm: false },
                },
              }],
            }), {}, req.url);
          }
          if (req.url.includes("/v1/play/assets")) {
            return makeResp(200, JSON.stringify({
              results: { assets: [{ url: "https://cdn.example/ep/media.m3u8" }] },
            }), {}, req.url);
          }
          if (req.url.includes("media.m3u8")) {
            return makeResp(200, [
              "#EXTM3U",
              "#EXT-X-TARGETDURATION:6",
              '#EXT-X-MAP:URI="init.mp4"',
              "#EXTINF:1.0,",
              "seg1.m4s",
              "#EXT-X-ENDLIST",
            ].join("\n"), {}, req.url);
          }
          if (req.url.includes("init.mp4")) return makeResp(200, aInit, {}, req.url);
          if (req.url.includes("seg1.m4s")) return makeResp(200, aFrag, {}, req.url);
          return makeResp(404, "missing", {}, req.url);
        },
      };
      const mgr = await Manager.open({ http: radioHttp });
      await mgr.importAccount({ device: makeFakeDevice(), session: makeFakeSession(), username: "jp@test", region: "jp", setDefault: true });
      const dl = new Downloader({ manager: mgr });
      const radioOut = await dl.downloadRadio("ra.999", { muxer: "progressive", embedCover: false });
      expect(radioOut.stationType).toBe("episode");
      expect(radioOut.recording?.data.byteLength).toBeGreaterThan(0);
      expect(parseTopLevelBoxes(radioOut.recording!.data, false).map((b) => b.type)).toEqual(["ftyp", "moov", "mdat"]);
    });

    it("pins all Android models to dt:66, normalizes legacy UAs, maps Turkey storefront, and retries SetUserAndReset", async () => {
      for (const m of ANDROID_DEVICE_MODELS) {
        expect(m.dt).toBe("66");
      }
      expect(normalizeAndroidUserAgent("Music/6.0 Android/13 model/Pixel 7 build/TQ3A.230805.001 (dt:65) ")).toBe(
        "Music/6.0 Android/13 model/Pixel 7 build/TQ3A.230805.001 (dt:66)",
      );
      expect(normalizeAndroidUserAgent("CustomAgent/1.0 (dt:65)")).toBe("CustomAgent/1.0 (dt:65)");
      const legacyDev = makeFakeDevice();
      legacyDev.user_agent = "Music/6.0 Android/13 model/CPH2451 build/TP1A.220905.001 (dt:64)";
      expect(deviceProfileUserAgent(legacyDev)).toBe(
        "Music/6.0 Android/13 model/CPH2451 build/TP1A.220905.001 (dt:66)",
      );

      expect(storefrontCountryCode("143480-2,31")).toBe("tr");
      expect(storefrontRegion("143480-2,31")).toEqual({ locale: "tr_TR", timeZone: "Europe/Istanbul" });
      expect(resolveStorefrontLanguage("143480-2,31")).toEqual({ language: "tr-TR" });

      let nativeCalls = 0;
      const seenSF: string[] = [];
      const seenLang: string[] = [];
      const seenCookie: string[] = [];
      const http: HttpClient = {
        async do(req: HttpRequest): Promise<HttpResponse> {
          if (req.url.includes("bag.xml")) {
            return makeResp(200, JSON.stringify({
              urlBag: {
                storeFrontId: "143441",
                "storefront-header-suffix": "-1,29",
                authenticateAccount: "https://auth.example/native",
              },
            }), {}, req.url);
          }
          nativeCalls += 1;
          seenSF.push(req.headers?.["X-Apple-Store-Front"] ?? "");
          seenLang.push(req.headers?.["Accept-Language"] ?? "");
          seenCookie.push(req.headers?.["Cookie"] ?? "");
          if (nativeCalls === 1) {
            return makeResp(
              200,
              plistEncode({ action: { kind: "SetUserAndReset" }, "m-allowed": false }),
              { "x-set-apple-store-front": "143480-2,31", "set-cookie": "itspod=6; Path=/" },
              req.url,
            );
          }
          return makeResp(
            200,
            plistEncode({
              action: { kind: "SetUserAndReset" },
              "m-allowed": true,
              dsPersonId: "17741610157",
              passwordToken: "tr-token",
            }),
            { "x-set-apple-store-front": "143480-2,31" },
            req.url,
          );
        },
      };
      const auth = new StoreAuthClient(http, makeFakeDevice());
      (auth as unknown as { sap: { ready: () => boolean; base64Sign: () => string } }).sap = {
        ready: () => true,
        base64Sign: () => "c2ln",
      };
      const sess = await auth.login("user@example.com", "pw");
      expect(nativeCalls).toBe(2);
      expect(seenSF).toEqual(["143441-1,29", "143480-2,31"]);
      expect(seenLang[1]).toBe("tr-TR");
      expect(seenCookie[1]).toContain("itspod=6");
      expect(sess.storefront).toBe("143480-2,31");
      expect(sess.passwordToken).toBe("tr-token");
    });

    it("guards existing provisioned device from SP re-provisioning, normalizes session UA, clears 2FA code on storefront reset, and handles QuickTime v1/v2 sample entries", async () => {
      // 1. 5113 / 3076 / 3077 / 3046 / 9999 are never classified as expired sessions
      for (const code of ["5113", "3076", "3077", "3046", "9999"]) {
        expect(classifySessionFailure(200, { failureType: code })).toBeNull();
      }

      // 2. Client.userAgent normalizes legacy dt!=66 persisted session.userAgent
      const legacySession = makeFakeSession();
      legacySession.userAgent = "Music/6.0 Android/13 model/Pixel 7 build/TQ3A.230805.001 (dt:65) ";
      const c = new Client(makeFakeDevice(), legacySession, {
        http: { async do() { throw new Error("unused"); } },
      });
      expect(c.userAgent).toBe("Music/6.0 Android/13 model/Pixel 7 build/TQ3A.230805.001 (dt:66)");

      // 3. Existing provisioned device must NOT invoke SP provisioner on AMD-Action::SP
      let spCalled = false;
      const spHttp: HttpClient = {
        async do(req: HttpRequest): Promise<HttpResponse> {
          if (req.url.includes("bag.xml")) {
            return makeResp(200, JSON.stringify({ urlBag: { authenticateAccount: "https://auth.example/native" } }), {}, req.url);
          }
          return makeResp(
            200,
            plistEncode({ "m-allowed": false, customerMessage: "AMD-Action::SP" }),
            { "x-apple-amd-action": "SP", "x-apple-amd-data": "c3BpbQ==" },
            req.url,
          );
        },
      };
      const spAuth = new StoreAuthClient(spHttp, makeFakeDevice(), {
        provisioner: async () => {
          spCalled = true;
          return makeFakeDevice();
        },
      });
      (spAuth as unknown as { sap: { ready: () => boolean; base64Sign: () => string } }).sap = {
        ready: () => true,
        base64Sign: () => "c2ln",
      };
      await expect(spAuth.login("user@example.com", "pw")).rejects.toThrow();
      expect(spCalled).toBe(false);

      // 4. Post-2FA SetUserAndReset storefront switch clears already-consumed 2FA code on retry
      const seenBodies: string[] = [];
      let calls = 0;
      const post2faHttp: HttpClient = {
        async do(req: HttpRequest): Promise<HttpResponse> {
          if (req.url.includes("bag.xml")) {
            return makeResp(200, JSON.stringify({
              urlBag: {
                storeFrontId: "143441",
                "storefront-header-suffix": "-1,29",
                authenticateAccount: "https://auth.example/native",
              },
            }), {}, req.url);
          }
          calls += 1;
          seenBodies.push(typeof req.body === "string" ? req.body : new TextDecoder().decode(req.body));
          if (calls === 1) {
            return makeResp(
              200,
              plistEncode({ action: { kind: "SetUserAndReset" }, "m-allowed": false }),
              { "x-set-apple-store-front": "143480-2,31" },
              req.url,
            );
          }
          return makeResp(
            200,
            plistEncode({ action: { kind: "SetUserAndReset" }, "m-allowed": true, dsPersonId: "1", passwordToken: "ok" }),
            { "x-set-apple-store-front": "143480-2,31" },
            req.url,
          );
        },
      };
      const post2faAuth = new StoreAuthClient(post2faHttp, makeFakeDevice());
      (post2faAuth as unknown as { sap: { ready: () => boolean; base64Sign: () => string } }).sap = {
        ready: () => true,
        base64Sign: () => "c2ln",
      };
      const post2faSess = await post2faAuth.login("user@example.com", "pw", { twoFactorCode: "654321" });
      expect(post2faSess.passwordToken).toBe("ok");
      expect(seenBodies[0]).toContain("<string>pw654321</string>");
      expect(seenBodies[1]).toContain("<string>pw</string>");

      // 5. QuickTime AudioSampleEntry v1 (44B) and v2 (64B) child box offset detection
      const alacAtom = writeBox("alac", new Uint8Array(28));
      for (const hdrSize of [28, 44, 64]) {
        const payload = new Uint8Array(hdrSize + alacAtom.byteLength);
        payload.set(alacAtom, hdrSize);
        const entry = writeBox("alac", payload);
        expect(sampleEntryChildStart(entry, "alac", 8, entry.byteLength)).toBe(8 + hdrSize);
      }
    });
  });
});
