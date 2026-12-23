// Single-account native Apple Music protocol Client (aligned with amcore-hiro-go/client.go).
// Orchestrates Store subPlaybackDispatch, FairPlay SPC/CKC, AMP token exchange,
// subscription leases, live radio linear keys, and remote device slot management.

import { machineIDHeaderFromState, otpHeaderFromState } from "./account/adi.js";
import { ClassicSeedContext } from "./account/classic-seed.js";
import {
  DEFAULT_TOKEN_EXPIRY_SKEW_SEC,
  acquireAMPTokens,
  isApiTokenFresh,
  type AMPTokens,
} from "./account/amp-token.js";
import { AuthoritativeClock } from "./account/clock.js";
import {
  DEFAULT_STOREFRONT,
  STORE_BAG_URL,
  bagRequestUrl,
  decodePlistOrJSON,
  deviceProfileUserAgent,
  storefrontRegion,
} from "./account/provisioning.js";
import { openSAPSession, type SAPSession } from "./account/sap.js";
import {
  ACCOUNT_FLAGS_ENDPOINT,
  classifySessionFailure,
  evaluateSubscriptionStatus,
  formatDispatchFailure,
  isAmdClockRetryable,
  isDeviceLimitDoc,
  sanitizeAccountFlags,
  sanitizeSubscriptionStatus,
  sessionExpiredError,
  type SubscriptionStatus,
} from "./account/session-status.js";
import { listDeviceSlots, removeDeviceSlot, type DeviceSlotList } from "./account/slots.js";
import {
  AmpApiClient,
  DEFAULT_WEB_PLAYBACK_LICENSE_URL,
  normalizeSong,
  type CatalogSong,
  type WebPlaybackLicenseResult,
  type WebPlaybackResult,
} from "./ampapi/client.js";
import { storefrontCountryCode } from "./ampapi/url.js";
import { unwrapCkcAny } from "./fairplay/ckc.js";
import {
  deriveAssetKeys,
  extractClassicAssets,
  type ClassicAsset,
  type TrackKeyMaterial,
} from "./fairplay/classic.js";
import { normalizeAndroidUserAgent } from "./fairplay/identity.js";
import {
  SYNC_TYPE_LEASE,
  SYNC_TYPE_TRACK,
  decryptSBSync,
  generateSBSync,
  machineID18FromGUID,
  type SpcTllvOptions,
} from "./fairplay/primitives.js";
import { buildSPC, selectLeafCert, unwrapCKCAuto } from "./fairplay/spc.js";
import { createFairPlayKey, type FairPlayKey } from "./keystore.js";
import {
  LEASE_ACTION_DOWNLOAD,
  LEASE_ACTION_RENEW,
  LEASE_ACTION_START,
  decodeLeaseBody,
  extractSubKeyBag,
  validateLeaseDoc,
  type LeaseAction,
  type LeaseState,
} from "./lease.js";
import {
  assertAllowedCredentialURL,
  fetchDirectWithFallback,
  type HttpClient,
  type HttpResponse,
  type RouteTraceEntry,
} from "./net/http.js";
import {
  RADIO_DEFAULT_EVENT,
  RADIO_FPS_URL,
  RADIO_KEY_SYSTEM,
  RADIO_NEXT_TRACKS_URL_PREFIX,
  RADIO_PLAY_ASSETS_URL,
  buildRadioLicensePayload,
  encodeRadioPlayParams,
  extractRadioCertUrl,
  extractRadioLicenseCkc,
  isAllowedRadioCertUrl,
  isAllowedRadioKeyServer,
  isRadioKeyUri,
  normalizeStationId,
  radioLicenseFormat,
  validateRadioTrackLimit,
  type RadioAsset,
  type RadioStationInfo,
} from "./radio.js";
import type { DeviceProfileFile, StoreSessionFile } from "./store/types.js";
import { fromB64, fromHex, fromUtf8, toB64, utf8 } from "./util/bytes.js";
import { CoreError } from "./util/errors.js";
import { plistDecodeDict, plistEncode, type PlistDict } from "./util/plist.js";

export const PLAY_HOST = "https://play.itunes.apple.com";
export const FPS_URL = `${PLAY_HOST}/WebObjects/MZPlay.woa/music/fps`;
export const FPS_CERT_URL = "https://s.mzstatic.com/skdtool_2021_certbundle.bin";
export const DISPATCH_URL = `${PLAY_HOST}/WebObjects/MZPlay.woa/wa/subPlaybackDispatch`;
export const DEFAULT_MV_FPS_LICENSE_URL = DEFAULT_WEB_PLAYBACK_LICENSE_URL;

export interface ClassicResolvedAsset {
  asset: ClassicAsset;
  keys: Record<string, TrackKeyMaterial>;
}

export interface ClassicDispatchResult {
  adamId: string;
  title: string;
  cdnHeaders: Record<string, string>;
  assets: ClassicResolvedAsset[];
}

export interface DispatchTrackMetadata {
  title?: string;
  artist?: string;
  album?: string;
  albumArtist?: string;
  composer?: string;
  genre?: string;
  copyright?: string;
  releaseDate?: string;
  date?: string;
  isrc?: string;
  explicit: 0 | 1 | 2;
  trackNumber?: number;
  trackCount?: number;
  discNumber?: number;
  discCount?: number;
  year?: number;
  albumId?: number;
  artistId?: number;
  catalogId?: number;
  artworkUrl?: string;
  hiResArtworkUrl?: string;
  audioTraits: string[];
}

export interface DispatchResult {
  masterUrl: string;
  /** Explicit HLS master playlist URL, when present (Classic-only dispatches leave this undefined). */
  hlsUrl?: string;
  fpsCertUrl: string;
  metadata: DispatchTrackMetadata;
  raw: PlistDict;
  inlineCkc?: Uint8Array;
  /** Classic non-fragmented assets (music videos / legacy tracks) parsed from the dispatch plist. */
  classicAssets?: ClassicAsset[];
  /** Exact sbsync packet sent with this dispatch (708B normal or 628B bootstrap). */
  sbsyncPacket: Uint8Array;
  /** Full subscription keybag carried by the dispatch response, if any. */
  subKeyBag?: Uint8Array;
}

export interface ClientOptions {
  /** Control-plane HTTP client (PureTsWispHttpClient in browser, NodeHttpClient in Node). */
  http: HttpClient;
  /** Optional direct browser fetch() client for public CDN assets (FPS cert, covers, media). */
  directHttp?: HttpClient;
  /** Callback invoked whenever cached AMP tokens on session are refreshed. */
  onSessionUpdated?: (session: StoreSessionFile) => Promise<void> | void;
  /** Instance-scoped Classic seed context (created empty when omitted). */
  classicSeedContext?: ClassicSeedContext;
  /** Optional 384/512B fallback Classic media seed. */
  classicFallbackSeed?: Uint8Array;
  /** Optional IC-Info.sids + androidId + 60B MID material, used to build a Classic seed context. */
  classicAccountMaterial?: [Uint8Array, string, Uint8Array];
}

function asDict(v: unknown): PlistDict | undefined {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as PlistDict) : undefined;
}

function asStr(v: unknown): string | undefined {
  return typeof v === "string" && v.trim() ? v.trim() : undefined;
}

function asNum(v: unknown): number | undefined {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "bigint") return Number(v);
  if (typeof v === "string" && /^\d+$/.test(v.trim())) return Number(v.trim());
  return undefined;
}

function extractIsrc(xid?: string): string | undefined {
  if (!xid) return undefined;
  const m = /:isrc:([A-Za-z0-9]+)/i.exec(xid);
  return m?.[1]?.toUpperCase();
}

function upgradeArtworkUrl(url?: string): string | undefined {
  if (!url) return undefined;
  const upgraded = url.replace(/\/\d+x\d+[^/]*\.(?:jpg|jpeg|png|webp)$/i, "/5000x5000bb.jpg");
  return upgraded !== url ? upgraded : undefined;
}

function extractTrackMetadata(first: PlistDict, adamId: string): DispatchTrackMetadata {
  const traits = Array.isArray(first.audioTraits)
    ? first.audioTraits.filter((t): t is string => typeof t === "string")
    : [];
  const assets = Array.isArray(first.assets) ? first.assets : [];
  const firstAsset = asDict(assets[0]);
  const meta = asDict(firstAsset?.metadata);

  let artworkUrl = asStr(firstAsset?.artworkURL);
  if (!artworkUrl) {
    const art = asDict(first["artwork-urls"]);
    const tpl = asStr(art?.default) ?? asStr(asDict(art?.default)?.url);
    if (tpl) artworkUrl = tpl.replace("{w}", "600").replace("{h}", "600").replace("{f}", "jpg");
  }

  const releaseDate = asStr(meta?.releaseDate);
  const year = asNum(meta?.year);
  const explicitRaw = asNum(meta?.explicit) ?? 0;

  return {
    title: asStr(meta?.itemName),
    artist: asStr(meta?.artistName),
    album: asStr(meta?.playlistName),
    albumArtist: asStr(meta?.playlistArtistName) ?? asStr(meta?.artistName),
    composer: asStr(meta?.composerName),
    genre: asStr(meta?.genre),
    copyright: asStr(meta?.copyright),
    releaseDate,
    date: releaseDate ? releaseDate.slice(0, 10) : year ? String(year) : undefined,
    isrc: extractIsrc(asStr(meta?.xid)),
    explicit: explicitRaw === 1 ? 1 : explicitRaw === 2 ? 2 : 0,
    trackNumber: asNum(meta?.trackNumber),
    trackCount: asNum(meta?.trackCount),
    discNumber: asNum(meta?.discNumber),
    discCount: asNum(meta?.discCount),
    year,
    albumId: asNum(meta?.playlistId),
    artistId: asNum(meta?.artistId),
    catalogId: asNum(meta?.itemId) ?? asNum(adamId),
    artworkUrl,
    hiResArtworkUrl: upgradeArtworkUrl(artworkUrl),
    audioTraits: traits,
  };
}

function cookieHeaderForUrl(cookies: StoreSessionFile["cookies"], rawUrl: string): string {
  if (!cookies) return "";
  const u = new URL(rawUrl);
  const host = u.hostname.toLowerCase();
  const path = u.pathname || "/";
  const now = Date.now() / 1000;
  if (Array.isArray(cookies)) {
    return cookies
      .filter((c) => {
        if (c.expires !== undefined && c.expires <= now) return false;
        const dom = (c.domain || ".apple.com").replace(/^\./, "").toLowerCase();
        if (host !== dom && !host.endsWith("." + dom)) return false;
        return path.startsWith(c.path || "/");
      })
      .sort((a, b) => (b.path || "/").length - (a.path || "/").length)
      .map((c) => `${c.name}=${c.value}`)
      .join("; ");
  }
  return Object.entries(cookies)
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
}

export class Client {
  readonly http: HttpClient;
  readonly directHttp?: HttpClient;
  readonly device: DeviceProfileFile;
  readonly session: StoreSessionFile;
  readonly clock = new AuthoritativeClock();
  readonly classicSeedContext: ClassicSeedContext;
  private readonly onSessionUpdated?: (session: StoreSessionFile) => Promise<void> | void;

  private bag?: PlistDict;
  private sap?: SAPSession;
  private certDer?: Uint8Array;
  private certUrlCached = "";
  private readonly radioCerts = new Map<string, Uint8Array>();
  private ampTokenFlight: Promise<AMPTokens | null> | null = null;
  private webAmpClient: AmpApiClient | null = null;
  private sessionGeneration = 1;
  private tokenVersion = 0;

  constructor(device: DeviceProfileFile, session: StoreSessionFile, opts: ClientOptions) {
    this.device = device;
    this.session = session;
    this.http = opts.http;
    this.directHttp = opts.directHttp;
    this.onSessionUpdated = opts.onSessionUpdated;
    this.classicSeedContext =
      opts.classicSeedContext ??
      new ClassicSeedContext({
        accountMaterial: opts.classicAccountMaterial,
        fallbackSeed: opts.classicFallbackSeed,
      });
  }

  /** CDN headers matching Hiro's cdn_headers (User-Agent + session cookies). */
  mediaHeaders(): Record<string, string> {
    const headers: Record<string, string> = { "User-Agent": this.userAgent };
    const cookies = this.session.cookies;
    if (Array.isArray(cookies)) {
      const hdr = cookies.map((c) => `${c.name}=${c.value}`).join("; ");
      if (hdr) headers.Cookie = hdr;
    } else if (cookies && typeof cookies === "object") {
      const hdr = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
      if (hdr) headers.Cookie = hdr;
    }
    return headers;
  }

  /** Decrypt and bind a full dispatch subKeyBag into this client's ClassicSeedContext. */
  bindClassicSubkeyBag(
    bag: Uint8Array,
    sbsyncPacket: Uint8Array,
    opts?: { dsid?: number | bigint; guid?: string },
  ): boolean {
    const dsid = opts?.dsid !== undefined ? BigInt(opts.dsid) : BigInt(String(this.session.dsid));
    const guid = opts?.guid ?? this.effectiveGuid;
    const mid18 = machineID18FromGUID(guid);
    const decrypted = decryptSBSync(sbsyncPacket, dsid, mid18);
    if (!decrypted.macOk) {
      throw new CoreError("crypto", "client.bindClassicSubkeyBag", "subKeyBag sbsync MAC verification failed");
    }
    const mid60 = fromHex(this.device.state.profile_data);
    return this.classicSeedContext.bindSubkeybag(bag, decrypted.plaintext, {
      dsid,
      mid18,
      androidId: this.device.android_id,
      mid60,
    });
  }

  get effectiveGuid(): string {
    return this.session.guid || this.device.guid;
  }

  get storefront(): string {
    return this.session.storefront || this.device.storefront || DEFAULT_STOREFRONT;
  }

  get userAgent(): string {
    return this.session.userAgent
      ? normalizeAndroidUserAgent(this.session.userAgent)
      : deviceProfileUserAgent(this.device);
  }

  baseHeaders(): Record<string, string> {
    const now = this.clock.nowSeconds();
    const { locale } = storefrontRegion(this.storefront);
    return {
      "User-Agent": this.userAgent,
      "Accept-Language": locale.replace("_", "-"),
      "X-Apple-Store-Front": this.storefront,
      "X-Apple-AMD-M": machineIDHeaderFromState(this.device.state),
      "X-Apple-AMD": otpHeaderFromState(this.device.state, now),
    };
  }

  async loadBag(signal?: AbortSignal): Promise<PlistDict> {
    if (this.bag) return this.bag;
    const targetUrl = bagRequestUrl(STORE_BAG_URL, this.storefront);
    const { locale } = storefrontRegion(this.storefront);
    const resp = await this.http.do({
      method: "GET",
      url: targetUrl,
      headers: {
        "User-Agent": this.userAgent,
        "X-Apple-Store-Front": this.storefront,
        "Accept-Language": locale.replace("_", "-"),
      },
      signal,
    });
    this.clock.updateFromResponse(targetUrl, resp.headers);
    if (resp.status !== 200) throw new Error(`amcore: load bag HTTP ${resp.status}`);
    let doc = decodePlistOrJSON(resp.body);
    const ub = asDict(doc.urlBag);
    if (ub) doc = ub;
    this.bag = doc;
    return this.bag;
  }

  async ensureSAP(signal?: AbortSignal): Promise<SAPSession> {
    if (this.sap) return this.sap;
    const bag = await this.loadBag(signal);
    this.sap = await openSAPSession(this.http, bag, this.baseHeaders(), signal);
    return this.sap;
  }

  async storeRequest(
    method: string,
    url: string,
    extraHeaders: Record<string, string> = {},
    body?: Uint8Array,
    signal?: AbortSignal,
  ): Promise<HttpResponse> {
    assertAllowedCredentialURL(url);
    const headers = this.baseHeaders();
    for (const [k, v] of Object.entries(extraHeaders)) {
      for (const existing of Object.keys(headers)) {
        if (existing.toLowerCase() === k.toLowerCase()) delete headers[existing];
      }
      headers[k] = v;
    }
    headers["X-Dsid"] = String(this.session.dsid);
    headers["X-Token"] = this.session.passwordToken;
    const ck = cookieHeaderForUrl(this.session.cookies, url);
    if (ck) headers["Cookie"] = ck;
    const resp = await this.http.do({ method, url, headers, body, signal });
    this.clock.updateFromResponse(url, resp.headers);
    return resp;
  }

  async dispatch(
    adamId: string,
    opts?: { signal?: AbortSignal; onTrace?: (entry: RouteTraceEntry) => void; bootstrap?: boolean },
  ): Promise<DispatchResult> {
    const dsid = BigInt(String(this.session.dsid));
    const guid = this.effectiveGuid;

    const sendOnce = async (bootstrap: boolean): Promise<{ doc: PlistDict; pkt: Uint8Array }> => {
      const pkt = generateSBSync(
        dsid,
        SYNC_TYPE_TRACK,
        fromHex(this.device.state.profile_data),
        machineID18FromGUID(guid),
        undefined,
        this.clock.nowSeconds(),
        { bootstrap },
      );
      const bodyText = plistEncode({
        guid,
        salableAdamId: adamId,
        productType: "S",
        pricingParameters: "SUBS",
        price: "0",
        sbsync: toB64(pkt),
      });
      const t0 = performance.now();
      const resp = await this.storeRequest(
        "POST",
        DISPATCH_URL,
        { "Content-Type": "application/x-apple-plist", Accept: "*/*" },
        utf8(bodyText),
        opts?.signal,
      );
      opts?.onTrace?.({
        label: bootstrap ? "dispatch(bootstrap)" : "dispatch",
        url: DISPATCH_URL,
        via: resp.via,
        bytes: resp.body.byteLength,
        elapsedMs: Math.round(performance.now() - t0),
      });
      if (resp.status !== 200) {
        const sf = classifySessionFailure(resp.status);
        if (sf) throw sessionExpiredError("client.dispatch", sf);
        throw new Error(`subPlaybackDispatch HTTP ${resp.status}: ${fromUtf8(resp.body).slice(0, 240)}`);
      }
      return { doc: plistDecodeDict(resp.body), pkt };
    };

    const validateResponse = (candidate: PlistDict): { doc: PlistDict; first: PlistDict } => {
      if (isDeviceLimitDoc(candidate as Record<string, unknown>)) {
        throw new CoreError("deviceLimitReached", "client.dispatch", "device slot limit reached (3058)", {
          failureType: "3058",
        });
      }
      const failure = classifySessionFailure(200, candidate as Record<string, unknown>);
      if (failure) throw sessionExpiredError("client.dispatch", failure);
      const list = candidate.songList;
      const first = Array.isArray(list) ? asDict(list[0]) : undefined;
      if (!first) {
        const formatted = formatDispatchFailure(
          candidate as Record<string, unknown>,
          `subPlaybackDispatch returned no songList (status=${String(candidate.status)} failureType=${String(candidate.failureType)})`,
        );
        throw new CoreError("unavailable", "client.dispatch", formatted.message, {
          failureType: formatted.diagnostic?.failureType,
        });
      }
      return { doc: candidate, first };
    };

    const sendValidated = async (
      bootstrapFlag: boolean,
    ): Promise<{ doc: PlistDict; pkt: Uint8Array; first: PlistDict }> => {
      let result = await sendOnce(bootstrapFlag);
      // Retry once on transient AMD-Action:subPlaybackDispatch* refusal after authoritative clock sync (Hiro b0d054a).
      if (isAmdClockRetryable(result.doc as Record<string, unknown>)) {
        result = await sendOnce(bootstrapFlag);
      }
      const checked = validateResponse(result.doc);
      return { doc: checked.doc, pkt: result.pkt, first: checked.first };
    };

    const explicitHlsUrlOf = (item: PlistDict): string => {
      for (const k of ["mp-hls-playlist-url", "hls-playlist-url"]) {
        const v = asStr(item[k]);
        if (v) return v;
      }
      return "";
    };

    let useBootstrap = opts?.bootstrap === true;
    const initial = await sendValidated(useBootstrap);
    let doc = initial.doc;
    let pkt = initial.pkt;
    let first = initial.first;
    let explicitMasterUrl = explicitHlsUrlOf(first);

    const needsSeedMaterial = () =>
      !this.classicSeedContext.hasAccountMaterial && !this.classicSeedContext.fallbackSeed;

    const tryBind = (bag: Uint8Array | undefined, packet: Uint8Array): boolean => {
      if (!bag || !needsSeedMaterial()) return false;
      return this.bindClassicSubkeyBag(bag, packet, { dsid, guid });
    };

    let classicAssets = extractClassicAssets(doc as Record<string, unknown>);
    let subKeyBag = extractSubKeyBag(doc as Record<string, unknown>);
    const classicRelevant = classicAssets.length > 0 && (useBootstrap || !explicitMasterUrl);
    if (classicRelevant && needsSeedMaterial()) {
      let bound = false;
      if (subKeyBag) {
        try {
          bound = tryBind(subKeyBag, pkt);
        } catch (err) {
          // A regular 708B dispatch can carry a partial/incompatible keybag; retry bootstrap below
          // only when there is no HLS fallback response to preserve.
          if (useBootstrap || opts?.bootstrap === false || explicitMasterUrl) throw err;
        }
      }
      if (!bound && !useBootstrap && opts?.bootstrap !== false && !explicitMasterUrl) {
        const retry = await sendValidated(true);
        doc = retry.doc;
        pkt = retry.pkt;
        first = retry.first;
        useBootstrap = true;
        explicitMasterUrl = explicitHlsUrlOf(first);
        classicAssets = extractClassicAssets(doc as Record<string, unknown>);
        subKeyBag = extractSubKeyBag(doc as Record<string, unknown>);
        tryBind(subKeyBag, pkt);
      }
    } else if (useBootstrap && subKeyBag && needsSeedMaterial() && classicAssets.length > 0) {
      tryBind(subKeyBag, pkt);
    }

    let masterUrl = explicitMasterUrl;
    if (!masterUrl && Array.isArray(first.assets)) {
      for (const a of first.assets) {
        const u = asStr(asDict(a)?.URL);
        if (u) {
          masterUrl = u;
          break;
        }
      }
    }
    if (!masterUrl && classicAssets.length === 0) {
      const formatted = formatDispatchFailure(doc as Record<string, unknown>);
      throw new CoreError("unavailable", "client.dispatch", formatted.message);
    }

    const fpsCertUrl =
      asStr(first["mp-hls-key-cert-url"]) ?? asStr(first["hls-key-cert-url"]) ?? FPS_CERT_URL;
    const ckc = asStr(first.ckc);

    return {
      masterUrl,
      hlsUrl: explicitMasterUrl || undefined,
      fpsCertUrl,
      metadata: extractTrackMetadata(first, adamId),
      raw: doc,
      inlineCkc: ckc ? fromB64(ckc) : undefined,
      classicAssets: classicAssets.length > 0 ? classicAssets : undefined,
      sbsyncPacket: pkt,
      subKeyBag,
    };
  }

  /**
   * Checks Apple Music subscription status: inspects cached session fields first (0 HTTP),
   * and verifies online via Bag's `getSubscriptionStatusSrv` / `account-flags` when unknown or
   * locally expired (trusting live Enabled / Family Sharing entitlements over stale expirationDate).
   */
  async checkSubscriptionStatus(opts?: {
    allowOnline?: boolean;
    signal?: AbortSignal;
  }): Promise<SubscriptionStatus> {
    const allowOnline = opts?.allowOnline ?? true;
    const nowMs = Date.now();
    let staleLocal: SubscriptionStatus | null = null;
    const migrationInferred =
      (this.session as { migration?: { subscriptionStatusInferred?: boolean } }).migration
        ?.subscriptionStatusInferred === true;
    if (this.session.subscriptionStatus || this.session.accountFlags) {
      const local = evaluateSubscriptionStatus(
        {
          subscriptionStatus: this.session.subscriptionStatus,
          accountFlags: this.session.accountFlags,
        },
        nowMs,
        "session",
      );
      // Do not treat an offline-inferred wrapper migration status as online-verified.
      if (local.active === true && !(allowOnline && migrationInferred)) {
        return local;
      }
      if (local.active === false && local.state !== "expired") {
        return local;
      }
      if (local.active !== null) staleLocal = local;
    }
    if (!allowOnline) {
      return staleLocal ?? { state: "unknown", active: null, source: "session" };
    }

    let bag: PlistDict;
    try {
      bag = await this.loadBag(opts?.signal);
    } catch (err) {
      if (staleLocal) return staleLocal;
      return {
        state: "unavailable",
        active: null,
        source: "bag",
        reason: err instanceof Error ? err.message : String(err),
      };
    }

    for (const ep of [ACCOUNT_FLAGS_ENDPOINT]) {
      const rawUrl = asStr(bag[ep]);
      if (!rawUrl || !rawUrl.startsWith("https://")) continue;
      let resp: HttpResponse;
      try {
        resp = await this.storeRequest(
          "GET",
          rawUrl,
          { Accept: "application/json, text/xml, */*" },
          undefined,
          opts?.signal,
        );
      } catch {
        continue;
      }
      if (resp.status === 401 || resp.status === 403) {
        const sf = classifySessionFailure(resp.status);
        throw sessionExpiredError(`client.checkSubscriptionStatus(${ep})`, sf ?? { expired: true, reason: `HTTP ${resp.status}`, httpStatus: resp.status });
      }
      if (resp.status !== 200 || resp.body.byteLength === 0) continue;
      let doc: PlistDict;
      try {
        doc = decodePlistOrJSON(resp.body);
      } catch {
        continue;
      }
      const sf = classifySessionFailure(resp.status, doc as Record<string, unknown>);
      if (sf) throw sessionExpiredError(`client.checkSubscriptionStatus(${ep})`, sf);

      const evaluated = evaluateSubscriptionStatus(doc as Record<string, unknown>, nowMs, ep);
      if (evaluated.active !== null) {
        if (evaluated.active) {
          const sanitized = sanitizeSubscriptionStatus(doc);
          if (sanitized) {
            this.session.subscriptionStatus = sanitized;
            const mig = (this.session as { migration?: { subscriptionStatusInferred?: boolean } }).migration;
            if (mig) mig.subscriptionStatusInferred = false;
            await this.onSessionUpdated?.(this.session);
          }
        }
        return evaluated;
      }
      if (ep === ACCOUNT_FLAGS_ENDPOINT && asDict(doc.accountFlags)) {
        const sanitizedFlags = sanitizeAccountFlags(doc.accountFlags);
        if (sanitizedFlags) {
          this.session.accountFlags = sanitizedFlags;
          await this.onSessionUpdated?.(this.session);
        }
        if (staleLocal) return staleLocal;
        return { ...evaluated, state: "account_ok" };
      }
    }

    return staleLocal ?? { state: "unavailable", active: null, source: "none", reason: "subscription endpoint unavailable" };
  }

  /** Online session validity check (Hiro `session check`). */
  async checkSession(signal?: AbortSignal): Promise<{ valid: boolean; subscription: SubscriptionStatus; reason?: string }> {
    try {
      const subscription = await this.checkSubscriptionStatus({ allowOnline: true, signal });
      return { valid: true, subscription };
    } catch (err) {
      if (err instanceof CoreError && err.code === "sessionExpired") {
        return {
          valid: false,
          subscription: { state: "session_expired", active: null, reason: err.message },
          reason: err.message,
        };
      }
      throw err;
    }
  }

  async fpsCertificate(
    certUrl = FPS_CERT_URL,
    opts?: { signal?: AbortSignal; onTrace?: (entry: RouteTraceEntry) => void },
  ): Promise<Uint8Array> {
    if (this.certDer && this.certUrlCached === certUrl) return this.certDer;
    const resp = await fetchDirectWithFallback({
      label: "fps-cert",
      url: certUrl,
      directHttp: this.directHttp,
      fallbackHttp: this.http,
      fallbackHeaders: { "User-Agent": this.userAgent },
      signal: opts?.signal,
      onTrace: opts?.onTrace,
    });
    this.certDer = resp.body;
    this.certUrlCached = certUrl;
    return resp.body;
  }

  async fetchKey(
    adamId: string,
    keyUri: string,
    opts?: {
      certUrl?: string;
      tllvOptions?: SpcTllvOptions;
      signal?: AbortSignal;
      onTrace?: (entry: RouteTraceEntry) => void;
    },
  ): Promise<FairPlayKey> {
    const cert = await this.fpsCertificate(opts?.certUrl, opts);
    const spc = await buildSPC(cert, keyUri, BigInt(adamId || "0"), undefined, opts?.tllvOptions);
    const payload = JSON.stringify({
      guid: this.effectiveGuid,
      offline: "true",
      adamId,
      spc: toB64(spc.data),
      keyUri,
    });
    const t0 = performance.now();
    const resp = await this.storeRequest(
      "POST",
      FPS_URL,
      { "Content-Type": "application/json" },
      utf8(payload),
      opts?.signal,
    );
    opts?.onTrace?.({
      label: `fps-key (${adamId === "0" ? "prefetch" : adamId})`,
      url: FPS_URL,
      via: resp.via,
      bytes: resp.body.byteLength,
      elapsedMs: Math.round(performance.now() - t0),
    });
    if (resp.status !== 200) {
      const sf = classifySessionFailure(resp.status);
      if (sf) throw sessionExpiredError("client.fetchKey", sf);
      throw new Error(`/music/fps HTTP ${resp.status}: ${fromUtf8(resp.body).slice(0, 240)}`);
    }
    const doc = JSON.parse(fromUtf8(resp.body)) as { status?: number; errorCode?: unknown; ckc?: string };
    if (doc.status !== undefined && doc.status !== 0) {
      const errCode = Number(doc.errorCode ?? doc.status);
      if (errCode === 2002 || doc.status === 2002) {
        throw new CoreError(
          "sessionExpired",
          "client.fetchKey",
          `/music/fps rejected SPC with fatal token error 2002 (status=${doc.status} errorCode=${String(doc.errorCode)})`,
          { failureType: "2002", retryable: false },
        );
      }
      throw new CoreError("unavailable", "client.fetchKey", `/music/fps rejected SPC status=${doc.status} errorCode=${String(doc.errorCode)}`);
    }
    if (!doc.ckc) throw new Error("/music/fps reply missing ckc");
    const ckc = fromB64(doc.ckc);
    const unwrapped = unwrapCKCAuto(ckc, spc.materials.r1, spc.materials.antiReplaySeed, spc.materials.sk);
    return createFairPlayKey(unwrapped.key, unwrapped.iv, keyUri, ckc);
  }

  /** Current monotonic token version (used to fence rejected token refreshes, Go #7). */
  get currentTokenVersion(): number {
    return this.tokenVersion;
  }

  /**
   * Atomically replaces the active session (e.g. after a re-login), bumping
   * `sessionGeneration` so any stale in-flight `ampTokens()` refresh cannot
   * overwrite the replacement login (Go #7 `2e0a562`).
   */
  replaceSession(nextSession: StoreSessionFile): void {
    this.sessionGeneration++;
    this.tokenVersion++;
    this.ampTokenFlight = null;
    for (const k of Object.keys(this.session)) delete (this.session as unknown as Record<string, unknown>)[k];
    Object.assign(this.session, nextSession);
  }

  // --- AMP Tokens (signed-actions /apiToken -> createMusicToken) ---

  async ampTokens(forceRefresh = false, signal?: AbortSignal, rejectedVersion?: number): Promise<AMPTokens> {
    for (let retry = 0; retry < 3; retry++) {
      const effectiveForce =
        forceRefresh &&
        retry === 0 &&
        (rejectedVersion === undefined || rejectedVersion === this.tokenVersion);
      if (
        !effectiveForce &&
        this.session.mediaUserToken &&
        isApiTokenFresh(this.session.apiToken, this.session.apiTokenExpiresAt, Date.now() / 1000, DEFAULT_TOKEN_EXPIRY_SKEW_SEC)
      ) {
        return {
          apiToken: this.session.apiToken!,
          mediaUserToken: this.session.mediaUserToken,
          apiTokenExpiresAt: this.session.apiTokenExpiresAt ?? 0,
          acquiredAt: this.session.ampAcquiredAt ?? 0,
        };
      }
      if (this.ampTokenFlight) {
        const joined = await this.ampTokenFlight;
        if (joined) return joined;
        continue;
      }
      const gen = this.sessionGeneration;
      let flight!: Promise<AMPTokens | null>;
      flight = (async (): Promise<AMPTokens | null> => {
        try {
          const bag = await this.loadBag(signal);
          const sap = await this.ensureSAP(signal);
          const fresh = await acquireAMPTokens(this.http, this.device, this.session, { bag, sap, signal });
          if (this.sessionGeneration !== gen) {
            // Session was replaced while refresh was in flight: discard stale tokens and re-read.
            return null;
          }
          this.session.apiToken = fresh.apiToken;
          this.session.apiTokenExpiresAt = fresh.apiTokenExpiresAt;
          this.session.mediaUserToken = fresh.mediaUserToken;
          this.session.ampAcquiredAt = fresh.acquiredAt;
          this.tokenVersion++;
          await this.onSessionUpdated?.(this.session);
          return fresh;
        } finally {
          if (this.ampTokenFlight === flight) this.ampTokenFlight = null;
        }
      })();
      this.ampTokenFlight = flight;
      const res = await flight;
      if (res) return res;
    }
    throw new CoreError("sessionExpired", "client.ampTokens", "session rotated repeatedly during AMP token refresh");
  }

  async mediaUserToken(forceRefresh = false, signal?: AbortSignal, rejectedVersion?: number): Promise<string> {
    const t = await this.ampTokens(forceRefresh, signal, rejectedVersion);
    return t.mediaUserToken;
  }

  async developerToken(forceRefresh = false, signal?: AbortSignal, rejectedVersion?: number): Promise<string> {
    const t = await this.ampTokens(forceRefresh, signal, rejectedVersion);
    return t.apiToken;
  }

  // --- Subscription Lease Lifecycle (sync_type=308) ---

  private async requestLease(
    action: LeaseAction,
    guid: string,
    adamId?: string,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    const dsid = BigInt(String(this.session.dsid));
    const pkt = generateSBSync(
      dsid,
      SYNC_TYPE_LEASE,
      fromHex(this.device.state.profile_data),
      machineID18FromGUID(guid),
    );
    const payload: Record<string, unknown> = {
      guid,
      action,
      sbsync: toB64(pkt),
    };
    const trimmed = adamId?.trim();
    if (trimmed) {
      payload.salableAdamId = /^\d+$/.test(trimmed) ? Number(trimmed) : trimmed;
    }
    const resp = await this.storeRequest(
      "POST",
      DISPATCH_URL,
      { "Content-Type": "application/json", Accept: "*/*" },
      utf8(JSON.stringify(payload)),
      signal,
    );
    if (resp.status !== 200) {
      const sf = classifySessionFailure(resp.status);
      if (sf) throw sessionExpiredError(`lease.${action}`, sf);
      throw new Error(`subPlaybackDispatch ${action} HTTP ${resp.status}`);
    }
    return decodeLeaseBody(resp.body);
  }

  async startLease(signal?: AbortSignal): Promise<LeaseState> {
    const guid = this.effectiveGuid;
    const doc = await this.requestLease(LEASE_ACTION_START, guid, undefined, signal);
    const { durationMs, offlineSlotAvailable, subKeyBag } = validateLeaseDoc(doc, LEASE_ACTION_START);
    const now = Date.now();
    return {
      guid,
      active: true,
      startedAtMs: now,
      renewedAtMs: now,
      durationMs,
      expiresAtMs: now + durationMs,
      offlineSlotAvailable,
      renewCount: 0,
      subKeyBag,
      raw: doc,
    };
  }

  async renewLease(lease?: LeaseState | null, adamId?: string, signal?: AbortSignal): Promise<LeaseState> {
    const guid = lease?.guid || this.effectiveGuid;
    const doc = await this.requestLease(LEASE_ACTION_RENEW, guid, adamId, signal);
    const { durationMs, offlineSlotAvailable, subKeyBag } = validateLeaseDoc(doc, LEASE_ACTION_RENEW);
    const now = Date.now();
    if (!lease) {
      return {
        guid,
        active: true,
        startedAtMs: now,
        renewedAtMs: now,
        durationMs,
        expiresAtMs: now + durationMs,
        offlineSlotAvailable,
        renewCount: 1,
        subKeyBag,
        raw: doc,
      };
    }
    lease.active = true;
    lease.renewedAtMs = now;
    lease.durationMs = durationMs;
    lease.expiresAtMs = now + durationMs;
    if (offlineSlotAvailable !== undefined) lease.offlineSlotAvailable = offlineSlotAvailable;
    lease.renewCount += 1;
    lease.stoppedAtMs = undefined;
    lease.stopMode = undefined;
    if (subKeyBag) lease.subKeyBag = subKeyBag;
    lease.raw = doc;
    return lease;
  }

  async downloadLease(adamId: string, signal?: AbortSignal): Promise<LeaseState> {
    const guid = this.effectiveGuid;
    const doc = await this.requestLease(LEASE_ACTION_DOWNLOAD, guid, adamId, signal);
    const { durationMs, offlineSlotAvailable, subKeyBag } = validateLeaseDoc(doc, LEASE_ACTION_DOWNLOAD);
    const now = Date.now();
    return {
      guid,
      active: true,
      startedAtMs: now,
      renewedAtMs: now,
      durationMs,
      expiresAtMs: now + durationMs,
      offlineSlotAvailable,
      renewCount: 0,
      subKeyBag,
      raw: doc,
    };
  }

  // --- Radio (All Station Kinds: Live, VOD Episode, Next-Tracks, Video) ---

  private async androidAmpRequest(
    method: string,
    rawUrl: string,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    assertAllowedCredentialURL(rawUrl);
    let rejectedVersion: number | undefined;
    for (let attempt = 0; attempt < 2; attempt++) {
      const tokens = await this.ampTokens(attempt > 0, signal, rejectedVersion);
      const usedVersion = this.tokenVersion;
      const resp = await this.http.do({
        method,
        url: rawUrl,
        headers: {
          Authorization: `Bearer ${tokens.apiToken}`,
          "Media-User-Token": tokens.mediaUserToken,
          "User-Agent": this.userAgent,
          Accept: "application/json",
        },
        signal,
      });
      if ((resp.status === 401 || resp.status === 403) && attempt === 0) {
        rejectedVersion = usedVersion;
        continue;
      }
      if (resp.status !== 200) throw new Error(`amcore: radio AMP HTTP ${resp.status}`);
      return JSON.parse(fromUtf8(resp.body)) as Record<string, unknown>;
    }
    throw new CoreError("sessionExpired", "client.radioAmp", "radio AMP authentication failed");
  }

  async radioStation(stationInput: string, storefront = "", signal?: AbortSignal): Promise<RadioStationInfo> {
    const { stationId, storefront: urlSf } = normalizeStationId(stationInput);
    const sf = storefrontCountryCode(storefront || urlSf || this.storefront, "us");
    const url = `https://amp-api.music.apple.com/v1/catalog/${encodeURIComponent(sf)}/stations/${encodeURIComponent(stationId)}?include=radio-show`;
    const doc = await this.androidAmpRequest("GET", url, signal);
    const data = Array.isArray(doc.data) ? doc.data : [];
    const entry = data[0] as Record<string, unknown> | undefined;
    const attrs = entry?.attributes as Record<string, unknown> | undefined;
    const playParams = attrs?.playParams as Record<string, unknown> | undefined;
    if (!entry || !attrs || !playParams) {
      throw new CoreError("unavailable", "client.radioStation", `radio station ${stationId} missing playParams`);
    }
    const art = attrs.artwork as Record<string, unknown> | undefined;
    const airTime = attrs.airTime as Record<string, unknown> | undefined;
    const rels = entry.relationships as Record<string, unknown> | undefined;
    const showData = Array.isArray((rels?.["radio-show"] as Record<string, unknown> | undefined)?.data)
      ? ((rels!["radio-show"] as Record<string, unknown>).data as Record<string, unknown>[])
      : [];
    const showAttrs = showData[0]?.attributes as Record<string, unknown> | undefined;

    return {
      stationId: typeof entry.id === "string" && entry.id ? entry.id : stationId,
      name: typeof attrs.name === "string" ? attrs.name : stationId,
      storefront: sf,
      isLive: attrs.isLive === true,
      kind: typeof attrs.kind === "string" ? attrs.kind : "",
      playParams: { ...playParams },
      url: typeof attrs.url === "string" ? attrs.url : undefined,
      providerName: typeof attrs.stationProviderName === "string" ? attrs.stationProviderName : undefined,
      artworkUrl: typeof art?.url === "string" ? art.url.trim() : undefined,
      supportedDrms: Array.isArray(attrs.supportedDrms)
        ? attrs.supportedDrms.filter((d): d is string => typeof d === "string")
        : undefined,
      streamingRadioSubtype: typeof attrs.streamingRadioSubType === "string" ? attrs.streamingRadioSubType : undefined,
      mediaKind: typeof attrs.mediaKind === "string" ? attrs.mediaKind : undefined,
      durationMs: asNum(attrs.durationInMillis),
      airTimeStart: typeof airTime?.start === "string" ? airTime.start : undefined,
      airTimeEnd: typeof airTime?.end === "string" ? airTime.end : undefined,
      showName:
        (typeof showAttrs?.name === "string" ? showAttrs.name : typeof showAttrs?.shortName === "string" ? showAttrs.shortName : "") ||
        undefined,
      showHost: typeof showAttrs?.showHostName === "string" ? showAttrs.showHostName : undefined,
      episodeNumber: asNum(attrs.episodeNumber),
      requiresSubscription: typeof attrs.requiresSubscription === "boolean" ? attrs.requiresSubscription : undefined,
    };
  }

  /** Fetches queued tracks from a dynamic tracks-based radio station (`/v1/me/stations/next-tracks/{id}`). */
  async radioStationNextTracks(
    stationInput: string,
    opts?: { limit?: number; signal?: AbortSignal },
  ): Promise<CatalogSong[]> {
    const { stationId } = normalizeStationId(stationInput);
    const limit = validateRadioTrackLimit(opts?.limit ?? 10);
    const collected: CatalogSong[] = [];
    const seen = new Set<string>();
    let emptyRounds = 0;

    while (collected.length < limit) {
      const batch = Math.min(10, limit - collected.length);
      const url = `${RADIO_NEXT_TRACKS_URL_PREFIX}${encodeURIComponent(stationId)}?limit=${batch}`;
      const doc = await this.androidAmpRequest("POST", url, opts?.signal);
      const items = Array.isArray(doc.data) ? doc.data : [];
      let added = 0;
      for (const item of items) {
        const s = normalizeSong(item);
        if (s && !seen.has(s.id)) {
          seen.add(s.id);
          collected.push(s);
          added++;
          if (collected.length >= limit) break;
        }
      }
      if (added === 0) {
        emptyRounds++;
        if (emptyRounds >= 2) break;
      } else {
        emptyRounds = 0;
      }
    }
    if (collected.length === 0) {
      throw new CoreError("unavailable", "client.radioStationNextTracks", `radio next-tracks returned no playable tracks for ${stationId}`);
    }
    return collected;
  }

  async radioPlayAsset(
    playParams: Record<string, unknown>,
    opts?: { allowedKeyServers?: readonly string[]; signal?: AbortSignal } | AbortSignal,
  ): Promise<RadioAsset> {
    if (Object.keys(playParams).length === 0) throw new Error("amcore: empty radio playParams");
    const signal = opts instanceof AbortSignal ? opts : opts?.signal;
    const allowedKeyServers = opts instanceof AbortSignal ? undefined : opts?.allowedKeyServers;
    const targetUrl = `${RADIO_PLAY_ASSETS_URL}?${encodeRadioPlayParams(playParams)}`;
    const doc = await this.androidAmpRequest("GET", targetUrl, signal);
    const results = doc.results as Record<string, unknown> | undefined;
    const assets = (Array.isArray(results?.assets) ? results.assets : Array.isArray(doc.assets) ? doc.assets : []) as Record<string, unknown>[];
    const asset = assets[0];
    if (!asset) throw new CoreError("unavailable", "client.radioPlayAsset", "radio play/assets returned no playable assets");
    const hlsUrl = (typeof asset.url === "string" ? asset.url : typeof asset.hlsUrl === "string" ? asset.hlsUrl : "").trim();
    const keyServerUrl = typeof asset.keyServerUrl === "string" ? asset.keyServerUrl.trim() : "";
    let certUrl = extractRadioCertUrl(asset);
    const rawQp = asDict(asset.keyServerQueryParameters);

    if (!hlsUrl.startsWith("https://")) throw new Error("amcore: radio play/assets returned no valid HLS URL");

    let hasDrm = true;
    if (keyServerUrl) {
      if (!isAllowedRadioKeyServer(keyServerUrl, allowedKeyServers)) {
        throw new Error(`amcore: unsupported radio key server "${keyServerUrl}"`);
      }
      if (!isAllowedRadioCertUrl(certUrl)) {
        throw new Error("amcore: radio play/assets returned no valid FPS cert URL");
      }
    } else if (playParams.hasDrm === false) {
      hasDrm = false;
      certUrl = "";
    } else {
      throw new Error(`amcore: unsupported radio key server ""`);
    }

    return {
      hlsUrl,
      keyServerUrl,
      certUrl,
      hasDrm,
      keyServerQueryParameters: rawQp ? { ...rawQp } : undefined,
      raw: { ...asset },
    };
  }

  async radioCertificate(certUrl: string, signal?: AbortSignal): Promise<Uint8Array> {
    const trimmed = certUrl.trim();
    if (!isAllowedRadioCertUrl(trimmed)) throw new Error("amcore: radio FPS cert URL must be an allowed https endpoint");
    const cached = this.radioCerts.get(trimmed);
    if (cached) return cached;
    const resp = await fetchDirectWithFallback({
      label: "radio-fps-cert",
      url: trimmed,
      directHttp: this.directHttp,
      fallbackHttp: this.http,
      fallbackHeaders: { "User-Agent": this.userAgent, Accept: "*/*" },
      signal,
    });
    if (resp.body.byteLength === 0 || resp.body[0] !== 0x30) {
      throw new Error("amcore: radio FPS cert is not valid DER");
    }
    await selectLeafCert(resp.body);
    this.radioCerts.set(trimmed, resp.body);
    return resp.body;
  }

  async fetchRadioKey(
    keyUri: string,
    certUrlOrDer: string | Uint8Array,
    opts?: {
      keyServerUrl?: string;
      event?: string;
      stationId?: string;
      queryParameters?: Record<string, unknown>;
      allowedKeyServers?: readonly string[];
      signal?: AbortSignal;
    },
  ): Promise<FairPlayKey> {
    const keyServerUrl = opts?.keyServerUrl?.trim() || RADIO_FPS_URL;
    if (!isAllowedRadioKeyServer(keyServerUrl, opts?.allowedKeyServers)) {
      throw new Error(`amcore: unsupported radio key server "${keyServerUrl}"`);
    }
    const isLinearEndpoint = keyServerUrl.endsWith("/v1/radio/streaming-key-delivery");
    if (isLinearEndpoint && !isRadioKeyUri(keyUri)) {
      throw new Error(`amcore: radio key URI must start with skd://linear/`);
    }
    if (!keyUri.startsWith("skd://")) {
      throw new Error(`amcore: radio key URI must start with skd://`);
    }
    const certDer =
      certUrlOrDer instanceof Uint8Array
        ? certUrlOrDer
        : await this.radioCertificate(certUrlOrDer, opts?.signal);
    const spc = await buildSPC(certDer, keyUri, 0n);
    const fmt = radioLicenseFormat(keyServerUrl);
    const payload = buildRadioLicensePayload(spc.data, keyUri, {
      keyServerUrl,
      event: opts?.event,
      keySystem: RADIO_KEY_SYSTEM,
      stationId: opts?.stationId,
      queryParameters: opts?.queryParameters,
    });
    const resp = await this.storeRequest(
      "POST",
      keyServerUrl,
      { "Content-Type": "application/json", Accept: "*/*" },
      utf8(payload),
      opts?.signal,
    );
    if (resp.status !== 200) {
      const sf = classifySessionFailure(resp.status);
      if (sf) throw sessionExpiredError("client.fetchRadioKey", sf);
      throw new Error(`amcore: radio streaming-key-delivery HTTP ${resp.status}`);
    }
    const doc = JSON.parse(fromUtf8(resp.body)) as Record<string, unknown>;
    const sf = classifySessionFailure(resp.status, doc);
    if (sf) throw sessionExpiredError("client.fetchRadioKey", sf);
    const ckc = extractRadioLicenseCkc(doc, fmt);
    const unwrapped = unwrapCkcAny(ckc, spc.materials.r1, spc.materials.antiReplaySeed, spc.materials.sk);
    return createFairPlayKey(unwrapped.key, unwrapped.iv, keyUri, ckc);
  }

  // --- WebPlayback, Widevine/PlayReady License, MV FairPlay Key, and Classic Dispatch ---

  private ensureWebAmpClient(): AmpApiClient {
    if (!this.webAmpClient) {
      this.webAmpClient = new AmpApiClient({
        http: this.http,
        onMediaUserTokenRejected: async (_rejected, sig) => {
          const refreshed = await this.ampTokens(true, sig);
          return refreshed.mediaUserToken;
        },
      });
    }
    return this.webAmpClient;
  }

  /**
   * Resolves WebPlayback manifest metadata (`hls-playlist-url` for music videos or
   * legacy `28:ctrp256` AAC-LC) with single automatic `mediaUserToken` refresh retry.
   */
  async webPlayback(adamId: string, signal?: AbortSignal): Promise<WebPlaybackResult> {
    const cleanId = adamId.trim();
    if (!cleanId) {
      throw new CoreError("unsupported", "client.webPlayback", "adamId is required");
    }
    const amp = this.ensureWebAmpClient();
    let rejectedVersion: number | undefined;
    for (let attempt = 0; attempt < 2; attempt++) {
      const mut = await this.mediaUserToken(attempt > 0, signal, rejectedVersion);
      const usedVersion = this.tokenVersion;
      try {
        return await amp.getWebPlayback(mut, cleanId, signal);
      } catch (err) {
        if (attempt === 0 && err instanceof CoreError && err.code === "sessionExpired") {
          rejectedVersion = usedVersion;
          continue;
        }
        throw err;
      }
    }
    throw new CoreError("sessionExpired", "client.webPlayback", "webPlayback mediaUserToken retries exhausted");
  }

  /**
   * Exchanges a Widevine, PlayReady, or FairPlay challenge against Apple's
   * `acquireWebPlaybackLicense` endpoint using this account's `mediaUserToken`.
   */
  async acquireWebPlaybackLicense(opts: {
    adamId: string;
    keySystem: string;
    keyUri: string;
    challenge: Uint8Array | string;
    isLibrary?: boolean;
    userInitiated?: boolean;
    signal?: AbortSignal;
  }): Promise<WebPlaybackLicenseResult> {
    const amp = this.ensureWebAmpClient();
    let rejectedVersion: number | undefined;
    for (let attempt = 0; attempt < 2; attempt++) {
      const mut = await this.mediaUserToken(attempt > 0, opts.signal, rejectedVersion);
      const usedVersion = this.tokenVersion;
      try {
        return await amp.acquireWebPlaybackLicense(mut, opts);
      } catch (err) {
        if (attempt === 0 && err instanceof CoreError && err.code === "sessionExpired") {
          rejectedVersion = usedVersion;
          continue;
        }
        throw err;
      }
    }
    throw new CoreError(
      "sessionExpired",
      "client.acquireWebPlaybackLicense",
      "acquireWebPlaybackLicense mediaUserToken retries exhausted",
    );
  }

  /**
   * Acquires and unwraps a FairPlay content key for an Enhanced HLS music video track
   * (supporting both ExtendedCK video payloads and standard EncryptedCK audio tracks).
   */
  async acquireFairPlayMusicVideoKey(
    adamId: string,
    keyUri: string,
    opts?: {
      keyServerUrl?: string;
      keyCertUrl?: string;
      certDer?: Uint8Array;
      signal?: AbortSignal;
    },
  ): Promise<FairPlayKey> {
    const cleanId = adamId.trim();
    const cleanUri = keyUri.trim();
    if (!cleanId || !cleanUri) {
      throw new CoreError("unsupported", "client.acquireFairPlayMusicVideoKey", "adamId and keyUri are required");
    }
    const keyServerUrl = opts?.keyServerUrl?.trim() || DEFAULT_MV_FPS_LICENSE_URL;
    if (!isAllowedRadioKeyServer(keyServerUrl)) {
      throw new CoreError(
        "unsupported",
        "client.acquireFairPlayMusicVideoKey",
        `unsupported FairPlay key server "${keyServerUrl}"`,
      );
    }
    const keyCertUrl = opts?.keyCertUrl?.trim() || "";
    if (keyCertUrl && !isAllowedRadioCertUrl(keyCertUrl)) {
      throw new CoreError(
        "unsupported",
        "client.acquireFairPlayMusicVideoKey",
        `unsupported FairPlay certificate URL "${keyCertUrl}"`,
      );
    }

    let certDer = opts?.certDer && opts.certDer.byteLength > 0 ? opts.certDer : undefined;
    if (!certDer && keyCertUrl) {
      try {
        certDer = await this.radioCertificate(keyCertUrl, opts?.signal);
      } catch (err) {
        if (opts?.signal?.aborted) throw err;
        // Fall back to default FPS certificate bundle.
      }
    }
    if (!certDer) {
      certDer = await this.fpsCertificate(undefined, { signal: opts?.signal });
    }
    return this.fetchRadioKey(cleanUri, certDer, {
      keyServerUrl,
      stationId: cleanId,
      signal: opts?.signal,
    });
  }

  /**
   * Dispatches `adamId` for Classic non-fragmented assets (`.m4p` / `.m4v`), auto-bootstraps
   * the account's `subKeyBag` seed if needed, and derives plaintext AES-128 keys/IVs for each track.
   */
  async classicDispatch(
    adamId: string,
    opts?: {
      media?: "audio" | "video" | "all";
      includeSubtitles?: boolean;
      signal?: AbortSignal;
    },
  ): Promise<ClassicDispatchResult> {
    const cleanId = adamId.trim();
    if (!cleanId) {
      throw new CoreError("unsupported", "client.classicDispatch", "adamId is required");
    }
    const media = opts?.media ?? "all";
    const includeSubtitles = opts?.includeSubtitles ?? true;
    const needsSeed =
      !this.classicSeedContext.hasAccountMaterial && !this.classicSeedContext.fallbackSeed;
    let res = await this.dispatch(cleanId, { bootstrap: needsSeed, signal: opts?.signal });
    let rawAssets = res.classicAssets ?? [];
    if (rawAssets.length === 0) {
      throw new CoreError("unavailable", "client.classicDispatch", `no Classic assets returned for ${cleanId}`);
    }
    if (!needsSeed && !this.classicSeedContext.hasAccountMaterial && !this.classicSeedContext.fallbackSeed) {
      res = await this.dispatch(cleanId, { bootstrap: true, signal: opts?.signal });
      rawAssets = res.classicAssets ?? rawAssets;
    }
    const filtered = rawAssets.filter((asset) => {
      if (media === "video") return asset.isVideo;
      if (media === "audio") return !asset.isVideo;
      return true;
    });
    if (filtered.length === 0) {
      throw new CoreError(
        "unavailable",
        "client.classicDispatch",
        `no Classic ${media} assets returned for ${cleanId}`,
      );
    }
    const resolved: ClassicResolvedAsset[] = [];
    let lastErr: unknown;
    for (const asset of filtered) {
      if (!asset.url || !asset.sinfs || asset.sinfs.length === 0) continue;
      try {
        const keys = deriveAssetKeys(asset.sinfs, {
          isVideo: asset.isVideo,
          includeSubtitles,
          seedContext: this.classicSeedContext,
        });
        if (Object.keys(keys).length > 0) {
          resolved.push({ asset, keys });
        }
      } catch (err) {
        lastErr = err;
      }
    }
    if (resolved.length === 0) {
      if (lastErr instanceof Error) throw lastErr;
      throw new CoreError("unavailable", "client.classicDispatch", `failed to derive Classic keys for ${cleanId}`);
    }
    return {
      adamId: cleanId,
      title: res.metadata.title || "",
      cdnHeaders: { "User-Agent": this.userAgent },
      assets: resolved,
    };
  }

  // --- Remote Device Slot Management (3058 recovery) ---

  async listDeviceSlots(signal?: AbortSignal): Promise<DeviceSlotList> {
    const bag = await this.loadBag(signal).catch(() => undefined);
    const sap = bag ? await this.ensureSAP(signal).catch(() => undefined) : undefined;
    return listDeviceSlots(this.http, this.device, this.session, { bag, sap, signal });
  }

  async removeDeviceSlot(guid: string, signal?: AbortSignal): Promise<void> {
    const bag = await this.loadBag(signal).catch(() => undefined);
    const sap = bag ? await this.ensureSAP(signal).catch(() => undefined) : undefined;
    return removeDeviceSlot(this.http, this.device, this.session, guid, { bag, sap, signal });
  }
}
