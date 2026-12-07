// Single-account native Apple Music protocol Client (aligned with amcore-hiro-go/client.go).
// Orchestrates Store subPlaybackDispatch, FairPlay SPC/CKC, AMP token exchange,
// subscription leases, live radio linear keys, and remote device slot management.

import { machineIDHeaderFromState, otpHeaderFromState } from "./account/adi.js";
import {
  DEFAULT_TOKEN_EXPIRY_SKEW_SEC,
  acquireAMPTokens,
  isApiTokenFresh,
  type AMPTokens,
} from "./account/amp-token.js";
import { DEFAULT_AGENT, DEFAULT_STOREFRONT, STORE_BAG_URL, decodePlistOrJSON } from "./account/provisioning.js";
import { openSAPSession, type SAPSession } from "./account/sap.js";
import { classifySessionFailure, isDeviceLimitDoc, sessionExpiredError } from "./account/session-status.js";
import { listDeviceSlots, removeDeviceSlot, type DeviceSlotList } from "./account/slots.js";
import { SYNC_TYPE_LEASE, SYNC_TYPE_TRACK, generateSBSync, machineID18FromGUID } from "./fairplay/primitives.js";
import { buildSPC, selectLeafCert, unwrapCKC } from "./fairplay/spc.js";
import { createFairPlayKey, type FairPlayKey } from "./keystore.js";
import {
  LEASE_ACTION_DOWNLOAD,
  LEASE_ACTION_RENEW,
  LEASE_ACTION_START,
  decodeLeaseBody,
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
  RADIO_PLAY_ASSETS_URL,
  encodeRadioPlayParams,
  extractRadioCertUrl,
  isRadioKeyUri,
  normalizeStationId,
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
  fpsCertUrl: string;
  metadata: DispatchTrackMetadata;
  raw: PlistDict;
  inlineCkc?: Uint8Array;
}

export interface ClientOptions {
  /** Control-plane HTTP client (PureTsWispHttpClient in browser, NodeHttpClient in Node). */
  http: HttpClient;
  /** Optional direct browser fetch() client for public CDN assets (FPS cert, covers, media). */
  directHttp?: HttpClient;
  /** Callback invoked whenever cached AMP tokens on session are refreshed. */
  onSessionUpdated?: (session: StoreSessionFile) => Promise<void> | void;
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
  private readonly onSessionUpdated?: (session: StoreSessionFile) => Promise<void> | void;

  private bag?: PlistDict;
  private sap?: SAPSession;
  private certDer?: Uint8Array;
  private certUrlCached = "";
  private readonly radioCerts = new Map<string, Uint8Array>();
  private ampTokenFlight: Promise<AMPTokens> | null = null;

  constructor(device: DeviceProfileFile, session: StoreSessionFile, opts: ClientOptions) {
    this.device = device;
    this.session = session;
    this.http = opts.http;
    this.directHttp = opts.directHttp;
    this.onSessionUpdated = opts.onSessionUpdated;
  }

  get effectiveGuid(): string {
    return this.session.guid || this.device.guid;
  }

  get storefront(): string {
    return this.session.storefront || this.device.storefront || DEFAULT_STOREFRONT;
  }

  get userAgent(): string {
    return this.session.userAgent || DEFAULT_AGENT;
  }

  baseHeaders(): Record<string, string> {
    const now = Math.floor(Date.now() / 1000);
    return {
      "User-Agent": this.userAgent,
      "Accept-Language": "en-US",
      "X-Apple-Store-Front": this.storefront,
      "X-Apple-AMD-M": machineIDHeaderFromState(this.device.state),
      "X-Apple-AMD": otpHeaderFromState(this.device.state, now),
    };
  }

  async loadBag(signal?: AbortSignal): Promise<PlistDict> {
    if (this.bag) return this.bag;
    const resp = await this.http.do({
      method: "GET",
      url: STORE_BAG_URL,
      headers: {
        "User-Agent": this.userAgent,
        "X-Apple-Store-Front": this.storefront,
        "Accept-Language": "en-US",
      },
      signal,
    });
    if (resp.status !== 200) throw new Error(`amcore: load bag HTTP ${resp.status}`);
    this.bag = decodePlistOrJSON(resp.body);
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
    return this.http.do({ method, url, headers, body, signal });
  }

  async dispatch(
    adamId: string,
    opts?: { signal?: AbortSignal; onTrace?: (entry: RouteTraceEntry) => void },
  ): Promise<DispatchResult> {
    const dsid = BigInt(String(this.session.dsid));
    const guid = this.effectiveGuid;
    const pkt = generateSBSync(
      dsid,
      SYNC_TYPE_TRACK,
      fromHex(this.device.state.profile_data),
      machineID18FromGUID(guid),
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
      label: "dispatch",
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
    const doc = plistDecodeDict(resp.body);
    if (isDeviceLimitDoc(doc as Record<string, unknown>)) {
      throw new CoreError("deviceLimitReached", "client.dispatch", "device slot limit reached (3058)", {
        failureType: "3058",
      });
    }
    const sf = classifySessionFailure(200, doc as Record<string, unknown>);
    if (sf) throw sessionExpiredError("client.dispatch", sf);

    const list = doc.songList;
    const first = Array.isArray(list) ? asDict(list[0]) : undefined;
    if (!first) {
      throw new CoreError(
        "unavailable",
        "client.dispatch",
        `subPlaybackDispatch returned no songList (status=${String(doc.status)} failureType=${String(doc.failureType)})`,
      );
    }

    let masterUrl = "";
    for (const k of ["mp-hls-playlist-url", "hls-playlist-url"]) {
      const v = asStr(first[k]);
      if (v) {
        masterUrl = v;
        break;
      }
    }
    if (!masterUrl && Array.isArray(first.assets)) {
      for (const a of first.assets) {
        const u = asStr(asDict(a)?.URL);
        if (u) {
          masterUrl = u;
          break;
        }
      }
    }
    if (!masterUrl) {
      throw new CoreError("unavailable", "client.dispatch", "subPlaybackDispatch returned no HLS playlist URL");
    }

    const fpsCertUrl =
      asStr(first["mp-hls-key-cert-url"]) ?? asStr(first["hls-key-cert-url"]) ?? FPS_CERT_URL;
    const ckc = asStr(first.ckc);

    return {
      masterUrl,
      fpsCertUrl,
      metadata: extractTrackMetadata(first, adamId),
      raw: doc,
      inlineCkc: ckc ? fromB64(ckc) : undefined,
    };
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
    opts?: { certUrl?: string; signal?: AbortSignal; onTrace?: (entry: RouteTraceEntry) => void },
  ): Promise<FairPlayKey> {
    const cert = await this.fpsCertificate(opts?.certUrl, opts);
    const spc = await buildSPC(cert, keyUri, BigInt(adamId || "0"));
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
      throw new CoreError("unavailable", "client.fetchKey", `/music/fps rejected SPC status=${doc.status} errorCode=${String(doc.errorCode)}`);
    }
    if (!doc.ckc) throw new Error("/music/fps reply missing ckc");
    const ckc = fromB64(doc.ckc);
    const unwrapped = unwrapCKC(ckc, spc.materials.r1, spc.materials.antiReplaySeed, spc.materials.sk);
    return createFairPlayKey(unwrapped.key, unwrapped.iv, keyUri, ckc);
  }

  // --- AMP Tokens (signed-actions /apiToken -> createMusicToken) ---

  async ampTokens(forceRefresh = false, signal?: AbortSignal): Promise<AMPTokens> {
    if (
      !forceRefresh &&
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
    if (this.ampTokenFlight) return this.ampTokenFlight;
    this.ampTokenFlight = (async () => {
      try {
        const bag = await this.loadBag(signal);
        const sap = await this.ensureSAP(signal);
        const fresh = await acquireAMPTokens(this.http, this.device, this.session, { bag, sap, signal });
        this.session.apiToken = fresh.apiToken;
        this.session.apiTokenExpiresAt = fresh.apiTokenExpiresAt;
        this.session.mediaUserToken = fresh.mediaUserToken;
        this.session.ampAcquiredAt = fresh.acquiredAt;
        await this.onSessionUpdated?.(this.session);
        return fresh;
      } finally {
        this.ampTokenFlight = null;
      }
    })();
    return this.ampTokenFlight;
  }

  async mediaUserToken(forceRefresh = false, signal?: AbortSignal): Promise<string> {
    const t = await this.ampTokens(forceRefresh, signal);
    return t.mediaUserToken;
  }

  async developerToken(forceRefresh = false, signal?: AbortSignal): Promise<string> {
    const t = await this.ampTokens(forceRefresh, signal);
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

  // --- Live Radio Linear FairPlay ---

  private async androidAmpGet(rawUrl: string, signal?: AbortSignal): Promise<Record<string, unknown>> {
    assertAllowedCredentialURL(rawUrl);
    for (let attempt = 0; attempt < 2; attempt++) {
      const tokens = await this.ampTokens(attempt > 0, signal);
      const resp = await this.http.do({
        method: "GET",
        url: rawUrl,
        headers: {
          Authorization: `Bearer ${tokens.apiToken}`,
          "Media-User-Token": tokens.mediaUserToken,
          "User-Agent": this.userAgent,
          Accept: "application/json",
        },
        signal,
      });
      if ((resp.status === 401 || resp.status === 403) && attempt === 0) continue;
      if (resp.status !== 200) throw new Error(`amcore: radio AMP HTTP ${resp.status}`);
      return JSON.parse(fromUtf8(resp.body)) as Record<string, unknown>;
    }
    throw new CoreError("sessionExpired", "client.radioAmp", "radio AMP authentication failed");
  }

  async radioStation(stationInput: string, storefront = "us", signal?: AbortSignal): Promise<RadioStationInfo> {
    const { stationId, storefront: urlSf } = normalizeStationId(stationInput);
    const sf = (storefront.trim().toLowerCase() || urlSf || "us").slice(0, 2);
    const url = `https://amp-api.music.apple.com/v1/catalog/${encodeURIComponent(sf)}/stations/${encodeURIComponent(stationId)}`;
    const doc = await this.androidAmpGet(url, signal);
    const data = Array.isArray(doc.data) ? doc.data : [];
    const entry = data[0] as Record<string, unknown> | undefined;
    const attrs = entry?.attributes as Record<string, unknown> | undefined;
    const playParams = attrs?.playParams as Record<string, unknown> | undefined;
    if (!entry || !attrs || !playParams) {
      throw new CoreError("unavailable", "client.radioStation", `radio station ${stationId} missing playParams`);
    }
    const art = attrs.artwork as Record<string, unknown> | undefined;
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
    };
  }

  async radioPlayAsset(playParams: Record<string, unknown>, signal?: AbortSignal): Promise<RadioAsset> {
    if (Object.keys(playParams).length === 0) throw new Error("amcore: empty radio playParams");
    const targetUrl = `${RADIO_PLAY_ASSETS_URL}?${encodeRadioPlayParams(playParams)}`;
    const doc = await this.androidAmpGet(targetUrl, signal);
    const results = doc.results as Record<string, unknown> | undefined;
    const assets = (Array.isArray(results?.assets) ? results.assets : Array.isArray(doc.assets) ? doc.assets : []) as Record<string, unknown>[];
    const asset = assets[0];
    if (!asset) throw new CoreError("unavailable", "client.radioPlayAsset", "radio play/assets returned no playable assets");
    const hlsUrl = (typeof asset.url === "string" ? asset.url : typeof asset.hlsUrl === "string" ? asset.hlsUrl : "").trim();
    const keyServerUrl = typeof asset.keyServerUrl === "string" ? asset.keyServerUrl.trim() : "";
    const certUrl = extractRadioCertUrl(asset);
    if (!hlsUrl.startsWith("https://")) throw new Error("amcore: radio play/assets returned no valid HLS URL");
    if (keyServerUrl !== RADIO_FPS_URL) throw new Error(`amcore: unsupported radio key server "${keyServerUrl}"`);
    if (!certUrl.startsWith("https://")) throw new Error("amcore: radio play/assets returned no valid FPS cert URL");
    return { hlsUrl, keyServerUrl, certUrl, raw: { ...asset } };
  }

  async radioCertificate(certUrl: string, signal?: AbortSignal): Promise<Uint8Array> {
    const trimmed = certUrl.trim();
    if (!trimmed.startsWith("https://")) throw new Error("amcore: radio FPS cert URL must be https");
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
    opts?: { keyServerUrl?: string; event?: string; signal?: AbortSignal },
  ): Promise<FairPlayKey> {
    if (!isRadioKeyUri(keyUri)) {
      throw new Error(`amcore: radio key URI must start with skd://linear/`);
    }
    const keyServerUrl = opts?.keyServerUrl?.trim() || RADIO_FPS_URL;
    if (keyServerUrl !== RADIO_FPS_URL) {
      throw new Error(`amcore: unsupported radio key server "${keyServerUrl}"`);
    }
    const certDer =
      certUrlOrDer instanceof Uint8Array
        ? certUrlOrDer
        : await this.radioCertificate(certUrlOrDer, opts?.signal);
    const spc = await buildSPC(certDer, keyUri, 0n);
    const payload = JSON.stringify({
      challenge: toB64(spc.data),
      uri: keyUri,
      "key-system": RADIO_KEY_SYSTEM,
      event: opts?.event?.trim() || RADIO_DEFAULT_EVENT,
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
    if (typeof doc.status === "number" && doc.status !== 0) {
      const sf = classifySessionFailure(resp.status, doc);
      if (sf) throw sessionExpiredError("client.fetchRadioKey", sf);
      throw new CoreError(
        "unavailable",
        "client.fetchRadioKey",
        `radio streaming-key-delivery rejected SPC (status=${doc.status} errorCode=${String(doc.errorCode)})`,
      );
    }
    const encoded = (typeof doc.license === "string" ? doc.license : typeof doc.ckc === "string" ? doc.ckc : "").trim();
    if (!encoded) throw new Error("amcore: radio streaming-key-delivery returned no license CKC");
    const ckc = fromB64(encoded);
    const unwrapped = unwrapCKC(ckc, spc.materials.r1, spc.materials.antiReplaySeed, spc.materials.sk);
    return createFairPlayKey(unwrapped.key, unwrapped.iv, keyUri, ckc);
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
