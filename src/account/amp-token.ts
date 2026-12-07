// Pure-TS port of amcore-hiro-go/account/amp_token.go:
// Signed-actions /apiToken -> unsigned createMusicToken AMP token exchange & JWT expiry utilities.

import { assertAllowedCredentialURL, type HttpClient } from "../net/http.js";
import type { DeviceProfileFile, StoreSessionFile } from "../store/types.js";
import { fromB64, fromUtf8, toB64, utf8 } from "../util/bytes.js";
import type { PlistDict } from "../util/plist.js";
import { machineIDHeaderFromState, otpHeaderFromState } from "./adi.js";
import { DEFAULT_AGENT, DEFAULT_STOREFRONT, STORE_BAG_URL, decodePlistOrJSON } from "./provisioning.js";
import { openSAPSession, type SAPSession } from "./sap.js";
import { classifySessionFailure, sessionExpiredError } from "./session-status.js";

export const SF_API_TOKEN_BASE_URL = "https://sf-api-token-service.itunes.apple.com/apiToken";
export const AMP_TOKEN_URL = "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/createMusicToken";
export const DEFAULT_CLIENT_ID = "musicAndroid";
export const DEFAULT_BUNDLE_ID = "com.apple.android.music";
export const DEFAULT_TOKEN_EXPIRY_SKEW_SEC = 300;

const DEFAULT_API_TOKEN_SIGNED_HEADERS = [
  "x-apple-store-front",
  "x-apple-client-application",
  "x-request-timestamp",
  "x-apple-amd-m",
  "x-dsid",
];
const DEFAULT_API_TOKEN_SIGNED_FIELDS = ["clientId"];

export interface AMPTokens {
  apiToken: string;
  mediaUserToken: string;
  apiTokenExpiresAt: number;
  acquiredAt: number;
}

export function parseJwtExp(token: string): number | undefined {
  const parts = token.split(".");
  if (parts.length !== 3) return undefined;
  try {
    const raw = fromUtf8(fromB64(parts[1]!));
    const claims = JSON.parse(raw) as { exp?: unknown };
    if (typeof claims.exp === "number" && Number.isFinite(claims.exp) && claims.exp > 0) {
      return claims.exp;
    }
  } catch {
    // ignore malformed JWT
  }
  return undefined;
}

export function isApiTokenFresh(
  token: string | undefined,
  expiresAt?: number,
  nowSec = Date.now() / 1000,
  skewSec = DEFAULT_TOKEN_EXPIRY_SKEW_SEC,
): boolean {
  const trimmed = token?.trim() ?? "";
  if (!trimmed) return false;
  let exp = expiresAt && expiresAt > 0 ? expiresAt : undefined;
  if (exp === undefined) {
    exp = parseJwtExp(trimmed);
    if (exp === undefined) return true;
  }
  return exp > nowSec + Math.max(0, skewSec);
}

function toStringList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw.map((x) => String(x));
}

function signedActionsSpec(
  bag: PlistDict | undefined,
  rawUrl: string,
  section = "apiToken",
): { headers: string[]; fields: string[] } {
  let lastComponent = section;
  try {
    const u = new URL(rawUrl);
    const trimmed = u.pathname.replace(/\/+$/, "");
    if (trimmed) {
      const idx = trimmed.lastIndexOf("/");
      lastComponent = idx >= 0 ? trimmed.slice(idx + 1) : trimmed;
    }
  } catch {
    // fallback to section
  }
  const sa = bag?.["signed-actions"];
  if (sa && typeof sa === "object" && !Array.isArray(sa)) {
    const sec = (sa as PlistDict)[section];
    if (sec && typeof sec === "object" && !Array.isArray(sec)) {
      const entry = (sec as PlistDict)[lastComponent];
      if (entry && typeof entry === "object" && !Array.isArray(entry)) {
        const d = entry as PlistDict;
        return {
          headers: toStringList(d.headers),
          fields: toStringList(d.fields),
        };
      }
    }
  }
  return {
    headers: DEFAULT_API_TOKEN_SIGNED_HEADERS,
    fields: DEFAULT_API_TOKEN_SIGNED_FIELDS,
  };
}

/**
 * Builds the SAP/Mescal signed-actions payload by concatenating trimmed header values
 * and query parameter values in bag-specified order without separators.
 */
export function buildSignedActionsPayload(
  bag: PlistDict | undefined,
  rawUrl: string,
  headers: Record<string, string>,
  section = "apiToken",
): Uint8Array {
  const { headers: specHeaders, fields: specFields } = signedActionsSpec(bag, rawUrl, section);
  const lower = new Map<string, string>();
  for (const [k, v] of Object.entries(headers)) {
    lower.set(k.toLowerCase(), v);
  }
  let searchParams: URLSearchParams | undefined;
  try {
    searchParams = new URL(rawUrl).searchParams;
  } catch {
    // ignore invalid URL
  }
  let out = "";
  for (const h of specHeaders) {
    const val = lower.get(h.toLowerCase());
    if (val !== undefined) out += val.trim();
  }
  if (searchParams) {
    for (const f of specFields) {
      const val = searchParams.get(f);
      if (val !== null) out += val;
    }
  }
  return utf8(out);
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

export interface ExchangeAMPTokensOptions {
  bag?: PlistDict;
  sap?: SAPSession;
  clientId?: string;
  version?: number;
  bundleId?: string;
  bundleVersion?: string;
  signal?: AbortSignal;
}

async function ensureBag(
  http: HttpClient,
  existing: PlistDict | undefined,
  ua: string,
  storefront: string,
  signal?: AbortSignal,
): Promise<PlistDict> {
  if (existing && Object.keys(existing).length > 0) return existing;
  const resp = await http.do({
    method: "GET",
    url: STORE_BAG_URL,
    headers: {
      "User-Agent": ua,
      "X-Apple-Store-Front": storefront,
      "Accept-Language": "en-US",
    },
    signal,
  });
  if (resp.status !== 200) throw new Error(`account: load bag HTTP ${resp.status}`);
  return decodePlistOrJSON(resp.body);
}

/**
 * Full Android step-6 / step-7 AMP token exchange:
 * openSAPSession -> GET /apiToken (signed-actions) -> POST /createMusicToken (unsigned).
 */
export async function acquireAMPTokens(
  http: HttpClient,
  device: DeviceProfileFile,
  session: StoreSessionFile,
  opts?: ExchangeAMPTokensOptions,
): Promise<AMPTokens> {
  const storefront = session.storefront || device.storefront || DEFAULT_STOREFRONT;
  const ua = session.userAgent || DEFAULT_AGENT;
  const bag = await ensureBag(http, opts?.bag, ua, storefront, opts?.signal);
  const sapHeaders: Record<string, string> = {
    "User-Agent": ua,
    "Accept-Language": "en-US",
    "X-Apple-Store-Front": storefront,
    "X-Apple-AMD-M": machineIDHeaderFromState(device.state),
    "X-Apple-AMD": otpHeaderFromState(device.state, Math.floor(Date.now() / 1000)),
  };
  const sap = opts?.sap ?? (await openSAPSession(http, bag, sapHeaders, opts?.signal));
  const clientId = opts?.clientId || DEFAULT_CLIENT_ID;
  const version = opts?.version && opts.version > 0 ? opts.version : 1;

  // Step 1: GET /apiToken signed with SAP signed-actions.
  let apiBase = SF_API_TOKEN_BASE_URL;
  const bagApi = bag?.["sf-api-token-service-url"];
  if (typeof bagApi === "string" && bagApi.startsWith("https://")) apiBase = bagApi;
  const apiUrl = `${apiBase}?clientId=${encodeURIComponent(clientId)}&version=${version}`;
  assertAllowedCredentialURL(apiUrl);

  const nowSec = Math.floor(Date.now() / 1000);
  const mid = machineIDHeaderFromState(device.state);
  const otp = otpHeaderFromState(device.state, nowSec);
  const dsid = String(session.dsid);

  const signHeaders: Record<string, string> = {
    "X-Apple-Store-Front": storefront,
    "X-Apple-AMD-M": mid,
    "X-Dsid": dsid,
  };
  const signPayload = buildSignedActionsPayload(bag, apiUrl, signHeaders, "apiToken");
  const sig = sap.sign(signPayload);

  const apiHeaders: Record<string, string> = {
    "User-Agent": ua,
    "Accept": "*/*",
    "Accept-Language": "en-US",
    "X-Apple-Store-Front": storefront,
    "X-Apple-AMD-M": mid,
    "X-Apple-AMD": otp,
    "X-Dsid": dsid,
    "X-Token": session.passwordToken,
    "X-Apple-ActionSignature": toB64(sig),
  };
  const apiCookie = cookieHeaderForUrl(session.cookies, apiUrl);
  if (apiCookie) apiHeaders["Cookie"] = apiCookie;

  const apiResp = await http.do({ method: "GET", url: apiUrl, headers: apiHeaders, signal: opts?.signal });
  if (apiResp.status !== 200) {
    const sf = classifySessionFailure(apiResp.status);
    if (sf) throw sessionExpiredError("account.apiToken", sf);
    throw new Error(`account: apiToken HTTP ${apiResp.status}`);
  }
  const apiDoc = JSON.parse(fromUtf8(apiResp.body)) as { token?: unknown };
  const apiToken = typeof apiDoc.token === "string" ? apiDoc.token.trim() : "";
  if (!apiToken) throw new Error("account: apiToken returned no token");

  // Step 2: POST /createMusicToken (unsigned).
  let mutUrl = AMP_TOKEN_URL;
  const bagMut = bag?.["createMusicToken"];
  if (typeof bagMut === "string" && bagMut.startsWith("https://")) mutUrl = bagMut;
  assertAllowedCredentialURL(mutUrl);

  const guid = session.guid || device.guid;
  const mutBody = utf8(
    JSON.stringify({
      guid,
      assertion: apiToken,
      "tcc-acceptance-date": String(Date.now()),
    }),
  );
  const mutHeaders: Record<string, string> = {
    "User-Agent": ua,
    "Content-Type": "application/json; charset=UTF-8",
    "Accept": "application/json",
    "Accept-Language": "en-US",
    "X-Apple-Store-Front": storefront,
    "X-Apple-AMD-M": mid,
    "X-Apple-AMD": otpHeaderFromState(device.state, Math.floor(Date.now() / 1000)),
    "X-Dsid": dsid,
    "X-Token": session.passwordToken,
    "X-Apple-Requesting-Bundle-Id": opts?.bundleId || DEFAULT_BUNDLE_ID,
    "X-Apple-Requesting-Bundle-Version": opts?.bundleVersion || DEFAULT_AGENT,
  };
  const mutCookie = cookieHeaderForUrl(session.cookies, mutUrl);
  if (mutCookie) mutHeaders["Cookie"] = mutCookie;

  const mutResp = await http.do({
    method: "POST",
    url: mutUrl,
    headers: mutHeaders,
    body: mutBody,
    signal: opts?.signal,
  });
  if (mutResp.status !== 200) {
    const sf = classifySessionFailure(mutResp.status);
    if (sf) throw sessionExpiredError("account.createMusicToken", sf);
    throw new Error(`account: createMusicToken HTTP ${mutResp.status}`);
  }
  const mutDoc = decodePlistOrJSON(mutResp.body) as Record<string, unknown>;
  let mediaUserToken = typeof mutDoc.token === "string" ? mutDoc.token.trim() : "";
  if (!mediaUserToken) {
    for (const [k, v] of Object.entries(mutDoc)) {
      if (k.endsWith("_token") && typeof v === "string" && v.trim()) {
        mediaUserToken = v.trim();
        break;
      }
    }
  }
  if (!mediaUserToken) {
    const sf = classifySessionFailure(mutResp.status, mutDoc);
    if (sf) throw sessionExpiredError("account.createMusicToken", sf);
    throw new Error("account: createMusicToken returned no token");
  }

  return {
    apiToken,
    mediaUserToken,
    apiTokenExpiresAt: parseJwtExp(apiToken) ?? 0,
    acquiredAt: Date.now() / 1000,
  };
}
