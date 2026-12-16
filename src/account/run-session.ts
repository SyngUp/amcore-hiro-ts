// Pure-TS port of Hiro@e3e24da hiro/session.py pure serialization/sanitization helpers.

export const DEFAULT_SESSION_FILENAME = "session.json";
export const DEFAULT_COOKIE_DOMAIN = ".apple.com";
export const DEFAULT_RUN_STOREFRONT = "143441";
export const DEFAULT_RUN_AGENT = "Music/6.0 Android/14 model/Pixel 8 build/1447 (dt:66)";
export const SESSION_EXPIRED_CODES = new Set([
  "2002", "2019", "2034", "2042", "2059", "5000", "5002", "9006", "9610", "-5000", "401",
]);
export const NON_EXPIRED_SERVICE_CODES = new Set(["3058", "-29004", "-22947", "5113", "3077", "3046"]);
export const PLAYBACK_AUTH_CODES = new Set(["5113", "3077", "3046", "3006"]);

export const RELOGIN_GUIDANCE =
  "Session expired or invalid. Next: run `hiro login --email <email> --state <state> " +
  "--store-state <store_state>` to create a fresh session.json.";
export const INCOMPLETE_SESSION_GUIDANCE =
  "Session file is missing required fields (dsid or passwordToken). Next: run `hiro login --email <email> " +
  "--state <state> --store-state <store_state>` to generate a valid session.";

const HEX12_RE = /^[0-9a-fA-F]{12}$/;
const UUID36_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const SAFE_ACCOUNT_FLAG_KEYS = [
  "isDisabledAccount",
  "isRestrictedAccount",
  "isInBadCredit",
  "isInRestrictedRegion",
  "isManagedAccount",
  "underThirteen",
  "hasAgreedToTerms",
  "isInFamily",
  "hasSubscriptionFamilySharingEnabled",
] as const;
const SAFE_MUSIC_SUB_KEYS = [
  "status",
  "reason",
  "expirationDate",
  "isAutoRenewEnabled",
  "isInFreeTrial",
  "isInFreePeriod",
  "isFamilySubscription",
  "isPurchaser",
  "isActive",
  "isSubscribed",
  "active",
  "subscribed",
] as const;

export interface SessionCookie {
  name: string;
  value: string;
  domain: string;
  path: string;
  expires: unknown;
}

export interface AmpTokens {
  media_user_token: string;
  api_token: string;
  api_token_expires_at: number | null;
  acquired_at: number | null;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function normalizeCookies(rawCookies: unknown): SessionCookie[] {
  if (rawCookies === null || rawCookies === undefined) return [];
  let items: unknown;
  if (isRecord(rawCookies) && typeof (rawCookies as { toList?: unknown }).toList === "function") {
    items = (rawCookies as { toList: () => unknown }).toList();
  } else if (isRecord(rawCookies)) {
    if (Array.isArray(rawCookies.list)) {
      items = rawCookies.list;
    } else {
      items = Object.entries(rawCookies)
        .filter(([k]) => k)
        .map(([k, v]) => ({
          name: String(k),
          value: v === null || v === undefined ? "" : String(v),
          domain: DEFAULT_COOKIE_DOMAIN,
          path: "/",
          expires: null,
        }));
    }
  } else if (Array.isArray(rawCookies)) {
    items = rawCookies;
  } else {
    return [];
  }
  const out: SessionCookie[] = [];
  for (const item of items as unknown[]) {
    if (!isRecord(item)) continue;
    const name = item.name;
    if (typeof name !== "string" || !name) continue;
    const value = item.value;
    out.push({
      name,
      value: value === null || value === undefined ? "" : String(value),
      domain: typeof item.domain === "string" && item.domain ? item.domain : DEFAULT_COOKIE_DOMAIN,
      path: typeof item.path === "string" && item.path ? item.path : "/",
      expires: item.expires === undefined ? null : item.expires,
    });
  }
  return out;
}

export function extractSessionAmpTokens(data: unknown): AmpTokens {
  let rawMut: unknown;
  let rawApi: unknown;
  let rawExp: unknown;
  let rawAcq: unknown;
  if (isRecord(data)) {
    rawMut = data.mediaUserToken || data.media_user_token;
    rawApi = data.apiToken || data.api_token;
    rawExp = data.apiTokenExpiresAt;
    if (rawExp === undefined || rawExp === null) rawExp = data.api_token_expires_at;
    rawAcq = data.mediaUserTokenAcquiredAt;
    if (rawAcq === undefined || rawAcq === null) rawAcq = data.media_user_token_acquired_at;
  } else if (typeof data === "object" && data !== null) {
    const obj = data as Record<string, unknown>;
    rawMut = obj.media_user_token;
    rawApi = obj.api_token;
    rawExp = obj.api_token_expires_at;
    rawAcq = obj.media_user_token_acquired_at;
  }
  const mut = typeof rawMut === "string" && rawMut.trim() ? rawMut.trim() : "";
  const api = typeof rawApi === "string" && rawApi.trim() ? rawApi.trim() : "";
  const num = (v: unknown): number | null =>
    typeof v === "number" && Number.isFinite(v) && v > 0 ? v : null;
  return {
    media_user_token: mut,
    api_token: api,
    api_token_expires_at: num(rawExp),
    acquired_at: num(rawAcq),
  };
}

function parseEpochSeconds(value: unknown): number | null {
  if (value === null || value === undefined || typeof value === "boolean") return null;
  let num: number;
  if (typeof value === "number") num = value;
  else if (typeof value === "string") {
    const text = value.trim();
    if (!text) return null;
    num = Number(text);
    if (!Number.isFinite(num)) return null;
  } else return null;
  if (!Number.isFinite(num) || num <= 0) return null;
  if (num > 1e11) return num / 1000;
  return num;
}

export function sanitizeAccountFlags(raw: unknown): Record<string, boolean> {
  if (!isRecord(raw)) return {};
  const out: Record<string, boolean> = {};
  for (const key of SAFE_ACCOUNT_FLAG_KEYS) {
    const val = raw[key];
    if (typeof val === "boolean") out[key] = val;
  }
  return out;
}

export function sanitizeSubscriptionStatus(raw: unknown): Record<string, unknown> {
  if (!isRecord(raw)) return {};
  const out: Record<string, unknown> = {};
  const topStatus = raw.status;
  if ((typeof topStatus === "string" || typeof topStatus === "number") && typeof topStatus !== "boolean") {
    out.status = topStatus;
  }
  for (const key of [
    "isSubscribed", "isActive", "active", "subscribed", "isFamilySubscription", "isPurchaser",
  ]) {
    if (typeof raw[key] === "boolean") out[key] = raw[key];
  }
  if (raw.expirationDate !== null && raw.expirationDate !== undefined) {
    const exp = parseEpochSeconds(raw.expirationDate);
    if (exp !== null) out.expirationDate = Math.round(exp * 1000);
  }
  const musicBlock = raw.music;
  if (isRecord(musicBlock)) {
    const clean: Record<string, unknown> = {};
    for (const key of SAFE_MUSIC_SUB_KEYS) {
      const val = musicBlock[key];
      if (val === null || val === undefined) continue;
      if (typeof val === "boolean" || typeof val === "number") clean[key] = val;
      else if (typeof val === "string" && val.length <= 64 && !val.includes("@")) clean[key] = val;
    }
    if (Object.keys(clean).length) out.music = clean;
  }
  const family = raw.family;
  if (isRecord(family) && typeof family.hasFamily === "boolean") {
    out.family = { hasFamily: family.hasFamily };
  }
  const terms = raw.terms;
  if (Array.isArray(terms)) {
    const cleanTerms: Array<Record<string, unknown>> = [];
    for (const item of terms.slice(0, 4)) {
      if (!isRecord(item)) continue;
      const entry: Record<string, unknown> = {};
      if (typeof item.type === "string" && item.type.length <= 32) entry.type = item.type;
      for (const numKey of ["agreedToTerms", "latestTerms"]) {
        if (typeof item[numKey] === "number" && Number.isInteger(item[numKey])) entry[numKey] = item[numKey];
      }
      if (Object.keys(entry).length) cleanTerms.push(entry);
    }
    if (cleanTerms.length) out.terms = cleanTerms;
  }
  return out;
}

export interface BuildRunSessionOptions {
  guid?: string;
  machineId?: string;
  userAgent?: string;
  storefront?: string;
}

export function buildRunSession(session: unknown, opts: BuildRunSessionOptions = {}): Record<string, unknown> {
  let dsid = "";
  let passwordToken = "";
  let resolvedStorefront = "";
  let resolvedUa = "";
  let resolvedGuid = "";
  let resolvedMid = "";
  let cookies: SessionCookie[];
  let rawSubStatus: unknown;
  let rawAccountFlags: unknown;
  if (isRecord(session)) {
    const account = isRecord(session.account) ? session.account : {};
    dsid = String(
      session.dsid !== null && session.dsid !== undefined
        ? session.dsid
        : (account.dsPersonId ?? ""),
    );
    passwordToken = String(
      session.passwordToken ||
        session.password_token ||
        account.passwordToken ||
        "",
    );
    resolvedStorefront = opts.storefront || String(session.storefront || DEFAULT_RUN_STOREFRONT);
    resolvedUa = opts.userAgent || String(session.userAgent || session.user_agent || DEFAULT_RUN_AGENT);
    resolvedGuid = opts.guid || String(session.guid || "");
    resolvedMid = opts.machineId || String(session.machine_id || session.machineId || "");
    cookies = normalizeCookies(session.cookies);
    rawSubStatus = session.subscriptionStatus;
    if (rawSubStatus === null || rawSubStatus === undefined) rawSubStatus = account.subscriptionStatus;
    rawAccountFlags = session.accountFlags;
    if (rawAccountFlags === null || rawAccountFlags === undefined) rawAccountFlags = account.accountFlags;
  } else {
    const obj = (session ?? {}) as Record<string, unknown>;
    dsid = String(obj.dsid ?? "");
    passwordToken = String(obj.password_token ?? "");
    resolvedStorefront = opts.storefront || String(obj.storefront || DEFAULT_RUN_STOREFRONT);
    resolvedUa = opts.userAgent || String(obj.user_agent || DEFAULT_RUN_AGENT);
    resolvedGuid = opts.guid || String(obj.guid || "");
    resolvedMid = opts.machineId || String(obj.machine_id || "");
    cookies = normalizeCookies(obj.cookies);
    if (isRecord(obj.account)) {
      rawSubStatus = obj.account.subscriptionStatus;
      rawAccountFlags = obj.account.accountFlags;
    }
  }
  if (!dsid) throw new Error("store session is missing dsid");
  if (!passwordToken) throw new Error("store session is missing passwordToken");
  const payload: Record<string, unknown> = {
    dsid,
    passwordToken,
    storefront: resolvedStorefront,
    cookies,
    userAgent: resolvedUa,
  };
  if (resolvedGuid) payload.guid = resolvedGuid;
  if (resolvedMid) payload.machine_id = resolvedMid;
  const sanitizedSub = sanitizeSubscriptionStatus(rawSubStatus);
  if (Object.keys(sanitizedSub).length) payload.subscriptionStatus = sanitizedSub;
  const sanitizedFlags = sanitizeAccountFlags(rawAccountFlags);
  if (Object.keys(sanitizedFlags).length) payload.accountFlags = sanitizedFlags;
  const amp = extractSessionAmpTokens(session);
  if (amp.media_user_token) payload.mediaUserToken = amp.media_user_token;
  if (amp.api_token) payload.apiToken = amp.api_token;
  if (amp.api_token_expires_at !== null) payload.apiTokenExpiresAt = amp.api_token_expires_at;
  if (amp.acquired_at !== null) payload.mediaUserTokenAcquiredAt = amp.acquired_at;
  return payload;
}

export function toStoreSessionDict(
  data: unknown,
  opts: { defaultAgent?: string; defaultStorefront?: string } = {},
): Record<string, unknown> {
  if (!isRecord(data)) throw new Error("store session file must contain a JSON object");
  const defaultAgent = opts.defaultAgent ?? DEFAULT_RUN_AGENT;
  const defaultStorefront = opts.defaultStorefront ?? DEFAULT_RUN_STOREFRONT;
  if ("account" in data) {
    return { ...data, cookies: normalizeCookies(data.cookies) };
  }
  if ("dsid" in data || "passwordToken" in data || "password_token" in data) {
    const account: Record<string, unknown> = {};
    if (data.dsid !== null && data.dsid !== undefined) account.dsPersonId = String(data.dsid);
    const token = data.passwordToken !== null && data.passwordToken !== undefined ? data.passwordToken : data.password_token;
    if (token !== null && token !== undefined) account.passwordToken = String(token);
    if (isRecord(data.subscriptionStatus)) account.subscriptionStatus = data.subscriptionStatus;
    if (isRecord(data.accountFlags)) account.accountFlags = data.accountFlags;
    return {
      guid: String(data.guid || ""),
      user_agent: String(data.user_agent || data.userAgent || defaultAgent),
      machine_id: String(data.machine_id || data.machineId || ""),
      storefront: String(data.storefront || defaultStorefront),
      cookies: normalizeCookies(data.cookies),
      account,
    };
  }
  return data;
}

export function classifyGuidShape(value: string | null | undefined): string {
  if (!value) return "absent";
  if (value.length === 111 && (value.match(/\./g) ?? []).length === 5) return "wrapper-111";
  if (value.length === 12 && HEX12_RE.test(value)) return "store-12hex";
  if (value.length === 36 && UUID36_RE.test(value)) return "device-id-36";
  return `unknown(len=${value.length})`;
}

export function describeGuid(value: string | null | undefined): Record<string, unknown> {
  const raw = String(value || "").trim();
  return { present: Boolean(raw), length: raw.length, shape: classifyGuidShape(raw) };
}

export function updateSessionAmpTokensObject(
  raw: unknown,
  opts: {
    mediaUserToken: string;
    apiToken?: string | null;
    apiTokenExpiresAt?: number | null;
    acquiredAt?: number | null;
  },
): Record<string, unknown> | null {
  if (!isRecord(raw)) return null;
  const updated: Record<string, unknown> = { ...raw };
  if (typeof opts.mediaUserToken === "string" && opts.mediaUserToken.trim()) {
    updated.mediaUserToken = opts.mediaUserToken.trim();
  }
  if (typeof opts.apiToken === "string" && opts.apiToken.trim()) updated.apiToken = opts.apiToken.trim();
  if (typeof opts.apiTokenExpiresAt === "number") updated.apiTokenExpiresAt = opts.apiTokenExpiresAt;
  if (typeof opts.acquiredAt === "number") updated.mediaUserTokenAcquiredAt = opts.acquiredAt;
  return updated;
}

export const runSession = {
  DEFAULT_SESSION_FILENAME,
  DEFAULT_COOKIE_DOMAIN,
  DEFAULT_RUN_STOREFRONT,
  DEFAULT_RUN_AGENT,
  normalizeCookies,
  extractSessionAmpTokens,
  sanitizeAccountFlags,
  sanitizeSubscriptionStatus,
  buildRunSession,
  toStoreSessionDict,
  classifyGuidShape,
  describeGuid,
  updateSessionAmpTokensObject,
};
