// Session failure classification and error types aligned with amcore-hiro-go/account/session_status.go.

import { CoreError } from "../util/errors.js";

export const SESSION_EXPIRED_CODES = new Set([
  "2002",
  "2019",
  "2034",
  "2042",
  "2059",
  "5000",
  "5002",
  "9006",
  "9610",
  "-5000",
  "401",
]);

export const NON_EXPIRED_SERVICE_CODES = new Set([
  "3046", // item playback not permitted in current storefront/region
  "3058", // 10-device slot limit reached
  "3076", // song currently unavailable in current storefront/region
  "3077", // playback asset unavailable for storefront/account
  "5113", // FairPlay subscription keybag/sbsync refresh refused
  "-29004",
  "-22947",
]);

export interface SessionFailure {
  expired: boolean;
  reason: string;
  httpStatus?: number;
  failureType?: string;
  errorCode?: string;
}

export function cleanCode(v: unknown): string {
  if (v === null || v === undefined || typeof v === "boolean") return "";
  if (typeof v === "string") return v.trim();
  if (typeof v === "number") return Number.isFinite(v) ? String(Math.trunc(v)) : "";
  if (typeof v === "bigint") return v.toString();
  return String(v).trim();
}

export function isDeviceLimitDoc(doc?: Record<string, unknown> | null): boolean {
  if (!doc) return false;
  for (const k of ["failureType", "errorCode", "status"]) {
    if (cleanCode(doc[k]) === "3058") return true;
  }
  return false;
}

export function classifySessionFailure(
  httpStatus?: number,
  doc?: Record<string, unknown> | null,
): SessionFailure | null {
  if (httpStatus === 401 || httpStatus === 403) {
    return {
      expired: true,
      reason: `HTTP ${httpStatus}`,
      httpStatus,
    };
  }
  if (!doc) return null;
  const ft = cleanCode(doc.failureType);
  const ec = cleanCode(doc.errorCode);
  if (NON_EXPIRED_SERVICE_CODES.has(ft) || NON_EXPIRED_SERVICE_CODES.has(ec)) {
    return null;
  }
  if (SESSION_EXPIRED_CODES.has(ft) || SESSION_EXPIRED_CODES.has(ec)) {
    const msg = typeof doc.customerMessage === "string" ? doc.customerMessage.trim() : "";
    return {
      expired: true,
      reason: msg || `failureType=${ft || "-"} errorCode=${ec || "-"}`,
      httpStatus,
      failureType: ft || undefined,
      errorCode: ec || undefined,
    };
  }
  return null;
}

export function sessionExpiredError(op: string, failure: SessionFailure): CoreError {
  return new CoreError("sessionExpired", op, `store session expired: ${failure.reason}`, {
    failureType: failure.failureType,
    status: failure.httpStatus,
    retryable: false,
  });
}

export function reauthRequiredError(op: string, detail = "fresh authentication required"): CoreError {
  return new CoreError("signIn", op, detail, { failureType: "5008", status: 401 });
}

// --- Subscription status evaluation & dispatch refusal diagnostics (Hiro + amcore-hiro-go aligned) ---

export const SUBSCRIPTION_STATUS_ENDPOINT = "getSubscriptionStatusSrv";
export const ACCOUNT_FLAGS_ENDPOINT = "account-flags";

export type SubscriptionState =
  | "active"
  | "expired"
  | "inactive"
  | "restricted"
  | "unknown"
  | "account_ok"
  | "session_expired"
  | "unavailable";

export interface SubscriptionStatus {
  state: SubscriptionState;
  active: boolean | null;
  rawStatus?: string;
  expiresAtMs?: number;
  isFamily?: boolean;
  reason?: string;
  source?: string;
}

const SUB_ACTIVE_STATES = new Set([
  "enabled",
  "active",
  "subscribed",
  "trial",
  "in_trial",
  "grace_period",
]);

const SUB_EXPIRED_STATES = new Set([
  "expired",
  "lapsed",
  "billing_retry_expired",
]);

const SUB_INACTIVE_STATES = new Set([
  "disabled",
  "inactive",
  "none",
  "not_subscribed",
  "notsubscribed",
  "unsubscribed",
  "canceled",
  "cancelled",
  "revoked",
  "suspended",
]);

function optionalBool(m: Record<string, unknown> | undefined, key: string): boolean | undefined {
  if (!m) return undefined;
  const val = m[key];
  return typeof val === "boolean" ? val : undefined;
}

function asRecord(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === "object" && !Array.isArray(v) && !(v instanceof Uint8Array)
    ? (v as Record<string, unknown>)
    : undefined;
}

function parseTimestampMs(raw: unknown): number | undefined {
  if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) {
    return raw > 1e12 ? Math.trunc(raw) : Math.trunc(raw * 1000);
  }
  if (typeof raw === "bigint" && raw > 0n) {
    const n = Number(raw);
    return n > 1e12 ? Math.trunc(n) : Math.trunc(n * 1000);
  }
  if (typeof raw === "string") {
    const s = raw.trim();
    if (!s) return undefined;
    if (/^\d+$/.test(s)) {
      const n = Number(s);
      if (Number.isFinite(n) && n > 0) return n > 1e12 ? Math.trunc(n) : Math.trunc(n * 1000);
    }
    const parsed = Date.parse(s);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  return undefined;
}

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

const RESTRICTED_ACCOUNT_FLAG_LABELS: ReadonlyArray<readonly [string, string]> = [
  ["isDisabledAccount", "account disabled"],
  ["isRestrictedAccount", "account restricted"],
  ["isInBadCredit", "account billing issue"],
  ["isInRestrictedRegion", "account in restricted region"],
];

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

/** Extracts only non-sensitive boolean account-availability flags for session.json (Hiro aligned). */
export function sanitizeAccountFlags(raw: unknown): Record<string, boolean> | undefined {
  const dict = asRecord(raw);
  if (!dict) return undefined;
  const out: Record<string, boolean> = {};
  for (const key of SAFE_ACCOUNT_FLAG_KEYS) {
    if (typeof dict[key] === "boolean") {
      out[key] = dict[key] as boolean;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/** Retains only credential-free subscription status fields suitable for session.json (Hiro aligned). */
export function sanitizeSubscriptionStatus(raw: unknown): Record<string, unknown> | undefined {
  const dict = asRecord(raw);
  if (!dict) return undefined;
  const out: Record<string, unknown> = {};
  const topStatus = dict.status;
  if (
    (typeof topStatus === "string" && topStatus.trim()) ||
    (typeof topStatus === "number" && Number.isFinite(topStatus))
  ) {
    out.status = topStatus;
  }
  for (const key of [
    "isSubscribed",
    "isActive",
    "active",
    "subscribed",
    "isFamilySubscription",
    "isPurchaser",
  ] as const) {
    if (typeof dict[key] === "boolean") {
      out[key] = dict[key];
    }
  }
  const expMs = parseTimestampMs(dict.expirationDate);
  if (expMs !== undefined) {
    out.expirationDate = expMs;
  }
  const musicBlock = asRecord(dict.music);
  if (musicBlock) {
    const cleanMusic: Record<string, unknown> = {};
    for (const key of SAFE_MUSIC_SUB_KEYS) {
      const val = musicBlock[key];
      if (val === undefined || val === null) continue;
      if (typeof val === "boolean" || (typeof val === "number" && Number.isFinite(val))) {
        cleanMusic[key] = val;
      } else if (typeof val === "string" && val.length <= 64 && !val.includes("@")) {
        cleanMusic[key] = val;
      }
    }
    if (Object.keys(cleanMusic).length > 0) {
      out.music = cleanMusic;
    }
  }
  const family = asRecord(dict.family);
  if (family && typeof family.hasFamily === "boolean") {
    out.family = { hasFamily: family.hasFamily };
  }
  if (Array.isArray(dict.terms)) {
    const cleanTerms: Array<Record<string, unknown>> = [];
    for (const item of dict.terms.slice(0, 4)) {
      const tm = asRecord(item);
      if (!tm) continue;
      const entry: Record<string, unknown> = {};
      if (typeof tm.type === "string" && tm.type.length <= 32) {
        entry.type = tm.type;
      }
      for (const numKey of ["agreedToTerms", "latestTerms"] as const) {
        const nv = tm[numKey];
        if (typeof nv === "number" && Number.isInteger(nv)) {
          entry[numKey] = nv;
        } else if (typeof nv === "bigint") {
          entry[numKey] = Number(nv);
        }
      }
      if (Object.keys(entry).length > 0) {
        cleanTerms.push(entry);
      }
    }
    if (cleanTerms.length > 0) {
      out.terms = cleanTerms;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * Evaluates subscription status from a Store session account dict,
 * `getSubscriptionStatusSrv` response, or `account-flags` response.
 * Trusts live `Enabled` status and Family Sharing entitlements over stale `expirationDate`.
 */
export function evaluateSubscriptionStatus(
  doc: Record<string, unknown> | null | undefined,
  nowMs = Date.now(),
  source = "session",
): SubscriptionStatus {
  if (!doc) {
    return { state: "unknown", active: null, isFamily: false, source };
  }

  const accountBlock = asRecord(doc.account);
  const acctFlags = asRecord(doc.accountFlags) ?? asRecord(accountBlock?.accountFlags);
  if (acctFlags) {
    for (const [key, label] of RESTRICTED_ACCOUNT_FLAG_LABELS) {
      if (acctFlags[key] === true) {
        return {
          state: "restricted",
          active: false,
          rawStatus: "restricted",
          isFamily: false,
          reason: label,
          source,
        };
      }
    }
  }

  const subRoot =
    asRecord(doc.subscriptionStatus) ??
    asRecord(accountBlock?.subscriptionStatus) ??
    doc;
  const musicBlock = asRecord(subRoot.music);
  const candidate = musicBlock ?? subRoot;

  // Detect Family Sharing / shared-member entitlements. For Family Sharing
  // members (isFamilySubscription=true or isPurchaser=false) and live
  // getSubscriptionStatusSrv responses, Apple frequently returns status="Enabled"
  // alongside a historical/past expirationDate from an earlier cycle.
  const isFamily =
    optionalBool(candidate, "isFamilySubscription") === true ||
    optionalBool(subRoot, "isFamilySubscription") === true;
  let isPurchaser = optionalBool(candidate, "isPurchaser");
  if (isPurchaser === undefined && candidate !== subRoot) {
    isPurchaser = optionalBool(subRoot, "isPurchaser");
  }
  const trustActiveOverPastExpiry =
    source === SUBSCRIPTION_STATUS_ENDPOINT ||
    isFamily ||
    isPurchaser === false;

  const expiresAtMs =
    parseTimestampMs(candidate.expirationDate) ??
    (candidate !== subRoot ? parseTimestampMs(subRoot.expirationDate) : undefined);

  const rawStatusStr =
    typeof candidate.status === "string" && candidate.status.trim()
      ? candidate.status.trim()
      : undefined;
  const reasonText =
    typeof candidate.reason === "string" && candidate.reason.trim()
      ? candidate.reason.trim()
      : undefined;

  if (rawStatusStr !== undefined) {
    const lowered = rawStatusStr.toLowerCase();
    if (SUB_ACTIVE_STATES.has(lowered)) {
      if (expiresAtMs !== undefined && expiresAtMs <= nowMs) {
        if (trustActiveOverPastExpiry) {
          return {
            state: "active",
            active: true,
            rawStatus: rawStatusStr,
            isFamily,
            reason: reasonText,
            source,
          };
        }
        return {
          state: "expired",
          active: false,
          rawStatus: rawStatusStr,
          expiresAtMs,
          isFamily,
          reason: reasonText ?? `subscription expired (status=${rawStatusStr})`,
          source,
        };
      }
      return {
        state: "active",
        active: true,
        rawStatus: rawStatusStr,
        expiresAtMs,
        isFamily,
        reason: reasonText,
        source,
      };
    }
    if (SUB_EXPIRED_STATES.has(lowered)) {
      return {
        state: "expired",
        active: false,
        rawStatus: rawStatusStr,
        expiresAtMs,
        isFamily,
        reason: reasonText ?? `subscription status=${rawStatusStr}`,
        source,
      };
    }
    if (SUB_INACTIVE_STATES.has(lowered)) {
      return {
        state: "inactive",
        active: false,
        rawStatus: rawStatusStr,
        expiresAtMs,
        isFamily,
        reason: reasonText ?? `subscription status=${rawStatusStr}`,
        source,
      };
    }
  }

  for (const bk of ["isSubscribed", "isActive", "active", "subscribed", "isSubscriptionActive"] as const) {
    const flag = candidate[bk];
    if (typeof flag === "boolean") {
      if (!flag) {
        return {
          state: "inactive",
          active: false,
          rawStatus: rawStatusStr ?? `${bk}=false`,
          expiresAtMs,
          isFamily,
          reason: reasonText ?? `${bk}=false`,
          source,
        };
      }
      if (expiresAtMs !== undefined && expiresAtMs <= nowMs) {
        if (trustActiveOverPastExpiry) {
          return {
            state: "active",
            active: true,
            rawStatus: rawStatusStr ?? `${bk}=true`,
            isFamily,
            reason: reasonText,
            source,
          };
        }
        return {
          state: "expired",
          active: false,
          rawStatus: rawStatusStr ?? `${bk}=true(expired)`,
          expiresAtMs,
          isFamily,
          reason: reasonText ?? "subscription expirationDate has passed",
          source,
        };
      }
      return {
        state: "active",
        active: true,
        rawStatus: rawStatusStr ?? `${bk}=true`,
        expiresAtMs,
        isFamily,
        reason: reasonText,
        source,
      };
    }
  }

  if (expiresAtMs !== undefined && expiresAtMs <= nowMs) {
    return {
      state: "expired",
      active: false,
      rawStatus: rawStatusStr,
      expiresAtMs,
      isFamily,
      reason: reasonText ?? "subscription expirationDate has passed",
      source,
    };
  }

  return { state: "unknown", active: null, rawStatus: rawStatusStr, expiresAtMs, isFamily, source };
}

export function serviceErrorHint(
  errorCode?: unknown,
  failureType?: unknown,
  status?: unknown,
  customerMessage?: string | null,
): string {
  const codes = [cleanCode(errorCode), cleanCode(failureType), cleanCode(status)].filter(Boolean);
  for (const c of codes) {
    switch (c) {
      case "3058":
        return "account reached the 10-device slot limit; list and unbind an idle slot via listDeviceSlots/removeDeviceSlot";
      case "3046":
      case "3076":
      case "3077":
        return "item is not available in the account's current storefront/region";
      case "-22947":
        return "two-factor authentication required; submit the 6-digit verification code";
      case "-29004":
        return "invalid device state; verify or reprovision the store device profile";
      case "5113":
        return "FairPlay subscription keybag/sbsync refresh refused; verify store profile User-Agent carries (dt:66) and active Apple Music subscription, then re-authenticate";
      case "3006":
        return "account authorization refused for playback; re-authenticate and verify subscription eligibility";
      case "5008":
      case "2002":
      case "2019":
      case "2034":
      case "2042":
      case "2059":
      case "5000":
      case "5002":
      case "9006":
      case "9610":
      case "-5000":
        return "store session expired or rejected; re-authenticate the account";
    }
  }
  if (customerMessage && customerMessage.startsWith("AMD-Action:subPlaybackDispatch")) {
    return "transient AMD clock/OTP sync refusal; verify system clock or retry with synced authoritative time";
  }
  if (customerMessage && customerMessage.startsWith("AMD-Action::SM")) {
    return "AMD device/clock sync rejected during sign-in; check system clock synchronization and retry provisioning";
  }
  if (customerMessage && customerMessage.startsWith("AMD-Action::RP")) {
    return "AMD device profile mismatch; re-provision device and sign in again";
  }
  return "";
}

export function extractDialogMessage(doc: Record<string, unknown> | null | undefined): string {
  if (!doc) return "";
  const dialog = doc.dialog;
  if (typeof dialog === "string" && dialog.trim()) return dialog.trim().slice(0, 200);
  const d = asRecord(dialog);
  if (!d) return "";
  const parts: string[] = [];
  for (const key of ["message", "explanation", "title"]) {
    const val = cleanCode(d[key]);
    if (val && !parts.includes(val)) parts.push(val.slice(0, 200));
  }
  return parts.join(" — ");
}

/**
 * Returns true when subPlaybackDispatch returned a transient `AMD-Action:subPlaybackDispatch*` refusal
 * that should be retried once after synchronizing the authoritative clock.
 */
export function isAmdClockRetryable(doc: Record<string, unknown> | null | undefined): boolean {
  if (!doc) return false;
  if (Array.isArray(doc.songList) && doc.songList.length > 0) return false;
  if (doc["m-allowed"] !== false) return false;
  if (cleanCode(doc.failureType)) return false;
  return cleanCode(doc.customerMessage).startsWith("AMD-Action:subPlaybackDispatch");
}

export interface DispatchDiagnostic {
  failureType?: string;
  errorCode?: string;
  status?: string;
  mAllowed?: false;
  customerMessage?: string;
  dialogMessage?: string;
  hint?: string;
}

export function diagnoseDispatchDocument(
  doc: Record<string, unknown> | null | undefined,
): DispatchDiagnostic | null {
  if (!doc) return null;
  const failureType = cleanCode(doc.failureType);
  const errorCode = cleanCode(doc.errorCode);
  const statusStr = cleanCode(doc.status);
  const hasNonzeroErr = Boolean(errorCode && errorCode !== "0");
  const hasNonzeroStatus = Boolean(statusStr && statusStr !== "0");
  const mAllowed = doc["m-allowed"];
  const customerMessage = cleanCode(doc.customerMessage);
  const dialogMessage = extractDialogMessage(doc);
  const hint = serviceErrorHint(doc.errorCode, doc.failureType, doc.status, customerMessage || null);
  if (
    !failureType &&
    !hasNonzeroErr &&
    !hasNonzeroStatus &&
    mAllowed !== false &&
    !customerMessage &&
    !dialogMessage &&
    !hint
  ) {
    return null;
  }
  return {
    failureType: failureType || undefined,
    errorCode: hasNonzeroErr ? errorCode : undefined,
    status: hasNonzeroStatus ? statusStr : undefined,
    mAllowed: mAllowed === false ? false : undefined,
    customerMessage: customerMessage || undefined,
    dialogMessage: dialogMessage || undefined,
    hint: hint || undefined,
  };
}

export function formatDispatchFailure(
  doc: Record<string, unknown> | null | undefined,
  defaultMessage = "subPlaybackDispatch returned no playlist URL",
): { message: string; diagnostic: DispatchDiagnostic | null } {
  const diag = diagnoseDispatchDocument(doc);
  if (!diag) return { message: defaultMessage, diagnostic: null };
  const parts: string[] = [];
  if (diag.failureType) parts.push(`failureType=${diag.failureType}`);
  if (diag.errorCode) parts.push(`errorCode=${diag.errorCode}`);
  if (diag.status) parts.push(`status=${diag.status}`);
  if (diag.mAllowed === false) parts.push("m-allowed=false");
  if (diag.customerMessage) parts.push(`customerMessage=${diag.customerMessage}`);
  if (diag.dialogMessage) parts.push(`dialog=${diag.dialogMessage}`);
  const base = parts.length > 0 ? `subPlaybackDispatch rejected (${parts.join(", ")})` : defaultMessage;
  return {
    message: diag.hint ? `${base} — ${diag.hint}` : base,
    diagnostic: diag,
  };
}
