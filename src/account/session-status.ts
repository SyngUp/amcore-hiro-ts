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
  "3077", // playback asset unavailable for storefront/account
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
