// Authoritative Apple Store/Auth OTP clock isolation (aligned with Hiro & amcore-hiro-go/account/clock.go).
// Prevents stale CDN/cached Date headers from poisoning X-Apple-AMD OTP timestamps.

import { header, headerValues } from "../net/http.js";

const CLOCK_AUTHORITATIVE_HOSTS = new Set([
  "play.itunes.apple.com",
  "buy.itunes.apple.com",
  "init.itunes.apple.com",
  "auth.itunes.apple.com",
  "gsa.apple.com",
  "gsas.apple.com",
  "gsd.apple.com",
  "idmsa.apple.com",
  "setup.icloud.com",
]);

const CLOCK_AUTHORITATIVE_HOST_RE = /^p\d+-(?:buy|play|auth)\.itunes\.apple\.com$/i;

/**
 * Returns true if `rawUrl` and its response headers represent a non-cached Apple
 * Store/Auth endpoint safe for OTP clock synchronization.
 */
export function isClockAuthoritativeResponse(
  rawUrl: string,
  headers?: Map<string, string[]> | null,
): boolean {
  let host = "";
  try {
    host = new URL(rawUrl.trim()).hostname.toLowerCase().trim();
  } catch {
    return false;
  }
  if (!host) return false;
  if (!CLOCK_AUTHORITATIVE_HOSTS.has(host) && !CLOCK_AUTHORITATIVE_HOST_RE.test(host)) {
    return false;
  }
  if (!headers) return true;

  for (const rawAge of headerValues({ headers }, "age")) {
    const parsed = Number.parseFloat(rawAge.trim());
    if (Number.isFinite(parsed) && parsed > 0) return false;
  }
  for (const cacheKey of ["x-cache", "x-cache-lookup"]) {
    for (const rawVal of headerValues({ headers }, cacheKey)) {
      if (rawVal.toLowerCase().includes("hit")) return false;
    }
  }
  return true;
}

/**
 * Isolated monotonic-offset clock synchronized solely from authoritative Apple responses.
 */
export class AuthoritativeClock {
  private offsetSec = 0;

  get offsetSeconds(): number {
    return this.offsetSec;
  }

  set offsetSeconds(val: number) {
    if (Number.isFinite(val)) this.offsetSec = val;
  }

  nowSeconds(localNowMs = Date.now()): number {
    return Math.floor(localNowMs / 1000 + this.offsetSec);
  }

  /**
   * Updates the clock offset from an HTTP `Date` header ONLY when the response
   * comes from an authoritative Apple Store/Auth host without cache hit / Age > 0.
   * Returns true if the offset was updated.
   */
  updateFromResponse(
    rawUrl: string,
    headers?: Map<string, string[]> | null,
    localNowMs = Date.now(),
  ): boolean {
    if (!headers || !isClockAuthoritativeResponse(rawUrl, headers)) {
      return false;
    }
    const rawDate = header({ headers }, "date").trim();
    if (!rawDate) return false;
    const parsedMs = Date.parse(rawDate);
    if (!Number.isFinite(parsedMs)) return false;
    this.offsetSec = (parsedMs - localNowMs) / 1000;
    return true;
  }
}
