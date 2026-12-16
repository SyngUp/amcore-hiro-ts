// Subscription playback lease lifecycle (aligned with amcore-hiro-go/lease.go).
// Uses JSON subPlaybackDispatch with SYNC_TYPE_LEASE (308).

import { classifySessionFailure, isDeviceLimitDoc, sessionExpiredError } from "./account/session-status.js";
import { fromB64, fromUtf8 } from "./util/bytes.js";
import { CoreError } from "./util/errors.js";
import { plistDecodeDict } from "./util/plist.js";

export const LEASE_ACTION_START = "lease-start";
export const LEASE_ACTION_RENEW = "lease-renew";
export const LEASE_ACTION_DOWNLOAD = "lease-download";
export const DEFAULT_LEASE_RENEW_BUFFER_MS = 60_000;

export type LeaseAction =
  | typeof LEASE_ACTION_START
  | typeof LEASE_ACTION_RENEW
  | typeof LEASE_ACTION_DOWNLOAD;

export interface LeaseState {
  guid: string;
  active: boolean;
  startedAtMs: number;
  renewedAtMs: number;
  durationMs: number;
  expiresAtMs: number;
  offlineSlotAvailable?: boolean;
  renewCount: number;
  stoppedAtMs?: number;
  stopMode?: "local";
  subKeyBag?: Uint8Array;
  raw?: Record<string, unknown>;
}

export function isLeaseExpired(lease: LeaseState | null | undefined, nowMs = Date.now()): boolean {
  if (!lease || !lease.active || lease.expiresAtMs <= 0) return true;
  return nowMs >= lease.expiresAtMs;
}

export function leaseNeedsRenew(
  lease: LeaseState | null | undefined,
  nowMs = Date.now(),
  bufferMs = DEFAULT_LEASE_RENEW_BUFFER_MS,
): boolean {
  if (!lease || !lease.active || lease.durationMs <= 0 || lease.expiresAtMs <= 0) return false;
  let buf = Math.max(0, bufferMs);
  const half = Math.floor(lease.durationMs / 2);
  if (buf > half) buf = half;
  return nowMs >= lease.expiresAtMs - buf;
}

/**
 * Releases local lease state and drops cached keybag material.
 * Matching Apple's native client endLease() lifecycle, stopping is purely local (0 HTTP calls).
 */
export function stopLease(lease: LeaseState | null | undefined, nowMs = Date.now()): void {
  if (!lease) return;
  if (lease.active || !lease.stoppedAtMs) lease.stoppedAtMs = nowMs;
  lease.active = false;
  lease.expiresAtMs = 0;
  lease.stopMode = "local";
  lease.subKeyBag = undefined;
  lease.raw = undefined;
}

export function decodeLeaseBody(raw: Uint8Array): Record<string, unknown> {
  const txt = fromUtf8(raw).trim();
  if (!txt) throw new Error("lease: empty response body");
  if (txt.startsWith("{")) {
    const parsed = JSON.parse(txt) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("lease: expected JSON object");
    }
    return parsed as Record<string, unknown>;
  }
  return plistDecodeDict(raw) as Record<string, unknown>;
}

function positiveInt(v: unknown): number {
  if (typeof v === "number" && Number.isFinite(v) && v > 0) return Math.trunc(v);
  if (typeof v === "bigint" && v > 0n) return Number(v);
  if (typeof v === "string" && /^\d+$/.test(v.trim())) {
    const n = Number(v.trim());
    return n > 0 ? n : 0;
  }
  return 0;
}

export function extractSubKeyBag(doc: Record<string, unknown>): Uint8Array | undefined {
  const candidates: Record<string, unknown>[] = [doc];
  if (Array.isArray(doc.songList) && doc.songList.length > 0) {
    const first = doc.songList[0];
    if (first && typeof first === "object" && !Array.isArray(first)) {
      candidates.push(first as Record<string, unknown>);
    }
  }
  for (const src of candidates) {
    for (const k of ["subKeyBag", "sub-key-bag", "subscription-key-bag"]) {
      const v = src[k];
      if (v instanceof Uint8Array && v.byteLength > 0) return v.slice();
      if (typeof v === "string" && v.trim()) {
        try {
          const dec = fromB64(v.trim());
          if (dec.byteLength > 0) return dec;
        } catch {
          // ignore malformed b64
        }
      }
    }
  }
  return undefined;
}

export function validateLeaseDoc(
  doc: Record<string, unknown>,
  action: string,
): { durationMs: number; offlineSlotAvailable?: boolean; subKeyBag?: Uint8Array } {
  if (isDeviceLimitDoc(doc)) {
    throw new CoreError("deviceLimitReached", `lease.${action}`, `device slot limit reached (3058) on ${action}`, {
      failureType: "3058",
    });
  }
  const sf = classifySessionFailure(200, doc);
  if (sf) throw sessionExpiredError(`lease.${action}`, sf);

  const mAllowed = doc["m-allowed"];
  const failureType = doc.failureType !== undefined && doc.failureType !== null ? String(doc.failureType).trim() : "";
  if (failureType !== "" || mAllowed === false) {
    const msg = typeof doc.customerMessage === "string" ? doc.customerMessage.trim() : "";
    throw new CoreError(
      "unavailable",
      `lease.${action}`,
      `subPlaybackDispatch ${action} rejected (failureType=${failureType || "-"}${msg ? `: ${msg}` : ""})`,
      { failureType: failureType || undefined },
    );
  }

  const secs = positiveInt(doc.leaseDurationInSeconds);
  if (secs <= 0) {
    throw new Error(`lease: subPlaybackDispatch ${action} returned no valid leaseDurationInSeconds`);
  }
  const offlineSlotAvailable = typeof doc.offlineSlotAvailable === "boolean" ? doc.offlineSlotAvailable : undefined;
  return {
    durationMs: secs * 1000,
    offlineSlotAvailable,
    subKeyBag: extractSubKeyBag(doc),
  };
}
