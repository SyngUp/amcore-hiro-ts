// Pure-TS port of amcore-hiro-go/account/slots.go:
// Remote Apple ID device slot inspection and unbinding (for 3058 10-device limit recovery).

import { assertAllowedCredentialURL, header, type HttpClient } from "../net/http.js";
import type { DeviceProfileFile, StoreSessionFile } from "../store/types.js";
import { toB64 } from "../util/bytes.js";
import type { PlistDict } from "../util/plist.js";
import { machineIDHeaderFromState, otpHeaderFromState } from "./adi.js";
import { DEFAULT_AGENT, DEFAULT_STOREFRONT, decodePlistOrJSON } from "./provisioning.js";
import { openSAPSession, type SAPSession } from "./sap.js";
import { cleanCode, reauthRequiredError } from "./session-status.js";

export const MANAGE_DEVICES_SLOT_INFO_PATH = "/account/v1/devices/manageDevicesSlotInfo";
export const REMOVE_DEVICE_SLOT_PATH = "/account/v1/devices/removeDeviceSlot/{guid}";
export const DEFAULT_BUY_HOST = "buy.itunes.apple.com";
export const MAX_DEVICE_SLOTS = 10;

const POD_BUY_HOST_RE = /^p\d+-buy\.itunes\.apple\.com$/i;
const GUID_UNSAFE_RE = /[\s/\\?#%]/;
const DIGITS_ONLY_RE = /^\d+$/;

export interface DeviceSlot {
  guid: string;
  deviceName?: string;
  productName?: string;
  registerDate?: string;
  unlinkDisabled: boolean;
  removable: boolean;
  daysRemaining?: string;
  isCurrentDevice: boolean;
}

export interface DeviceSlotList {
  endpoint: string;
  pod?: string;
  total: number;
  limit: number;
  removableCount: number;
  lockedCount: number;
  atLimit: boolean;
  slots: DeviceSlot[];
}

export function resolveStorePod(session?: StoreSessionFile | null): string {
  if (!session?.cookies) return "";
  if (Array.isArray(session.cookies)) {
    for (const ck of session.cookies) {
      const name = ck.name.trim().toLowerCase();
      if (name === "itspod" || name === "pod") {
        const val = ck.value.trim();
        if (DIGITS_ONLY_RE.test(val)) return val;
      }
    }
    return "";
  }
  for (const [k, v] of Object.entries(session.cookies)) {
    const name = k.trim().toLowerCase();
    if (name === "itspod" || name === "pod") {
      const val = v.trim();
      if (DIGITS_ONLY_RE.test(val)) return val;
    }
  }
  return "";
}

function applyPodToBuyUrl(rawUrl: string, pod: string): string {
  const p = pod.trim();
  if (!p || !DIGITS_ONLY_RE.test(p)) return rawUrl;
  try {
    const u = new URL(rawUrl);
    if (u.hostname.toLowerCase() === DEFAULT_BUY_HOST) {
      u.hostname = `p${p}-${DEFAULT_BUY_HOST}`;
      return u.toString();
    }
  } catch {
    // return original
  }
  return rawUrl;
}

export function resolveDeviceSlotUrls(
  pod: string,
  bag?: PlistDict,
): { listUrl: string; removeTemplate: string } {
  const p = pod.trim();
  if (p && !DIGITS_ONLY_RE.test(p)) {
    throw new Error(`account: invalid pod identifier "${pod}"`);
  }
  const defaultHost = p ? `p${p}-${DEFAULT_BUY_HOST}` : DEFAULT_BUY_HOST;
  const bagList = typeof bag?.manageDevicesSlotInfo === "string" ? bag.manageDevicesSlotInfo : "";
  const bagRemove = typeof bag?.removeDeviceSlot === "string" ? bag.removeDeviceSlot : "";
  const bagSummary = typeof bag?.accountSummary === "string" ? bag.accountSummary : "";

  let derivedHost = defaultHost;
  for (const cand of [bagRemove, bagSummary]) {
    if (cand.startsWith("https://")) {
      try {
        const h = new URL(cand).hostname.toLowerCase();
        if (POD_BUY_HOST_RE.test(h)) {
          derivedHost = h;
          break;
        }
        if (h === DEFAULT_BUY_HOST && !p) derivedHost = h;
      } catch {
        // ignore
      }
    }
  }

  const listUrl = bagList.startsWith("https://")
    ? applyPodToBuyUrl(bagList, p)
    : `https://${derivedHost}${MANAGE_DEVICES_SLOT_INFO_PATH}`;
  const removeTemplate = bagRemove.startsWith("https://")
    ? applyPodToBuyUrl(bagRemove, p)
    : `https://${derivedHost}${REMOVE_DEVICE_SLOT_PATH}`;

  return { listUrl, removeTemplate };
}

export function formatRemoveSlotUrl(template: string, guid: string): string {
  const clean = guid.trim();
  if (!clean) throw new Error("account: device slot guid must not be empty");
  if (GUID_UNSAFE_RE.test(clean)) {
    throw new Error("account: device slot guid contains invalid URL characters");
  }
  const encoded = encodeURIComponent(clean);
  if (template.includes("{guid}")) return template.replaceAll("{guid}", encoded);
  if (template.includes("%7Bguid%7D")) return template.replaceAll("%7Bguid%7D", encoded);
  if (template.includes("%7bguid%7d")) return template.replaceAll("%7bguid%7d", encoded);
  return `${template.replace(/\/+$/, "")}/${encoded}`;
}

function isReauthRequired(status: number, doc?: Record<string, unknown> | null): boolean {
  if (status === 401) return true;
  if (!doc) return false;
  if (cleanCode(doc.failureType) === "5008") return true;
  if (typeof doc.errorMessageKey === "string" && doc.errorMessageKey.trim() === "MZCommerce.NoAuthorization") {
    return true;
  }
  const dialog = doc.dialog as Record<string, unknown> | undefined;
  if (dialog && typeof dialog === "object") {
    if (dialog.explanationKey === "AuthDialogAdaptor.AuthRequired_explanation") return true;
    if (typeof dialog.kind === "string" && dialog.kind.trim().toLowerCase() === "authorization") return true;
  }
  const metrics = doc.metrics as Record<string, unknown> | undefined;
  if (metrics && typeof metrics === "object" && metrics.dialogId === "MZFinance.AccountSummaryLoginRequired") {
    return true;
  }
  return false;
}

function extractRemoteError(doc?: Record<string, unknown> | null): string {
  if (!doc) return "";
  const parts: string[] = [];
  const f = cleanCode(doc.failureType);
  if (f) parts.push(`failureType=${f}`);
  const ec = cleanCode(doc.errorCode);
  if (ec && ec !== "0") parts.push(`errorCode=${ec}`);
  const st = cleanCode(doc.status);
  if (st && st !== "0") parts.push(`status=${st}`);
  if (typeof doc.errorMessageKey === "string" && doc.errorMessageKey.trim()) {
    parts.push(`key=${doc.errorMessageKey.trim()}`);
  }
  for (const k of ["customerMessage", "errorMessage", "message"] as const) {
    const v = doc[k];
    if (typeof v === "string" && v.trim()) {
      parts.push(v.trim());
      break;
    }
  }
  return parts.join("; ");
}

export function parseDeviceSlotsResponse(
  status: number,
  body: Uint8Array,
  localGuids: Set<string>,
): DeviceSlot[] {
  let doc: Record<string, unknown> | null = null;
  let decErr: unknown;
  try {
    doc = decodePlistOrJSON(body) as Record<string, unknown>;
  } catch (err) {
    decErr = err;
  }
  if (isReauthRequired(status, doc)) {
    throw reauthRequiredError("account.listDeviceSlots", "device slot query requires fresh authentication");
  }
  if (status !== 200) {
    const detail = extractRemoteError(doc);
    throw new Error(`account: list device slots HTTP ${status}${detail ? `: ${detail}` : ""}`);
  }
  if (decErr || !doc) {
    throw new Error(`account: decode device slots response: ${String(decErr)}`);
  }
  const rawSlots = doc.devicesSlotInfo;
  if (!Array.isArray(rawSlots)) {
    const detail = extractRemoteError(doc);
    throw new Error(detail ? `account: list device slots rejected: ${detail}` : "account: missing devicesSlotInfo");
  }

  const slots: DeviceSlot[] = [];
  for (const item of rawSlots) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const entry = item as Record<string, unknown>;
    const guid = typeof entry.guid === "string" ? entry.guid.trim() : "";
    if (!guid) continue;
    const unlinkDisabled = entry.isUnlinkDisabled === true;
    slots.push({
      guid,
      deviceName: typeof entry.deviceName === "string" ? entry.deviceName.trim() : undefined,
      productName: typeof entry.productName === "string" ? entry.productName.trim() : undefined,
      registerDate: typeof entry.registerDate === "string" ? entry.registerDate.trim() : undefined,
      unlinkDisabled,
      removable: !unlinkDisabled,
      daysRemaining: cleanCode(entry.daysRemaining) || undefined,
      isCurrentDevice: localGuids.has(guid.toLowerCase()),
    });
  }
  slots.sort((a, b) => {
    const da = a.registerDate ?? "";
    const db = b.registerDate ?? "";
    if (da !== db) return db.localeCompare(da);
    return a.guid.toLowerCase().localeCompare(b.guid.toLowerCase());
  });
  return slots;
}

function cookieHeader(cookies: StoreSessionFile["cookies"], rawUrl: string): string {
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

async function requestAppleRedirects(
  http: HttpClient,
  device: DeviceProfileFile,
  session: StoreSessionFile,
  sap: SAPSession | undefined,
  method: string,
  rawUrl: string,
  signal?: AbortSignal,
): Promise<{ status: number; body: Uint8Array; finalUrl: string }> {
  let cur = rawUrl;
  for (let hop = 0; hop < 3; hop++) {
    assertAllowedCredentialURL(cur);
    const headers: Record<string, string> = {
      "User-Agent": session.userAgent || DEFAULT_AGENT,
      "Accept": "application/json",
      "Accept-Language": "en-US",
      "X-Apple-Store-Front": session.storefront || device.storefront || DEFAULT_STOREFRONT,
      "X-Apple-AMD-M": machineIDHeaderFromState(device.state),
      "X-Apple-AMD": otpHeaderFromState(device.state, Math.floor(Date.now() / 1000)),
      "X-Dsid": String(session.dsid),
      "X-Token": session.passwordToken,
    };
    const ck = cookieHeader(session.cookies, cur);
    if (ck) headers["Cookie"] = ck;
    if (sap && method !== "GET") {
      headers["X-Apple-ActionSignature"] = toB64(sap.sign(new Uint8Array(0)));
    }
    const resp = await http.do({ method, url: cur, headers, redirect: "manual", signal });
    if (![301, 302, 303, 307, 308].includes(resp.status)) {
      return { status: resp.status, body: resp.body, finalUrl: cur };
    }
    const loc = header(resp, "location").trim();
    if (!loc) return { status: resp.status, body: resp.body, finalUrl: cur };
    const nextUrl = new URL(loc, cur).toString();
    const u = new URL(nextUrl);
    if (u.protocol !== "https:" || !u.hostname.toLowerCase().endsWith(".apple.com")) {
      return { status: resp.status, body: resp.body, finalUrl: cur };
    }
    cur = nextUrl;
  }
  throw new Error("account: too many redirects");
}

export interface DeviceSlotsOptions {
  bag?: PlistDict;
  sap?: SAPSession;
  signal?: AbortSignal;
}

export async function listDeviceSlots(
  http: HttpClient,
  device: DeviceProfileFile,
  session: StoreSessionFile,
  opts?: DeviceSlotsOptions,
): Promise<DeviceSlotList> {
  const pod = resolveStorePod(session);
  const { listUrl } = resolveDeviceSlotUrls(pod, opts?.bag);
  const sapHeaders: Record<string, string> = {
    "User-Agent": session.userAgent || DEFAULT_AGENT,
    "Accept-Language": "en-US",
    "X-Apple-Store-Front": session.storefront || device.storefront || DEFAULT_STOREFRONT,
    "X-Apple-AMD-M": machineIDHeaderFromState(device.state),
    "X-Apple-AMD": otpHeaderFromState(device.state, Math.floor(Date.now() / 1000)),
  };
  const sap =
    opts?.sap ??
    (opts?.bag
      ? await openSAPSession(http, opts.bag, sapHeaders, opts?.signal).catch(() => undefined)
      : undefined);
  const { status, body, finalUrl } = await requestAppleRedirects(
    http,
    device,
    session,
    sap,
    "GET",
    listUrl,
    opts?.signal,
  );
  const localGuids = new Set<string>();
  if (device.guid) localGuids.add(device.guid.toLowerCase());
  if (device.store_guid) localGuids.add(device.store_guid.toLowerCase());
  const slots = parseDeviceSlotsResponse(status, body, localGuids);
  const removableCount = slots.filter((s) => s.removable).length;
  return {
    endpoint: finalUrl,
    pod: pod || undefined,
    total: slots.length,
    limit: MAX_DEVICE_SLOTS,
    removableCount,
    lockedCount: slots.length - removableCount,
    atLimit: slots.length >= MAX_DEVICE_SLOTS,
    slots,
  };
}

export async function removeDeviceSlot(
  http: HttpClient,
  device: DeviceProfileFile,
  session: StoreSessionFile,
  guid: string,
  opts?: DeviceSlotsOptions,
): Promise<void> {
  const pod = resolveStorePod(session);
  const { removeTemplate } = resolveDeviceSlotUrls(pod, opts?.bag);
  const targetUrl = formatRemoveSlotUrl(removeTemplate, guid);
  const sapHeaders: Record<string, string> = {
    "User-Agent": session.userAgent || DEFAULT_AGENT,
    "Accept-Language": "en-US",
    "X-Apple-Store-Front": session.storefront || device.storefront || DEFAULT_STOREFRONT,
    "X-Apple-AMD-M": machineIDHeaderFromState(device.state),
    "X-Apple-AMD": otpHeaderFromState(device.state, Math.floor(Date.now() / 1000)),
  };
  const sap =
    opts?.sap ??
    (opts?.bag
      ? await openSAPSession(http, opts.bag, sapHeaders, opts?.signal).catch(() => undefined)
      : undefined);
  const { status, body } = await requestAppleRedirects(
    http,
    device,
    session,
    sap,
    "POST",
    targetUrl,
    opts?.signal,
  );
  let doc: Record<string, unknown> | null = null;
  try {
    doc = decodePlistOrJSON(body) as Record<string, unknown>;
  } catch {
    // 204 or empty body
  }
  if (isReauthRequired(status, doc)) {
    throw reauthRequiredError("account.removeDeviceSlot", "device slot unbind requires fresh authentication");
  }
  if (status !== 200 && status !== 204) {
    const detail = extractRemoteError(doc);
    throw new Error(`account: remove device slot HTTP ${status}${detail ? `: ${detail}` : ""}`);
  }
  if (doc) {
    const detail = extractRemoteError(doc);
    if (detail) throw new Error(`account: remove device slot rejected: ${detail}`);
    if (doc.success === false) throw new Error("account: remove device slot returned success=false");
    if (doc.removed === false) throw new Error("account: remove device slot returned removed=false");
  }
}
