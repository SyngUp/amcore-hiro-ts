// Pure-TS port of amcore-hiro-go/fairplay/identity.go and guid.go.
import { sha1 } from "../crypto/sha1.js";
import { toHex, utf8 } from "../util/bytes.js";
import { f1 } from "./guid-f1.generated.js";

export const DEFAULT_F2 = "00000000000000";
export const OBSERVED_F2 = "97cccc9966e22c";
const ZERO_SEG14 = "00000000000000";
const SEGMENT_LENGTHS = [36, 14, 14, 14, 14, 14] as const;

// FNV-1a 64 offset basis matching wrapper/Hiro verbatim (not standard 14695981039346656037).
const FNV1A64_OFFSET_BASIS = 1469598103934665603n;
const FNV1A64_PRIME = 1099511628211n;
const MASK64 = 0xffffffffffffffffn;

export interface DeviceIdentity {
  androidId: string;
  guid: string;
  deviceId: string;
  storeGuid: string;
  origin: string;
}

function normalizeAndroidID(androidID: string): string {
  if (!/^[0-9a-fA-F]{16}$/.test(androidID)) {
    throw new Error(`kotone: android_id must be exactly 16 hex characters, got "${androidID}"`);
  }
  return androidID;
}

function checkSegment14(val: string, name: string): string {
  if (val.length !== 14) {
    throw new Error(`kotone: ${name} must be exactly 14 printable ASCII characters other than '.', got "${val}"`);
  }
  for (let i = 0; i < 14; i++) {
    const c = val.charCodeAt(i);
    if (c < 0x21 || c > 0x7e || c === 0x2e) {
      throw new Error(`kotone: ${name} must be exactly 14 printable ASCII characters other than '.', got "${val}"`);
    }
  }
  return val;
}

function f4(androidID: string): string {
  const aid = normalizeAndroidID(androidID);
  const hx = toHex(sha1(utf8(aid)));
  return hx.slice(hx.length - 14);
}

/** Deterministic 16-char lowercase hex android_id from Apple ID email/username (FNV-1a 64-bit). */
export function androidIDFromUsername(username: string): string {
  if (!username) {
    throw new Error("kotone: username must not be empty");
  }
  const bytes = utf8(username);
  let h = FNV1A64_OFFSET_BASIS;
  for (let i = 0; i < bytes.length; i++) {
    h ^= BigInt(bytes[i]!);
    h = (h * FNV1A64_PRIME) & MASK64;
  }
  return h.toString(16).padStart(16, "0");
}

/** Deterministic 12-char uppercase hex Android store GUID. */
export function storeGUIDFromAndroidID(androidID: string): string {
  const sum = sha1(utf8(`hiro:store-guid:v1:${androidID}`));
  return toHex(sum).slice(0, 12).toUpperCase();
}

/** Deterministic 36-char UUID-shaped store device ID. */
export function deviceIDFromAndroidID(androidID: string): string {
  const sum = sha1(utf8(`hiro:device-id:v1:${androidID}`));
  const hx = toHex(sum).slice(0, 32);
  return `${hx.slice(0, 8)}-${hx.slice(8, 12)}-${hx.slice(12, 16)}-${hx.slice(16, 20)}-${hx.slice(20, 32)}`;
}

/** Deterministic per-device 14-char lowercase hex F2 GUID segment from android_id (Hiro 37e8a30). */
export function f2FromAndroidID(androidID: string): string {
  if (!androidID) {
    throw new Error("kotone: android_id must not be empty");
  }
  return toHex(sha1(utf8(`hiro:guid-f2:v1:${androidID}`))).slice(0, 14);
}

/** Extracts the 14-char F2 segment from a valid 111-character GUID, or undefined. */
export function guidF2(guid?: string | null): string | undefined {
  if (typeof guid !== "string" || guid.length !== 111) return undefined;
  const parts = guid.split(".");
  if (parts.length !== 6 || parts[1]?.length !== 14) return undefined;
  return parts[1];
}

export interface AndroidDeviceModel {
  model: string;
  osVersion: string;
  build: string;
  dt: string;
}

/**
 * Rotating table of real Android handsets aligned with Hiro's identity.ANDROID_DEVICE_MODELS.
 * All entries use Apple's AMS Android Music device type (dt:66, matching 0x42 in sbsync TLV #2
 * and SAP device_type=66) because non-66 tokens trigger HTTP 401 or 5113
 * (MZFairplay.subtoolRefreshBagError_message) on subPlaybackDispatch.
 */
export const ANDROID_DEVICE_MODELS: readonly AndroidDeviceModel[] = [
  { model: "Pixel 7", osVersion: "13", build: "TQ3A.230805.001", dt: "66" },
  { model: "Pixel 8", osVersion: "14", build: "UQ1A.240205.004", dt: "66" },
  { model: "Pixel 8 Pro", osVersion: "14", build: "UQ1A.240205.004", dt: "66" },
  { model: "SM-S918B", osVersion: "14", build: "UP1A.231005.007", dt: "66" },
  { model: "SM-G991B", osVersion: "13", build: "TP1A.220624.014", dt: "66" },
  { model: "22081212C", osVersion: "13", build: "TP1A.220624.014", dt: "66" },
  { model: "V2134A", osVersion: "13", build: "TP1A.220624.014", dt: "66" },
  { model: "SM-A536B", osVersion: "14", build: "UP1A.231005.007", dt: "66" },
  { model: "moto g84 5G", osVersion: "14", build: "U1SMS34.102-13-6", dt: "66" },
  { model: "CPH2451", osVersion: "13", build: "TP1A.220905.001", dt: "66" },
];

const ANDROID_UA_SALT = "hiro:ua-model:v1:";
const ANDROID_UA_DT_RE = /^(Music\/\S+\s+Android\/.*)\(dt:(?!66\))\d+\)$/;

/** Rewrites legacy persisted Android Music UAs carrying dt!=66 back to (dt:66). */
export function normalizeAndroidUserAgent(ua: string): string {
  if (!ua) return ua;
  const trimmed = ua.trim();
  if (!trimmed) return ua;
  return trimmed.replace(ANDROID_UA_DT_RE, "$1(dt:66)");
}

/** Deterministically selects an Android device model for `androidID` (exact SHA-1 modulo parity with Hiro/Go). */
export function androidDeviceModel(androidID: string): AndroidDeviceModel {
  const sum = sha1(utf8(ANDROID_UA_SALT + (androidID || "")));
  let mod = 0;
  const n = ANDROID_DEVICE_MODELS.length;
  for (let i = 0; i < sum.length; i++) {
    mod = (mod * 256 + sum[i]!) % n;
  }
  return ANDROID_DEVICE_MODELS[mod]!;
}

/** Builds the deterministic per-device AMS Store User-Agent for `androidID`. */
export function androidUserAgent(androidID: string): string {
  const m = androidDeviceModel(androidID);
  return `Music/6.0 Android/${m.osVersion} model/${m.model} build/${m.build} (dt:${m.dt})`;
}

/** Builds the deterministic per-device AuthKit X-MMe-Client-Info string for `androidID`. */
export function androidClientInfo(androidID: string): string {
  const m = androidDeviceModel(androidID);
  return `<${m.model}> <Android;${m.osVersion};${m.build}> <com.apple.AuthKit/1 (com.apple.android.music/6.0)>`;
}

/** Deterministic 20-byte SHA-1 hardware hash. */
export function hardwareHashFromAndroidID(androidID: string): Uint8Array {
  if (!androidID) {
    throw new Error("kotone: android_id must not be empty");
  }
  return sha1(utf8(`hiro:hardware:v1:${androidID}`));
}

/** Builds the full 111-character GUID for androidID. */
export function buildGUID(androidID: string, f2 = "", conf2 = ""): string {
  const aid = normalizeAndroidID(androidID);
  const f2Norm = checkSegment14(f2 || DEFAULT_F2, "f2");
  const f3 = checkSegment14(conf2 || ZERO_SEG14, "conf2");
  const f1Bytes = f1(aid);
  const f4Str = f4(aid);
  return [toHex(f1Bytes), f2Norm, f3, f4Str, ZERO_SEG14, ZERO_SEG14].join(".");
}

export function verifyGUID(guid: string, androidID: string): boolean {
  const aid = normalizeAndroidID(androidID);
  const parts = guid.split(".");
  if (parts.length !== 6) return false;
  for (let i = 0; i < 6; i++) {
    if (parts[i]!.length !== SEGMENT_LENGTHS[i]) return false;
  }
  const expF1 = toHex(f1(aid));
  const expF4 = f4(aid);
  return parts[0]!.toLowerCase() === expF1 && parts[3]!.toLowerCase() === expF4;
}

export function buildIdentity(androidID: string, f2 = DEFAULT_F2, origin = "derived"): DeviceIdentity {
  const trimmed = androidID.trim();
  if (!/^[0-9a-f]{16}$/.test(trimmed)) {
    throw new Error(`kotone: android_id must be 16 lowercase hex chars, got "${trimmed}"`);
  }
  const guid = buildGUID(trimmed, f2 || DEFAULT_F2, "");
  if (guid.length !== 111) {
    throw new Error(`kotone: unexpected GUID length ${guid.length}`);
  }
  return {
    androidId: trimmed,
    guid,
    deviceId: deviceIDFromAndroidID(trimmed),
    storeGuid: storeGUIDFromAndroidID(trimmed),
    origin: origin || "derived",
  };
}

/**
 * Derives a full deterministic DeviceIdentity from an Apple ID username/email.
 * When `f2` is omitted, derives a deterministic per-device non-zero 14-hex F2
 * from `android_id` (aligned with Hiro 37e8a30); pass an explicit `f2` to
 * preserve an existing device's F2 across re-provisioning.
 */
export function identityFromUsername(username: string, f2?: string): DeviceIdentity {
  const aid = androidIDFromUsername(username);
  const resolvedF2 = f2 === undefined ? f2FromAndroidID(aid) : f2;
  return buildIdentity(aid, resolvedF2, "username");
}
