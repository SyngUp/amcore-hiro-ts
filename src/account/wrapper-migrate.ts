// Strictly zero-dependency pure-TS port of Hiro/amcore-hiro-go closed-form
// legacy wrapper migration (account/wrapper_migrate.go).
// Works identically in browsers (file drop / zip map) and Node.js (`readWrapperDirFiles`).

import {
  DEFAULT_F2,
  androidUserAgent,
  buildGUID,
  deviceIDFromAndroidID,
  storeGUIDFromAndroidID,
  verifyGUID,
} from "../fairplay/identity.js";
import type { DeviceProfileFile, SessionCookie, StoreSessionFile } from "../store/types.js";
import { fromB64, toB64, toHex, utf8 } from "../util/bytes.js";
import { deviceKeyFromState, otpHeaderFromState } from "./adi.js";
import { DEFAULT_COOKIE_DOMAIN } from "./run-session.js";
import {
  evaluateSubscriptionStatus,
  sanitizeAccountFlags,
  type SubscriptionStatus,
} from "./session-status.js";
import { PROFILE_STORE, validateStateBody } from "./state-file.js";
import { wrapperRunFlow, type WrapperFields } from "./wrapper-container.js";
import {
  openSqliteReadOnly,
  sqliteAsInt,
  sqliteHasColumns,
  sqliteRowField,
  type SqliteRow,
  type SqliteValue,
} from "./wrapper-sqlite.js";

const APPLE_COREDATA_EPOCH_OFFSET = 978307200.0;
const FATAL_UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

const WRAPPER_REQUIRED_FILES = [
  "ANDROID_ID",
  "STOREFRONT_ID",
  "DEV_TOKEN",
  "adi.pb",
  "IC-Info.sids",
  "mpl_db/accounts.sqlitedb",
  "mpl_db/cookies.sqlitedb",
  "mpl_db/kvs.sqlitedb",
] as const;

const WRAPPER_AID_RE = /^[0-9a-f]{16}$/;
const WRAPPER_STOREFRONT_RE = /^[0-9]{6}(?:-[0-9]+(?:,[0-9]+)*)?$/;
const WRAPPER_DIGITS_RE = /^[0-9]+$/;

/**
 * Map of relative forward-slash paths inside a legacy wrapper data directory to raw bytes or text.
 * Examples: `"ANDROID_ID"`, `"DEV_TOKEN"`, `"MEDIA_TOKEN"`, `"adi.pb"`, `"IC-Info.sids"`,
 * `"mpl_db/accounts.sqlitedb"`, `"mpl_db/accounts.sqlitedb-wal"`.
 */
export type WrapperFileMap = Record<string, Uint8Array | string>;

export interface WrapperData {
  androidId: string;
  storefront: string;
  dsid: string;
  apiToken: string;
  apiTokenIat: number;
  apiTokenExp: number;
  mediaToken: string;
  passwordToken: string;
  accountFlags: Record<string, unknown>;
  cookies: SessionCookie[];
  container: Uint8Array;
  sids: Uint8Array;
  warnings: string[];
}

export interface WrapperIdentityDoc {
  username: string;
  android_id: string;
  guid: string;
  device_id: string;
}

export interface WrapperBundle {
  device: DeviceProfileFile;
  session: StoreSessionFile & {
    mediaUserTokenAcquiredAt?: number;
    migration: {
      source: "wrapper";
      subscriptionStatusInferred: true;
    };
  };
  identity: WrapperIdentityDoc;
  storeDoc: Record<string, unknown>;
  sids: Uint8Array;
  guidF2: string;
  cookieCount: number;
  subscriptionStatusInferred: true;
  precheck: SubscriptionStatus;
  warnings: string[];
}

export interface WrapperConvertOptions {
  /** Override wall-clock time in ms for DEV_TOKEN expiry warning and verification checks. */
  nowMs?: number;
  /** Optional test hook overriding container decryption. */
  decodeFlow?: (container: Uint8Array, aid: string) => WrapperFields;
}

function normalizeFileMap(files: WrapperFileMap): Map<string, Uint8Array> {
  const out = new Map<string, Uint8Array>();
  for (const [rawKey, rawVal] of Object.entries(files)) {
    const key = rawKey.replace(/\\/g, "/").replace(/^\.?\//, "");
    if (!key) continue;
    const bytes = typeof rawVal === "string" ? utf8(rawVal) : rawVal;
    out.set(key, bytes);
  }
  return out;
}

function readWrapperTextBytes(raw: Uint8Array | undefined, displayName: string): string {
  if (!raw) {
    throw new Error("account: could not read wrapper data: invalid file, SQLite schema, or account metadata");
  }
  let text: string;
  try {
    text = FATAL_UTF8_DECODER.decode(raw);
  } catch {
    throw new Error("account: could not read wrapper data: invalid file, SQLite schema, or account metadata");
  }
  const val = text.trim();
  if (!val) throw new Error(`account: wrapper file is empty: ${displayName}`);
  return val;
}

function findWrapperMediaTokenKey(fileMap: Map<string, Uint8Array>): string {
  const matches: string[] = [];
  for (const key of fileMap.keys()) {
    if (key.includes("/")) continue;
    if (key === "DEV_TOKEN" || !key.endsWith("_TOKEN")) continue;
    matches.push(key);
  }
  matches.sort();
  if (matches.length !== 1) {
    throw new Error(
      "account: wrapper data directory must contain exactly one media *_TOKEN file besides DEV_TOKEN",
    );
  }
  return matches[0]!;
}

function wrapperFormatDsid(v: unknown): string | null {
  if (typeof v === "string") return v ? v : null;
  if (typeof v === "bigint") return v.toString();
  if (typeof v === "number") {
    if (!Number.isFinite(v) || Math.trunc(v) !== v) return null;
    return String(Math.trunc(v));
  }
  return null;
}

function wrapperFiniteNumber(v: unknown): number | null {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "bigint") return Number(v);
  if (typeof v === "string" && v.trim()) {
    const n = Number(v);
    if (Number.isFinite(n)) return n;
  }
  return null;
}

function parseWrapperJwtClaims(token: string): { dsid: string; iat: number; exp: number } {
  const errBad = "account: DEV_TOKEN must be a JWT with dsid, iat and exp claims";
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error(errBad);
  let seg = parts[1]!.replace(/-/g, "+").replace(/_/g, "/");
  const rem = seg.length % 4;
  if (rem !== 0) seg += "=".repeat(4 - rem);
  let raw: Uint8Array;
  try {
    raw = fromB64(seg);
  } catch {
    throw new Error(errBad);
  }
  let text: string;
  try {
    text = FATAL_UTF8_DECODER.decode(raw);
  } catch {
    throw new Error(errBad);
  }
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new Error(errBad);
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw new Error(errBad);
  const rec = doc as Record<string, unknown>;
  // Preserve exact digit string if raw JSON carries a large integer dsid beyond 2^53.
  let dsid = wrapperFormatDsid(rec.dsid);
  const rawDsidMatch = /"dsid"\s*:\s*([0-9]+)/.exec(text);
  if (rawDsidMatch?.[1]) dsid = rawDsidMatch[1];
  if (!dsid || !WRAPPER_DIGITS_RE.test(dsid)) throw new Error(errBad);
  const iat = wrapperFiniteNumber(rec.iat);
  const exp = wrapperFiniteNumber(rec.exp);
  if (iat === null || exp === null) throw new Error(errBad);
  return { dsid, iat, exp };
}

function parseWrapperAccountFlags(raw: SqliteValue | undefined): Record<string, unknown> {
  if (raw === null || raw === undefined) return {};
  if (typeof raw !== "string") {
    throw new Error("account: could not read wrapper data: invalid file, SQLite schema, or account metadata");
  }
  if (raw === "") return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("account: could not read wrapper data: invalid file, SQLite schema, or account metadata");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("account: wrapper accountFlags must be a JSON object");
  }
  return parsed as Record<string, unknown>;
}

function parseWrapperCookieExpiry(raw: SqliteValue | undefined): number | undefined {
  if (raw === null || raw === undefined) return undefined;
  let seconds: number;
  if (typeof raw === "number") seconds = raw;
  else if (typeof raw === "bigint") seconds = Number(raw);
  else if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) {
      throw new Error("account: could not read wrapper data: invalid file, SQLite schema, or account metadata");
    }
    seconds = Number(trimmed);
    if (Number.isNaN(seconds)) {
      throw new Error("account: could not read wrapper data: invalid file, SQLite schema, or account metadata");
    }
  } else {
    throw new Error("account: could not read wrapper data: invalid file, SQLite schema, or account metadata");
  }
  if (!Number.isFinite(seconds)) throw new Error("account: invalid wrapper cookie expiry");
  if (seconds <= 0) return undefined;
  if (seconds <= 1e10) seconds += APPLE_COREDATA_EPOCH_OFFSET;
  return seconds;
}

function wrapperAnyToString(v: SqliteValue | undefined): string {
  if (v === null || v === undefined) return "None";
  if (typeof v === "string") return v;
  if (v instanceof Uint8Array) return new TextDecoder("utf-8").decode(v);
  return String(v);
}

function normalizeWrapperCookies(cookies: readonly SessionCookie[]): SessionCookie[] {
  const out: SessionCookie[] = [];
  for (const c of cookies) {
    if (!c.name) continue;
    const item: SessionCookie = {
      name: c.name,
      value: c.value,
      domain: c.domain || DEFAULT_COOKIE_DOMAIN,
      path: c.path || "/",
    };
    if (c.expires !== undefined) item.expires = c.expires;
    out.push(item);
  }
  return out;
}

/**
 * Reads and validates all required files from a legacy wrapper directory map without
 * mutating any input buffers.
 */
export function readWrapperFiles(files: WrapperFileMap, nowMs = Date.now()): WrapperData {
  const fileMap = normalizeFileMap(files);
  const missing: string[] = [];
  for (const rel of WRAPPER_REQUIRED_FILES) {
    if (!fileMap.has(rel)) missing.push(rel);
  }
  if (missing.length > 0) {
    throw new Error(`account: incomplete wrapper data directory; missing: ${missing.join(", ")}`);
  }

  const mediaKey = findWrapperMediaTokenKey(fileMap);
  const aid = readWrapperTextBytes(fileMap.get("ANDROID_ID"), "ANDROID_ID");
  if (!WRAPPER_AID_RE.test(aid)) {
    throw new Error("account: ANDROID_ID must contain 16 lowercase hex characters");
  }
  const storefront = readWrapperTextBytes(fileMap.get("STOREFRONT_ID"), "STOREFRONT_ID");
  if (!WRAPPER_STOREFRONT_RE.test(storefront)) {
    throw new Error("account: invalid STOREFRONT_ID");
  }
  const apiToken = readWrapperTextBytes(fileMap.get("DEV_TOKEN"), "DEV_TOKEN");
  const claims = parseWrapperJwtClaims(apiToken);
  const mediaToken = readWrapperTextBytes(fileMap.get(mediaKey), mediaKey);

  const badDbMsg = "account: could not read wrapper data: invalid file, SQLite schema, or account metadata";

  let accountRows: SqliteRow[];
  let accountCols: string[];
  try {
    const db = openSqliteReadOnly(
      fileMap.get("mpl_db/accounts.sqlitedb")!,
      fileMap.get("mpl_db/accounts.sqlitedb-wal"),
    );
    ({ rows: accountRows, columns: accountCols } = db.readTableRowsWithColumns("account"));
  } catch {
    throw new Error(badDbMsg);
  }
  if (!sqliteHasColumns(accountCols, "dsid", "storeFront", "accountFlags", "id", "active")) {
    throw new Error(badDbMsg);
  }
  const activeRows = accountRows.filter((row) => sqliteAsInt(sqliteRowField(row, "active").value) === 1);
  const candidates = activeRows.length > 0 ? activeRows : accountRows;
  if (candidates.length !== 1) {
    throw new Error("account: wrapper accounts must identify exactly one active account");
  }
  const acctRow = candidates[0]!;
  const dsid = wrapperFormatDsid(sqliteRowField(acctRow, "dsid").value);
  if (!dsid) throw new Error(badDbMsg);
  if (dsid !== claims.dsid) {
    throw new Error("account: DEV_TOKEN dsid does not match wrapper account dsid");
  }
  const accountFlags = parseWrapperAccountFlags(sqliteRowField(acctRow, "accountFlags").value);

  let kvsRows: SqliteRow[];
  let kvsCols: string[];
  try {
    const db = openSqliteReadOnly(
      fileMap.get("mpl_db/kvs.sqlitedb")!,
      fileMap.get("mpl_db/kvs.sqlitedb-wal"),
    );
    ({ rows: kvsRows, columns: kvsCols } = db.readTableRowsWithColumns("value"));
  } catch {
    throw new Error(badDbMsg);
  }
  if (!sqliteHasColumns(kvsCols, "key", "value")) throw new Error(badDbMsg);
  const wantKey = `Account.XToken:${dsid}`;
  const xtokenRows: SqliteRow[] = [];
  let matchingRows: SqliteRow[] = [];
  for (const row of kvsRows) {
    const k = sqliteRowField(row, "key");
    const v = sqliteRowField(row, "value");
    if (!k.found || !v.found) throw new Error(badDbMsg);
    if (typeof k.value !== "string" || !k.value.startsWith("Account.XToken:")) continue;
    xtokenRows.push(row);
    if (k.value === wantKey) matchingRows.push(row);
  }
  if (matchingRows.length === 0 && xtokenRows.length === 1) {
    const soleKey = String(sqliteRowField(xtokenRows[0]!, "key").value ?? "");
    const suffix = soleKey.slice("Account.XToken:".length);
    // Reject explicit mismatched numeric DSIDs to prevent cross-account token mixup.
    if (!WRAPPER_DIGITS_RE.test(suffix)) {
      matchingRows = xtokenRows;
    }
  }
  if (matchingRows.length !== 1) {
    throw new Error("account: wrapper account requires one 52-character Account.XToken password token");
  }
  const rawPwd = sqliteRowField(matchingRows[0]!, "value").value;
  if (typeof rawPwd !== "string" || rawPwd.length !== 52) {
    throw new Error("account: wrapper account requires one 52-character Account.XToken password token");
  }

  let cookieRows: SqliteRow[];
  let cookieCols: string[];
  try {
    const db = openSqliteReadOnly(
      fileMap.get("mpl_db/cookies.sqlitedb")!,
      fileMap.get("mpl_db/cookies.sqlitedb-wal"),
    );
    ({ rows: cookieRows, columns: cookieCols } = db.readTableRowsWithColumns("cookies"));
  } catch {
    throw new Error(badDbMsg);
  }
  if (!sqliteHasColumns(cookieCols, "name", "value", "domain", "path", "expire_time")) {
    throw new Error(badDbMsg);
  }
  const cookies: SessionCookie[] = [];
  for (const row of cookieRows) {
    const fName = sqliteRowField(row, "name");
    const fVal = sqliteRowField(row, "value");
    const fDom = sqliteRowField(row, "domain");
    const fPath = sqliteRowField(row, "path");
    const fExp = sqliteRowField(row, "expire_time");
    if (!fName.found || !fVal.found || !fDom.found || !fPath.found || !fExp.found) {
      throw new Error(badDbMsg);
    }
    const expires = parseWrapperCookieExpiry(fExp.value);
    const cookie: SessionCookie = {
      name: wrapperAnyToString(fName.value),
      value: wrapperAnyToString(fVal.value),
      domain: typeof fDom.value === "string" ? fDom.value : "",
      path: typeof fPath.value === "string" ? fPath.value : "",
    };
    if (expires !== undefined) cookie.expires = expires;
    cookies.push(cookie);
  }

  const container = fileMap.get("adi.pb")!.slice();
  const sids = fileMap.get("IC-Info.sids")!.slice();
  const warnings: string[] = [];
  if (claims.exp <= nowMs / 1000) {
    warnings.push("DEV_TOKEN has expired; migrated credentials may require refresh");
  }

  return {
    androidId: aid,
    storefront,
    dsid,
    apiToken,
    apiTokenIat: claims.iat,
    apiTokenExp: claims.exp,
    mediaToken,
    passwordToken: rawPwd,
    accountFlags,
    cookies,
    container,
    sids,
    warnings,
  };
}

/**
 * Authenticates, decrypts, validates, and converts parsed `WrapperData` into
 * Hiro/amcore-compatible `DeviceProfileFile`, `StoreSessionFile`, `identity`,
 * `storeDoc`, and `IC-Info.sids`.
 */
export function convertWrapperData(data: WrapperData, opts?: WrapperConvertOptions): WrapperBundle {
  const nowMs = opts?.nowMs ?? Date.now();
  const decodeFlow = opts?.decodeFlow ?? wrapperRunFlow;
  let fields: WrapperFields;
  try {
    fields = decodeFlow(data.container, data.androidId);
  } catch {
    throw new Error("account: wrapper container authentication or state decoding failed");
  }
  if (fields.f1 !== PROFILE_STORE) {
    throw new Error("account: wrapper container must contain a store profile");
  }
  try {
    validateStateBody({
      profile: fields.f1,
      profileData: fields.f2,
      secondary: fields.f3,
      encryptedSeed: fields.f4,
      extraData: fields.f5,
      option: null,
    });
  } catch {
    throw new Error("account: wrapper container authentication or state decoding failed");
  }

  const aid = data.androidId;
  const guid = buildGUID(aid, "", "");
  const agent = androidUserAgent(aid);
  const deviceId = deviceIDFromAndroidID(aid);
  const storeGuid = storeGUIDFromAndroidID(aid);

  const device: DeviceProfileFile = {
    android_id: aid,
    guid,
    storefront: data.storefront,
    store_guid: storeGuid,
    device_id: deviceId,
    user_agent: agent,
    platform_name: "store",
    local_user_hash: "",
    routing_info: "",
    state: {
      profile: "0xffffffffffffffff",
      profile_data: toHex(fields.f2),
      secondary: toHex(fields.f3),
      encrypted_seed: toHex(fields.f4),
      extra_data: toHex(fields.f5),
      option: null,
    },
  };

  // Offline cryptographic verification of migrated device (aligned with Go verifyMigratedStagingDir).
  if (!WRAPPER_AID_RE.test(device.android_id) || !verifyGUID(device.guid, device.android_id)) {
    throw new Error("account: migrated device failed verification");
  }
  try {
    deviceKeyFromState(device.state);
    otpHeaderFromState(device.state, Math.floor(nowMs / 1000));
  } catch {
    throw new Error("account: migrated device failed verification");
  }

  const identity: WrapperIdentityDoc = {
    username: "",
    android_id: aid,
    guid,
    device_id: deviceId,
  };

  const normalizedCookies = normalizeWrapperCookies(data.cookies);
  const machineId = toB64(fields.f2);
  const subscriptionStatus = {
    music: {
      status: "Enabled",
    },
  };
  const sanitizedFlags = sanitizeAccountFlags(data.accountFlags);

  const session: WrapperBundle["session"] = {
    dsid: data.dsid,
    passwordToken: data.passwordToken,
    storefront: data.storefront,
    cookies: normalizedCookies,
    userAgent: agent,
    guid,
    machine_id: machineId,
    subscriptionStatus,
    mediaUserToken: data.mediaToken,
    apiToken: data.apiToken,
    migration: {
      source: "wrapper",
      subscriptionStatusInferred: true,
    },
  };
  if (sanitizedFlags) session.accountFlags = sanitizedFlags;
  if (data.apiTokenExp > 0) session.apiTokenExpiresAt = data.apiTokenExp;
  if (data.apiTokenIat > 0) {
    session.mediaUserTokenAcquiredAt = data.apiTokenIat;
    session.ampAcquiredAt = data.apiTokenIat;
  }

  const precheck = evaluateSubscriptionStatus(
    session as unknown as Record<string, unknown>,
    nowMs,
    "session",
  );
  if (precheck.state !== "active") {
    throw new Error("account: migrated session failed subscription precheck");
  }

  const storeAcct: Record<string, unknown> = {
    dsPersonId: data.dsid,
    passwordToken: data.passwordToken,
    subscriptionStatus,
  };
  if (sanitizedFlags) storeAcct.accountFlags = sanitizedFlags;
  const storeDoc: Record<string, unknown> = {
    guid,
    user_agent: agent,
    machine_id: machineId,
    storefront: data.storefront,
    cookies: normalizedCookies,
    account: storeAcct,
  };

  return {
    device,
    session,
    identity,
    storeDoc,
    sids: data.sids.slice(),
    guidF2: DEFAULT_F2,
    cookieCount: data.cookies.length,
    subscriptionStatusInferred: true,
    precheck,
    warnings: [...data.warnings],
  };
}

/**
 * Convenience entry point: reads, authenticates, validates, and converts a legacy wrapper
 * directory file map into a verified Hiro/amcore `WrapperBundle`.
 */
export function convertWrapperFiles(
  files: WrapperFileMap,
  opts?: WrapperConvertOptions,
): WrapperBundle {
  const data = readWrapperFiles(files, opts?.nowMs);
  return convertWrapperData(data, opts);
}
