// Pure-TS port of amcore-hiro-go/account/provisioning.go and profile.go (ProvisionStore).
import { aesEcbDecrypt, aesEcbEncrypt, SBOX, sha1, sha256 } from "../crypto/index.js";
import {
  androidClientInfo,
  androidUserAgent,
  deviceIDFromAndroidID,
  hardwareHashFromAndroidID,
  normalizeAndroidUserAgent,
  storeGUIDFromAndroidID,
  type DeviceIdentity,
} from "../fairplay/identity.js";
import { header, type HttpClient, type HttpRequest, type HttpResponse } from "../net/http.js";
import { annotateGsaTlsError, assertGsaRedirectTarget, isAppleGsaHost, isAppleHost } from "../net/root-cas.js";
import { plistDecodeDict, plistEncode, type PlistDict } from "../util/plist.js";
import type { DeviceProfileFile } from "../store/types.js";
import { concat, fromB64, fromUtf8, putU32be, putU64be, toB64, toHex, u32be, utf8 } from "../util/bytes.js";
import { cryptoRandom as randomBytes } from "../util/rng.js";
import { AuthoritativeClock } from "./clock.js";
import { adiParamEndData, adiParamRequestData } from "./auth-tables.generated.js";
import { adjustHardwareMixer, adjustHardwareSeed, provRotl8 } from "./provisioning-adjust.generated.js";
import { windowsMachineGuid } from "./adi-profiles.js";

export const GSA_LOOKUP_URL = "https://gsa.apple.com/grandslam/GsService2/lookup";
export const STORE_BAG_URL = "https://init.itunes.apple.com/bag.xml?ix=6";
export const DEFAULT_AGENT = "Music/6.0 Android/14 model/Pixel 8 build/1447 (dt:66)";
export const DEFAULT_STOREFRONT = "143441-1,29";
const ANDROID_CONTROL_UA = "AppleMusic/6.0";

export const STOREFRONT_COUNTRY_CODES: Record<string, string> = {
  "143441": "us", "143442": "fr", "143443": "de", "143444": "gb", "143445": "at",
  "143446": "be", "143447": "fi", "143448": "gr", "143449": "ie", "143450": "it",
  "143451": "lu", "143452": "nl", "143453": "pt", "143454": "es", "143455": "ca",
  "143456": "se", "143457": "no", "143458": "dk", "143459": "ch", "143460": "au",
  "143461": "nz", "143462": "jp", "143463": "hk", "143464": "sg", "143465": "cn",
  "143466": "kr", "143467": "in", "143468": "mx", "143469": "ru", "143470": "tw",
  "143471": "vn", "143472": "za", "143473": "my", "143474": "ph", "143475": "th",
  "143476": "id", "143478": "pl", "143479": "sa", "143480": "tr", "143481": "ae",
  "143482": "hu", "143483": "cl", "143489": "cz", "143491": "il", "143492": "ua",
  "143501": "co", "143503": "br", "143505": "ar", "143507": "pe", "143515": "mo",
  "143516": "eg", "143561": "ng",
};

export const STOREFRONT_REGION: Record<string, { locale: string; timeZone: string }> = {
  us: { locale: "en_US", timeZone: "America/New_York" },
  gb: { locale: "en_GB", timeZone: "Europe/London" },
  cn: { locale: "zh_CN", timeZone: "Asia/Shanghai" },
  jp: { locale: "ja_JP", timeZone: "Asia/Tokyo" },
  hk: { locale: "zh_HK", timeZone: "Asia/Hong_Kong" },
  mo: { locale: "zh_MO", timeZone: "Asia/Macau" },
  tw: { locale: "zh_TW", timeZone: "Asia/Taipei" },
  kr: { locale: "ko_KR", timeZone: "Asia/Seoul" },
  de: { locale: "de_DE", timeZone: "Europe/Berlin" },
  fr: { locale: "fr_FR", timeZone: "Europe/Paris" },
  au: { locale: "en_AU", timeZone: "Australia/Sydney" },
  ca: { locale: "en_CA", timeZone: "America/Toronto" },
  it: { locale: "it_IT", timeZone: "Europe/Rome" },
  es: { locale: "es_ES", timeZone: "Europe/Madrid" },
  nl: { locale: "nl_NL", timeZone: "Europe/Amsterdam" },
  br: { locale: "pt_BR", timeZone: "America/Sao_Paulo" },
  mx: { locale: "es_MX", timeZone: "America/Mexico_City" },
  in: { locale: "en_IN", timeZone: "Asia/Kolkata" },
  sg: { locale: "en_SG", timeZone: "Asia/Singapore" },
  nz: { locale: "en_NZ", timeZone: "Pacific/Auckland" },
  se: { locale: "sv_SE", timeZone: "Europe/Stockholm" },
  no: { locale: "nb_NO", timeZone: "Europe/Oslo" },
  dk: { locale: "da_DK", timeZone: "Europe/Copenhagen" },
  fi: { locale: "fi_FI", timeZone: "Europe/Helsinki" },
  at: { locale: "de_AT", timeZone: "Europe/Vienna" },
  ch: { locale: "de_CH", timeZone: "Europe/Zurich" },
  be: { locale: "nl_BE", timeZone: "Europe/Brussels" },
  ie: { locale: "en_IE", timeZone: "Europe/Dublin" },
  pt: { locale: "pt_PT", timeZone: "Europe/Lisbon" },
  gr: { locale: "el_GR", timeZone: "Europe/Athens" },
  lu: { locale: "fr_LU", timeZone: "Europe/Luxembourg" },
  tr: { locale: "tr_TR", timeZone: "Europe/Istanbul" },
  ru: { locale: "ru_RU", timeZone: "Europe/Moscow" },
  vn: { locale: "vi_VN", timeZone: "Asia/Ho_Chi_Minh" },
  za: { locale: "en_ZA", timeZone: "Africa/Johannesburg" },
  my: { locale: "ms_MY", timeZone: "Asia/Kuala_Lumpur" },
  ph: { locale: "en_PH", timeZone: "Asia/Manila" },
  th: { locale: "th_TH", timeZone: "Asia/Bangkok" },
  id: { locale: "id_ID", timeZone: "Asia/Jakarta" },
  pl: { locale: "pl_PL", timeZone: "Europe/Warsaw" },
  sa: { locale: "ar_SA", timeZone: "Asia/Riyadh" },
  ae: { locale: "ar_AE", timeZone: "Asia/Dubai" },
  hu: { locale: "hu_HU", timeZone: "Europe/Budapest" },
  cl: { locale: "es_CL", timeZone: "America/Santiago" },
  cz: { locale: "cs_CZ", timeZone: "Europe/Prague" },
  il: { locale: "he_IL", timeZone: "Asia/Jerusalem" },
  ua: { locale: "uk_UA", timeZone: "Europe/Kyiv" },
  co: { locale: "es_CO", timeZone: "America/Bogota" },
  ar: { locale: "es_AR", timeZone: "America/Argentina/Buenos_Aires" },
  pe: { locale: "es_PE", timeZone: "America/Lima" },
  eg: { locale: "ar_EG", timeZone: "Africa/Cairo" },
  ng: { locale: "en_NG", timeZone: "Africa/Lagos" },
};

/** Reduces a numeric storefront header or two-letter code to a lowercase country code. */
export function storefrontCountry(storefront?: string | null, fallback = "us"): string {
  const raw = (storefront ?? "").trim();
  if (!raw) return fallback;
  if (/^[a-zA-Z]{2}$/.test(raw)) return raw.toLowerCase();
  const head = raw.split("-")[0]!.split(",")[0]!.trim();
  if (STOREFRONT_COUNTRY_CODES[head]) return STOREFRONT_COUNTRY_CODES[head]!;
  if (/^[a-zA-Z]{2}$/.test(head)) return head.toLowerCase();
  return fallback;
}

/** Returns the `{ locale, timeZone }` pair matching a storefront header (Hiro 17d59d3). */
export function storefrontRegion(
  storefront?: string | null,
  fallback = "us",
): { locale: string; timeZone: string } {
  return STOREFRONT_REGION[storefrontCountry(storefront, fallback)] ?? STOREFRONT_REGION.us!;
}

/** Appends `format=json&locale=<locale>` to a Store bag URL if not already present (Hiro 17d59d3). */
export function bagRequestUrl(baseUrl = STORE_BAG_URL, storefront?: string | null): string {
  if (baseUrl.includes("format=json")) return baseUrl;
  const { locale } = storefrontRegion(storefront);
  const sep = baseUrl.includes("?") ? "&" : "?";
  return `${baseUrl}${sep}format=json&locale=${locale.replace("_", "-")}`;
}

/** Resolves a DeviceProfileFile's effective User-Agent (persisted `user_agent` or derived Android UA). */
export function deviceProfileUserAgent(device?: DeviceProfileFile | null): string {
  if (!device) return DEFAULT_AGENT;
  const isAndroid = !device.platform_name || device.platform_name === "store" || device.platform_name === "android";
  if (device.user_agent?.trim()) {
    const trimmed = device.user_agent.trim();
    return isAndroid ? normalizeAndroidUserAgent(trimmed) : trimmed;
  }
  if (isAndroid) {
    return androidUserAgent(device.android_id);
  }
  return DEFAULT_AGENT;
}

const PROV_STATE_SIZE = 384;
const PROV_STORE_PKT_LEN = 260;
const PROV_CHALLENGE_MIN = 324;
const PROV_PTM_MARKER = 0xed9281d8;
export const PROFILE_STORE = "0xffffffffffffffff";
export const PROFILE_GRANDSLAM = "0xfffffffffffffffe";
export const GSA_PACKET_LEN = 276;
export const PLATFORM_MAC = 1;
export const PLATFORM_WINDOWS = 2;
export const PLATFORM_ANDROID = 4;
export const SUPPORTED_GSA_PLATFORMS = [PLATFORM_MAC, PLATFORM_WINDOWS, PLATFORM_ANDROID] as const;
const GSA_SECONDARY_SIZES: Record<number, number> = {
  [PLATFORM_MAC]: 400,
  [PLATFORM_WINDOWS]: 208,
  [PLATFORM_ANDROID]: 384,
};

export interface BodyEntropy {
  sessionRandom: Uint8Array; // 32B
  firstNonce: Uint8Array; // 20B
  secondNonce: Uint8Array; // 20B
  padding: Uint8Array; // 12B
}

export interface ProvMatrixColumn {
  sourceByte: number;
  rowMask: number;
  columnMap: Uint8Array; // 8B
}

export interface ProvMatrixCodec {
  offset: number;
  basisOffset: Uint8Array; // 8B
  columns: ProvMatrixColumn[]; // 8
}

export interface ResponseKeyParams {
  inputMatrixCodecs: ProvMatrixCodec[]; // 4
  encodedKeyMaps: Uint8Array[]; // 4 x 8B
  decodedKeyMaps: Uint8Array[]; // 4 x 8B
  roundKeyMasks: Uint8Array; // 176B
}

export interface SpimParams {
  key: Uint8Array; // 16B
  iv: Uint8Array; // 16B
}

export interface SelectorParams {
  key: Uint8Array; // 16B
  iv: Uint8Array; // 16B
  inputMask: Uint8Array; // 16B
}

export interface ProvStartParams {
  selector: SelectorParams;
  hardware: Uint8Array; // 272B
  spim: SpimParams;
  responseKey: ResponseKeyParams;
  hashSuffix: Uint8Array; // 24B
  digestKey: Uint8Array; // 16B
}

export interface ProvEndParams {
  spim: SpimParams;
  responseKey: ResponseKeyParams;
  keyDerivationKey: Uint8Array; // 16B
  authKey: Uint8Array; // 16B
}

class ParamReader {
  cursor = 0;
  private readonly data: Uint8Array;
  constructor(data: Uint8Array) {
    this.data = data;
  }
  readByte(): number {
    if (this.cursor >= this.data.length) throw new Error("auth: truncated algorithm parameters");
    return this.data[this.cursor++]!;
  }
  read(n: number): Uint8Array {
    if (n > this.data.length - this.cursor) throw new Error("auth: truncated algorithm parameters");
    const out = this.data.slice(this.cursor, this.cursor + n);
    this.cursor += n;
    return out;
  }
}

export function applyLinear(basis: Uint8Array, value: number): number {
  let res = 0;
  for (let bit = 0; bit < 8; bit++) {
    if (((value >>> bit) & 1) !== 0) res ^= basis[bit]!;
  }
  return res & 0xff;
}

export function aesMultiply(left: number, right: number): number {
  let a = left & 0xff;
  let b = right & 0xff;
  let res = 0;
  while (b !== 0) {
    if ((b & 1) !== 0) res ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi !== 0) a ^= 0x1b;
    b >>>= 1;
  }
  return res & 0xff;
}

export function expandAES128Key(key: Uint8Array): Uint8Array[] {
  if (key.length !== 16) throw new Error(`auth: AES-128 key must be 16 bytes, got ${key.length}`);
  const sched: Uint8Array[] = [key.slice()];
  let rcon = 1;
  for (let r = 1; r < 11; r++) {
    const prev = sched[r - 1]!;
    const cur = new Uint8Array(16);
    const trans = [
      SBOX[prev[13]!]! ^ rcon,
      SBOX[prev[14]!]!,
      SBOX[prev[15]!]!,
      SBOX[prev[12]!]!,
    ];
    for (let i = 0; i < 16; i++) {
      cur[i] = i < 4 ? prev[i]! ^ trans[i]! : prev[i]! ^ cur[i - 4]!;
    }
    sched.push(cur);
    rcon = aesMultiply(rcon, 2);
  }
  return sched;
}

export function aesBlockEncrypt(key: Uint8Array, block: Uint8Array): Uint8Array {
  return aesEcbEncrypt(key, block);
}

export function aesBlockDecrypt(key: Uint8Array, block: Uint8Array): Uint8Array {
  return aesEcbDecrypt(key, block);
}

function readProvMatrixCodec(r: ParamReader): ProvMatrixCodec {
  const offset = r.readByte();
  const basisOffset = r.read(8);
  const columns: ProvMatrixColumn[] = [];
  for (let i = 0; i < 8; i++) {
    const sourceByte = r.readByte();
    const rowMask = r.readByte();
    const columnMap = r.read(8);
    columns.push({ sourceByte, rowMask, columnMap });
  }
  return { offset, basisOffset, columns };
}

function readResponseKeyParams(r: ParamReader): ResponseKeyParams {
  const inputMatrixCodecs: ProvMatrixCodec[] = [];
  for (let i = 0; i < 4; i++) inputMatrixCodecs.push(readProvMatrixCodec(r));
  const encodedKeyMaps: Uint8Array[] = [];
  for (let i = 0; i < 4; i++) encodedKeyMaps.push(r.read(8));
  const decodedKeyMaps: Uint8Array[] = [];
  for (let i = 0; i < 4; i++) decodedKeyMaps.push(r.read(8));
  const roundKeyMasks = r.read(176);
  return { inputMatrixCodecs, encodedKeyMaps, decodedKeyMaps, roundKeyMasks };
}

export function parseProvStartParams(): ProvStartParams {
  const r = new ParamReader(adiParamRequestData);
  const selector: SelectorParams = {
    key: r.read(16),
    iv: r.read(16),
    inputMask: r.read(16),
  };
  const hardware = r.read(272);
  const spim: SpimParams = { key: r.read(16), iv: r.read(16) };
  const responseKey = readResponseKeyParams(r);
  const hashSuffix = r.read(24);
  const digestKey = r.read(16);
  if (r.cursor !== 988) throw new Error(`auth: request params cursor ${r.cursor} != 988`);
  return { selector, hardware, spim, responseKey, hashSuffix, digestKey };
}

export function parseProvEndParams(): ProvEndParams {
  const r = new ParamReader(adiParamEndData);
  const spim: SpimParams = { key: r.read(16), iv: r.read(16) };
  const responseKey = readResponseKeyParams(r);
  const keyDerivationKey = r.read(16);
  const authKey = r.read(16);
  if (r.cursor !== adiParamEndData.length) {
    throw new Error("auth: unread bytes in end parameters");
  }
  return { spim, responseKey, keyDerivationKey, authKey };
}

function invertByteMap(basis: Uint8Array): Uint8Array {
  const rows = new Uint16Array(8);
  for (let row = 0; row < 8; row++) {
    let val = 1 << (8 + row);
    for (let col = 0; col < 8; col++) {
      if ((basis[col]! & (1 << row)) !== 0) val |= 1 << col;
    }
    rows[row] = val;
  }
  for (let col = 0; col < 8; col++) {
    let pivot = col;
    while (pivot < 8 && (rows[pivot]! & (1 << col)) === 0) pivot++;
    if (pivot === 8) throw new Error("auth: singular linear map");
    const tmp = rows[col]!;
    rows[col] = rows[pivot]!;
    rows[pivot] = tmp;
    for (let row = 0; row < 8; row++) {
      if (row !== col && (rows[row]! & (1 << col)) !== 0) {
        rows[row] = rows[row]! ^ rows[col]!;
      }
    }
  }
  const inv = new Uint8Array(8);
  for (let col = 0; col < 8; col++) {
    for (let row = 0; row < 8; row++) {
      if ((rows[row]! & (1 << (8 + col))) !== 0) {
        inv[col] = inv[col]! | (1 << row);
      }
    }
  }
  return inv;
}

export function decodeResponseKey(material: Uint8Array, p: ResponseKeyParams): Uint8Array {
  if (material.length !== 240) {
    throw new Error(`auth: expected 240B SPIM material, got ${material.length}`);
  }
  const encMat = material.subarray(176, 240);
  const inverses: Uint8Array[] = [];
  for (const mc of p.inputMatrixCodecs) {
    const basis = mc.basisOffset.slice();
    for (const col of mc.columns) {
      if (col.sourceByte >= encMat.length) {
        throw new Error("auth: invalid SPIM matrix source byte");
      }
      const img = applyLinear(col.columnMap, encMat[col.sourceByte]!);
      for (let bit = 0; bit < 8; bit++) {
        if (((col.rowMask >>> bit) & 1) !== 0) basis[bit] = basis[bit]! ^ img;
      }
    }
    inverses.push(invertByteMap(basis));
  }
  const sched: Uint8Array[] = Array.from({ length: 11 }, () => new Uint8Array(16));
  for (let pos = 0; pos < 176; pos++) {
    const row = pos % 4;
    const encoded = applyLinear(p.encodedKeyMaps[row]!, material[pos]!) ^ p.roundKeyMasks[pos]!;
    const decoded = applyLinear(inverses[row]!, encoded);
    sched[Math.floor(pos / 16)]![pos % 16] = applyLinear(p.decodedKeyMaps[row]!, decoded);
  }
  const expanded = expandAES128Key(sched[0]!);
  for (let r = 0; r < 11; r++) {
    for (let i = 0; i < 16; i++) {
      if (expanded[r]![i] !== sched[r]![i]) {
        throw new Error("auth: SPIM response round keys do not form an AES-128 schedule");
      }
    }
  }
  return sched[0]!;
}

export function decodeSPIMMaterial(ct: Uint8Array, p: SpimParams): Uint8Array {
  if (ct.length !== 240) {
    throw new Error(`auth: expected 240B SPIM ciphertext, got ${ct.length}`);
  }
  let prev = p.iv;
  const out = new Uint8Array(240);
  for (let off = 0; off < 240; off += 16) {
    const blk = ct.subarray(off, off + 16);
    const pt = aesBlockDecrypt(p.key, blk);
    for (let i = 0; i < 16; i++) out[off + i] = pt[i]! ^ prev[i]!;
    prev = blk;
  }
  return out;
}

function provMixState(state: Uint8Array, distanceForward: boolean): void {
  for (let i = 0; i < 1536; i++) {
    let first: number;
    let second: number;
    let third: number;
    if (distanceForward) {
      first = state[(i + PROV_STATE_SIZE - 13) % PROV_STATE_SIZE]!;
      second = state[(i + PROV_STATE_SIZE - 57) % PROV_STATE_SIZE]!;
      third = state[(i + PROV_STATE_SIZE - 155) % PROV_STATE_SIZE]!;
    } else {
      const u = i >>> 0;
      first = state[((u - 13) >>> 0) % PROV_STATE_SIZE]!;
      second = state[((u - 57) >>> 0) % PROV_STATE_SIZE]!;
      third = state[((u - 155) >>> 0) % PROV_STATE_SIZE]!;
    }
    const slot = i % PROV_STATE_SIZE;
    const v = state[slot]!;
    state[slot] =
      ((v ^ provRotl8(first, 3)) + provRotl8(second, 5) - provRotl8(third, 7)) & 0xff;
  }
}

function makeProvisioningHardwareSeed(hwHash: Uint8Array, params: Uint8Array): Uint8Array {
  if (hwHash.length !== 20 || params.length !== 128) {
    throw new Error("auth: expected 20B hardware hash and 128B params");
  }
  let lenSum = 43;
  for (let i = 0; i < 146; i++) {
    lenSum = (lenSum + 14 * (hwHash[i % 20]! % 177)) % 177;
  }
  const out = new Uint8Array(80 + lenSum).fill(0xe5);
  const state = new Uint8Array(PROV_STATE_SIZE);
  for (let i = 0; i < PROV_STATE_SIZE; i++) state[i] = hwHash[i % 20]!;
  provMixState(state, true);
  adjustHardwareSeed(state, out, params);
  const size = out.length;
  for (let i = 0; i < PROV_STATE_SIZE; i++) out[i % size] = out[i % size]! ^ state[i]!;
  for (let i = 0; i < 256; i++) {
    const first = out[(i + size - (7 % size)) % size]!;
    const second = out[(i + size - (37 % size)) % size]!;
    const third = out[(i + size - (177 % size)) % size]!;
    out[i % size] =
      out[i % size]! ^ provRotl8(first, 1) ^ provRotl8(second, 6) ^ provRotl8(third, 5);
  }
  for (let i = 0; i < size; i++) out[i] = (out[i]! - 0x92) & 0xff;
  return out;
}

function mixProvisioningHardwareSeed(data: Uint8Array, params: Uint8Array): Uint8Array {
  if (data.length < 80 || data.length > 256 || params.length !== 128) {
    throw new Error("auth: expected 80..256B seed and 128B params");
  }
  const n = data.length;
  let lenSum = 11;
  for (let i = 0; i < n + 172; i++) {
    const dec = (data[i % n]! + 0x92) & 0xff;
    lenSum = (lenSum + 34 * (dec % 41)) % 41;
  }
  const out = new Uint8Array(20 + lenSum).fill(0x87);
  const state = new Uint8Array(PROV_STATE_SIZE);
  for (let i = 0; i < PROV_STATE_SIZE; i++) state[i] = (data[i % n]! + 0x92) & 0xff;
  provMixState(state, false);
  adjustHardwareMixer(state, out, params);
  const size = out.length;
  for (let i = 0; i < PROV_STATE_SIZE; i++) out[i % size] = out[i % size]! ^ state[i]!;
  for (let i = 0; i < 256; i++) {
    const u = i >>> 0;
    const first = out[((u - 7) >>> 0) % size]!;
    const second = out[((u - 37) >>> 0) % size]!;
    const third = out[((u - 177) >>> 0) % size]!;
    out[i % size] =
      out[i % size]! ^ provRotl8(first, 1) ^ provRotl8(second, 6) ^ provRotl8(third, 5);
  }
  return out;
}

export function makeProvisioningHardwareDigest(hwHash: Uint8Array, params256?: Uint8Array): Uint8Array {
  const params = params256 ?? parseProvStartParams().hardware.subarray(0, 256);
  if (params.length !== 256) throw new Error("auth: expected 256B hardware params");
  const seed = makeProvisioningHardwareSeed(hwHash, params.subarray(0, 128));
  const mixed = mixProvisioningHardwareSeed(seed, params.subarray(128, 256));
  return sha1(mixed);
}

export function encryptProvInput(
  data: Uint8Array,
  key: Uint8Array,
  iv: Uint8Array,
  inputMask: Uint8Array,
): Uint8Array {
  if (data.length !== 32) throw new Error("auth: expected 32B provisioning input");
  let prev: Uint8Array = iv.slice();
  const out = new Uint8Array(32);
  for (let off = 0; off < 32; off += 16) {
    const blk = new Uint8Array(16);
    for (let i = 0; i < 16; i++) blk[i] = data[off + i]! ^ inputMask[i]! ^ prev[i]!;
    prev = aesBlockEncrypt(key, blk);
    out.set(prev, off);
  }
  return out;
}

export function takeSelectorEntropy(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(32);
  let n = 0;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) {
      out[n++] = bytes[i]!;
      if (n === 32) return out;
    }
  }
  throw new Error("auth: provisioning selector needs 32 nonzero random bytes");
}

export function hasEndPacketFormat(pkt: Uint8Array): boolean {
  if (![311, 375, 487, 503].includes(pkt.length)) return false;
  const ver = u32be(pkt, 0);
  const payloadSize = u32be(pkt, 20);
  const marker = u32be(pkt, pkt.length - 31);
  return ver === 4 && payloadSize === pkt.length - 55 && marker === PROV_PTM_MARKER;
}

export function verifyEndPacket(pkt: Uint8Array, authKey: Uint8Array): boolean {
  if (!hasEndPacketFormat(pkt)) return false;
  const sum = sha1(pkt.subarray(4, pkt.length - 27));
  const enc = aesBlockEncrypt(authKey, sum.subarray(0, 16));
  const exp = new Uint8Array(20);
  exp.set(enc, 0);
  exp.set(sum.subarray(16, 20), 16);
  let diff = 0;
  for (let i = 0; i < 20; i++) diff |= exp[i]! ^ pkt[pkt.length - 27 + i]!;
  return diff === 0;
}

export function parseStartParameters(): ProvStartParams {
  return parseProvStartParams();
}

export function parseEndParameters(): ProvEndParams {
  return parseProvEndParams();
}

export function parseSelectorSource(): [Uint8Array, Uint8Array] {
  if (adiParamRequestData.length !== 1020) throw new Error("auth: request_data must be 1020 bytes");
  return [adiParamRequestData.slice(988, 1004), adiParamRequestData.slice(1004, 1020)];
}

export interface ChallengeFields {
  encryptedMaterial: Uint8Array;
  encryptedDigestParameter: Uint8Array;
  echoedServerField: Uint8Array;
}

export function readChallengeFields(spim: Uint8Array): ChallengeFields {
  if (spim.length < PROV_CHALLENGE_MIN) {
    throw new Error("auth: provisioning challenge is truncated");
  }
  if (
    u32be(spim, 0) !== 4 ||
    u32be(spim, 4) !== 240 ||
    u32be(spim, 264) !== 52 ||
    u32be(spim, 268) !== 4
  ) {
    throw new Error("auth: unsupported provisioning challenge field layout");
  }
  return {
    encryptedMaterial: spim.slice(8, 248),
    encryptedDigestParameter: spim.slice(248, 264),
    echoedServerField: spim.slice(264, 324),
  };
}

export function transformEndDigest(digest: Uint8Array, key: Uint8Array): Uint8Array {
  if (digest.length !== 20) throw new Error("auth: digest must be 20 bytes");
  const block = aesBlockEncrypt(key, digest.subarray(0, 16));
  return concat(block, digest.subarray(16, 20));
}

export function verifyChallenge(spim: Uint8Array, authenticationKey: Uint8Array): boolean {
  if (spim.length !== 347) return false;
  if (
    u32be(spim, 0) !== 4 ||
    u32be(spim, 4) !== 240 ||
    u32be(spim, 264) !== 52 ||
    u32be(spim, 268) !== 4 ||
    u32be(spim, 320) !== 0xed9281d8
  ) {
    return false;
  }
  const tag = transformEndDigest(sha1(spim.subarray(4, 324)), authenticationKey);
  let diff = 0;
  for (let i = 0; i < tag.length; i++) diff |= tag[i]! ^ spim[324 + i]!;
  return diff === 0;
}

export function makeSelectorInput(
  randomBytes32: Uint8Array,
  sourceKey: Uint8Array,
  sourceIV: Uint8Array,
  inputMask: Uint8Array,
): Uint8Array {
  const out = encryptProvInput(randomBytes32, sourceKey, sourceIV, new Uint8Array(16));
  for (let i = 0; i < out.length; i++) out[i] = out[i]! ^ inputMask[i % 16]!;
  return out;
}

export function hardwareTag(hardwareHash: Uint8Array, parameters: Uint8Array): Uint8Array {
  if (parameters.length !== 272) throw new Error("auth: hardware parameters must be 272 bytes");
  const digest = makeProvisioningHardwareDigest(hardwareHash, parameters.subarray(0, 256));
  const encrypted = aesBlockEncrypt(parameters.subarray(256, 272), digest.subarray(0, 16));
  const out = new Uint8Array(20);
  out.set(encrypted, 0);
  out.set(digest.subarray(16, 20), 16);
  return out;
}

export function makeProvisioningBody(
  encryptedMaterial: Uint8Array,
  deviceTag: Uint8Array,
  entropy: BodyEntropy,
  dsid: bigint | number,
  unixSeconds: number,
  platform = 2,
): Uint8Array {
  if (encryptedMaterial.length !== 32 || deviceTag.length !== 20) {
    throw new Error("auth: expected 32 bytes of material and a 20-byte device tag");
  }
  if (
    entropy.sessionRandom.length !== 32 ||
    entropy.firstNonce.length !== 20 ||
    entropy.secondNonce.length !== 20 ||
    entropy.padding.length !== 12
  ) {
    throw new Error("auth: invalid provisioning body entropy lengths");
  }
  const body = new Uint8Array(160);
  putU32be(body, 0, 32);
  body.set(encryptedMaterial, 4);
  putU32be(body, 36, 32);
  body.set(entropy.sessionRandom, 40);
  body.set(deviceTag, 72);
  body.set(entropy.firstNonce, 92);
  body.set(entropy.secondNonce, 112);
  putU64be(body, 132, BigInt.asUintN(64, BigInt(dsid)));
  putU32be(body, 140, unixSeconds >>> 0);
  putU32be(body, 144, platform >>> 0);
  body.set(entropy.padding, 148);
  return body;
}

export function makeStartBody(
  selectorInput: Uint8Array,
  hardwareHash: Uint8Array,
  entropy: BodyEntropy,
  dsid: bigint | number,
  unixSeconds: number,
  parameters: ProvStartParams,
  platform = 2,
): Uint8Array {
  const encrypted = encryptProvInput(
    selectorInput,
    parameters.selector.key,
    parameters.selector.iv,
    parameters.selector.inputMask,
  );
  const tag = hardwareTag(hardwareHash, parameters.hardware);
  return makeProvisioningBody(encrypted, tag, entropy, dsid, unixSeconds, platform);
}

export function decryptAuthenticatedEndPacket(
  spimCiphertext: Uint8Array,
  packet: Uint8Array,
  trustKey: Uint8Array,
  params: { spim: SpimParams; responseKey: ResponseKeyParams; keyDerivationKey: Uint8Array; authenticationKey: Uint8Array },
): Uint8Array {
  if (!verifyEndPacket(packet, params.authenticationKey)) {
    throw new Error("auth: PTM packet framing or authentication is invalid");
  }
  const material = decodeSPIMMaterial(spimCiphertext, params.spim);
  const respKey = decodeResponseKey(material, params.responseKey);
  const inter = aesBlockEncrypt(respKey, trustKey);
  const payloadKey = aesBlockEncrypt(params.keyDerivationKey, inter);
  const size = packet.length - 55;
  const payload = new Uint8Array(size);
  let prev = packet.subarray(4, 20);
  for (let off = 0; off < size; off += 16) {
    const blk = packet.subarray(24 + off, 24 + off + 16);
    const pt = aesBlockDecrypt(payloadKey, blk);
    const n = Math.min(16, size - off);
    for (let i = 0; i < n; i++) payload[off + i] = pt[i]! ^ prev[i]!;
    prev = blk;
  }
  return payload;
}

export class StoreProvisioningSession {
  private readonly challenge: Uint8Array;
  private readonly startBody: Uint8Array;
  private readonly packet: Uint8Array;

  constructor(
    challenge: Uint8Array,
    selectorRandom: Uint8Array,
    hwHash: Uint8Array,
    entropy: BodyEntropy,
    nonce: Uint8Array,
    unixSeconds: number,
  ) {
    if (nonce.length !== 16 || hwHash.length !== 20) {
      throw new Error("auth: nonce must be 16B and hardware_hash 20B");
    }
    if (
      entropy.sessionRandom.length !== 32 ||
      entropy.firstNonce.length !== 20 ||
      entropy.secondNonce.length !== 20 ||
      entropy.padding.length !== 12
    ) {
      throw new Error("auth: invalid bodyEntropy lengths");
    }
    if (challenge.length < PROV_CHALLENGE_MIN) {
      throw new Error("auth: provisioning challenge truncated");
    }
    if (
      u32be(challenge, 0) !== 4 ||
      u32be(challenge, 4) !== 240 ||
      u32be(challenge, 264) !== 52 ||
      u32be(challenge, 268) !== 4
    ) {
      throw new Error("auth: unsupported provisioning challenge layout");
    }

    const start = parseProvStartParams();
    const sourceKey = adiParamRequestData.subarray(988, 1004);
    const sourceIV = adiParamRequestData.subarray(1004, 1020);
    const selected = takeSelectorEntropy(selectorRandom);
    const selIn = encryptProvInput(selected, sourceKey, sourceIV, new Uint8Array(16));
    for (let i = 0; i < selIn.length; i++) {
      selIn[i] = selIn[i]! ^ start.selector.inputMask[i % 16]!;
    }
    const encMat = encryptProvInput(
      selIn,
      start.selector.key,
      start.selector.iv,
      start.selector.inputMask,
    );
    const hwDigest = makeProvisioningHardwareDigest(hwHash, start.hardware.subarray(0, 256));
    const hwEnc = aesBlockEncrypt(start.hardware.subarray(256, 272), hwDigest.subarray(0, 16));
    const hwTag = new Uint8Array(20);
    hwTag.set(hwEnc, 0);
    hwTag.set(hwDigest.subarray(16, 20), 16);

    const startBody = new Uint8Array(160);
    putU32be(startBody, 0, 32);
    startBody.set(encMat, 4);
    putU32be(startBody, 36, 32);
    startBody.set(entropy.sessionRandom, 40);
    startBody.set(hwTag, 72);
    startBody.set(entropy.firstNonce, 92);
    startBody.set(entropy.secondNonce, 112);
    putU64be(startBody, 132, 0xffffffffffffffffn); // dsid = -1
    putU32be(startBody, 140, unixSeconds >>> 0);
    putU32be(startBody, 144, 2); // platform = 2
    startBody.set(entropy.padding, 148);

    const material = decodeSPIMMaterial(challenge.subarray(8, 248), start.spim);
    const respKey = decodeResponseKey(material, start.responseKey);

    let prev: Uint8Array = nonce.slice();
    const ct = new Uint8Array(144);
    for (let off = 0; off < 144; off += 16) {
      const blk = new Uint8Array(16);
      for (let i = 0; i < 16; i++) blk[i] = prev[i]! ^ startBody[off + i]!;
      prev = aesBlockEncrypt(respKey, blk);
      ct.set(prev, off);
    }
    const digParam = aesBlockDecrypt(start.digestKey, challenge.subarray(248, 264));
    const tag = sha256(concat(ct, digParam, start.hashSuffix));

    const pkt = new Uint8Array(PROV_STORE_PKT_LEN);
    pkt[3] = 4;
    pkt.set(nonce, 4);
    pkt[23] = 144;
    pkt.set(ct, 24);
    pkt.set(tag, 168);
    pkt.set(challenge.subarray(264, 324), 200);

    this.challenge = challenge.slice();
    this.startBody = startBody;
    this.packet = pkt;
  }

  request(): Uint8Array {
    return this.packet.slice();
  }

  finish(ptm: Uint8Array, trustKey: Uint8Array): DeviceProfileFile["state"] {
    if (trustKey.length !== 16) throw new Error("auth: transport key must be 16 bytes");
    const end = parseProvEndParams();
    if (!verifyEndPacket(ptm, end.authKey)) {
      throw new Error("auth: PTM packet framing or authentication is invalid");
    }
    const material = decodeSPIMMaterial(this.challenge.subarray(8, 248), end.spim);
    const respKey = decodeResponseKey(material, end.responseKey);
    const inter = aesBlockEncrypt(respKey, trustKey);
    const payloadKey = aesBlockEncrypt(end.keyDerivationKey, inter);

    const size = ptm.length - 55;
    const payload = new Uint8Array(size);
    let prev = ptm.subarray(4, 20);
    for (let off = 0; off < size; off += 16) {
      const blk = ptm.subarray(24 + off, 24 + off + 16);
      const pt = aesBlockDecrypt(payloadKey, blk);
      const n = Math.min(16, size - off);
      for (let i = 0; i < n; i++) payload[off + i] = pt[i]! ^ prev[i]!;
      prev = blk;
    }
    if (payload.length !== 320) {
      throw new Error(`auth: unsupported store provisioning payload length ${payload.length}`);
    }
    if (u32be(payload, 0) !== 272 || u32be(payload, 276) !== 32) {
      throw new Error("auth: unsupported store provisioning payload fields");
    }
    for (let i = 0; i < 32; i++) {
      if (this.startBody[40 + i] !== payload[280 + i]) {
        throw new Error("auth: store response belongs to a different start session");
      }
    }
    return {
      profile: PROFILE_STORE,
      profile_data: toHex(this.startBody.subarray(72, 132)),
      secondary: toHex(payload.subarray(4, 276)),
      encrypted_seed: toHex(this.startBody.subarray(4, 36)),
      extra_data: "0000000000000000",
    };
  }
}

export class GrandSlamProvisioningSession {
  private readonly challenge: Uint8Array;
  private readonly startBody: Uint8Array;
  private readonly packet: Uint8Array;
  readonly platform: number;

  constructor(
    challenge: Uint8Array,
    selectorRandom: Uint8Array,
    hardwareHash: Uint8Array,
    entropy: BodyEntropy,
    nonce: Uint8Array,
    unixSeconds: number,
    opts: { platform?: number } = {},
  ) {
    const platform = opts.platform ?? PLATFORM_WINDOWS;
    if (!(SUPPORTED_GSA_PLATFORMS as readonly number[]).includes(platform)) {
      throw new Error(`auth: unsupported GrandSlam provisioning platform: ${platform}`);
    }
    if (nonce.length !== 16 || hardwareHash.length !== 20) {
      throw new Error("auth: nonce must be 16 bytes and the hardware hash 20 bytes");
    }
    const end = parseProvEndParams();
    if (!verifyChallenge(challenge, end.authKey)) {
      throw new Error("auth: SPIM challenge framing or authentication is invalid");
    }
    const start = parseProvStartParams();
    const [sourceKey, sourceIV] = parseSelectorSource();
    const selected = takeSelectorEntropy(selectorRandom);
    const selectorInput = makeSelectorInput(selected, sourceKey, sourceIV, start.selector.inputMask);
    this.challenge = challenge.slice();
    this.platform = platform;
    this.startBody = makeStartBody(
      selectorInput,
      hardwareHash,
      entropy,
      -2,
      unixSeconds,
      start,
      platform,
    );
    const fields = readChallengeFields(this.challenge);
    const material = decodeSPIMMaterial(fields.encryptedMaterial, start.spim);
    const respKey = decodeResponseKey(material, start.responseKey);
    let prev: Uint8Array = nonce.slice();
    const cipher = new Uint8Array(160);
    for (let off = 0; off < 160; off += 16) {
      const blk = new Uint8Array(16);
      for (let i = 0; i < 16; i++) blk[i] = prev[i]! ^ this.startBody[off + i]!;
      prev = aesBlockEncrypt(respKey, blk);
      cipher.set(prev, off);
    }
    const parameter = aesBlockDecrypt(start.digestKey, fields.encryptedDigestParameter);
    const tag = sha256(concat(cipher, parameter, start.hashSuffix));
    const pkt = new Uint8Array(GSA_PACKET_LEN);
    pkt[3] = 5;
    pkt.set(nonce, 4);
    pkt[23] = 160;
    pkt.set(cipher, 24);
    pkt.set(tag, 184);
    pkt.set(fields.echoedServerField, 216);
    this.packet = pkt;
  }

  request(): Uint8Array {
    return this.packet.slice();
  }

  finish(ptm: Uint8Array, trustKey: Uint8Array): DeviceProfileFile["state"] {
    if (trustKey.length !== 16) throw new Error("auth: trust key must be 16 bytes");
    const end = parseProvEndParams();
    if (!verifyEndPacket(ptm, end.authKey)) {
      throw new Error("auth: PTM packet framing or authentication is invalid");
    }
    const payload = decryptAuthenticatedEndPacket(
      this.challenge.subarray(8, 248),
      ptm,
      trustKey,
      {
        spim: end.spim,
        responseKey: end.responseKey,
        keyDerivationKey: end.keyDerivationKey,
        authenticationKey: end.authKey,
      },
    );
    const platform = u32be(this.startBody, 144);
    const secondarySize = GSA_SECONDARY_SIZES[platform];
    if (!secondarySize || payload.length !== secondarySize + 48) {
      throw new Error("auth: unsupported GrandSlam provisioning payload length");
    }
    if (u32be(payload, 0) !== secondarySize || u32be(payload, secondarySize + 4) !== 32) {
      throw new Error("auth: unsupported GrandSlam provisioning payload fields");
    }
    let diff = 0;
    for (let i = 0; i < 32; i++) diff |= this.startBody[40 + i]! ^ payload[secondarySize + 8 + i]!;
    if (diff !== 0) throw new Error("auth: GrandSlam response belongs to a different start session");
    return {
      profile: PROFILE_GRANDSLAM,
      profile_data: toHex(this.startBody.subarray(72, 132)),
      secondary: toHex(payload.subarray(4, 4 + secondarySize)),
      encrypted_seed: toHex(this.startBody.subarray(4, 36)),
      extra_data: "0000000000000000",
    };
  }
}

export function decodePlistOrJSON(body: Uint8Array): PlistDict {
  const txt = fromUtf8(body).trimStart();
  if (!txt) throw new Error("auth: empty response body");
  if (txt.startsWith("{")) {
    return JSON.parse(txt) as PlistDict;
  }
  return plistDecodeDict(body);
}

export function extractBytesField(doc: PlistDict, key: string): Uint8Array {
  const val = doc[key];
  if (val === undefined) throw new Error(`auth: missing binary field "${key}"`);
  if (val instanceof Uint8Array) return val;
  if (typeof val === "string") {
    let s = val.trim();
    const rem = s.length % 4;
    if (rem !== 0) s += "=".repeat(4 - rem);
    return fromB64(s);
  }
  throw new Error(`auth: field "${key}" has unexpected type`);
}

function asDict(v: unknown): PlistDict | undefined {
  return v && typeof v === "object" && !Array.isArray(v) && !(v instanceof Uint8Array)
    ? (v as PlistDict)
    : undefined;
}

/**
 * Executes a request against an Apple GSA endpoint using manual redirects so
 * non-HTTPS or non-GSA redirects are refused regardless of HttpClient transport.
 */
async function doGsaRequest(http: HttpClient, req: HttpRequest): Promise<HttpResponse> {
  let currentUrl = req.url;
  let currentReq = req;
  for (let hops = 0; ; hops++) {
    assertGsaRedirectTarget(currentUrl);
    const resp = await http.do({ ...currentReq, url: currentUrl, redirect: "manual" });
    const loc = header(resp, "location");
    if (loc && [301, 302, 303, 307, 308].includes(resp.status)) {
      if (hops >= 10) {
        throw new Error("auth: GSA provisioning stopped after 10 redirects");
      }
      const nextUrl = new URL(loc, currentUrl).toString();
      assertGsaRedirectTarget(nextUrl);
      currentUrl = nextUrl;
      if (
        resp.status === 303 ||
        ((resp.status === 301 || resp.status === 302) &&
          currentReq.method.toUpperCase() === "POST")
      ) {
        currentReq = { ...currentReq, method: "GET", body: undefined };
      }
      continue;
    }
    return resp;
  }
}

export interface ProvisionStoreOptions {
  startUrl?: string;
  startHeaders?: Record<string, string>;
  clock?: AuthoritativeClock;
  nowMs?: number;
}

export interface ProvisionChallengeOptions {
  storefront?: string;
  finishUrl?: string;
  userAgent?: string;
  locale?: string;
  clock?: AuthoritativeClock;
  nowMs?: number;
  signal?: AbortSignal;
}

function validateAppleHttpsUrl(rawUrl: string, label: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`auth: unexpected ${label} URL ${JSON.stringify(rawUrl)}`);
  }
  if (parsed.protocol !== "https:" || !isAppleHost(parsed.hostname)) {
    throw new Error(`auth: unexpected ${label} URL ${JSON.stringify(rawUrl)}`);
  }
  return parsed;
}

async function finishStoreSession(
  http: HttpClient,
  sess: StoreProvisioningSession,
  params: {
    finishURL: string;
    adiHeaders: Record<string, string>;
    storeGUID: string;
    id: DeviceIdentity;
    storefront: string;
    deviceID: string;
    localUserHash?: string;
    userAgent: string;
    clock?: AuthoritativeClock | null;
    signal?: AbortSignal;
  },
): Promise<DeviceProfileFile> {
  const finishReq = utf8(
    plistEncode({
      clientData: toB64(sess.request()),
      guid: params.storeGUID,
    }),
  );
  const finishResp = await http.do({
    method: "POST",
    url: params.finishURL,
    headers: params.adiHeaders,
    body: finishReq,
    signal: params.signal,
  });
  params.clock?.updateFromResponse(finishResp.url || params.finishURL, finishResp.headers);
  if (finishResp.status !== 200) {
    throw new Error(`auth: finish provisioning failed (HTTP ${finishResp.status})`);
  }
  const finished = decodePlistOrJSON(finishResp.body);
  const trustKey = extractBytesField(finished, "transportKey");
  const settingInfo = extractBytesField(finished, "settingInfo");
  const state = sess.finish(settingInfo, trustKey);

  const out: DeviceProfileFile = {
    android_id: params.id.androidId,
    device_id: params.deviceID,
    store_guid: params.storeGUID,
    guid: params.id.guid,
    storefront: params.storefront,
    platform_name: "store",
    user_agent: params.userAgent,
    state,
  };
  if (params.localUserHash) out.local_user_hash = params.localUserHash;
  return out;
}

/**
 * Performs live Apple Store ADI provisioning (Bag -> GSA/GSD lookup -> StartProvisioning -> EndProvisioning)
 * using per-device Android headers and returns a ready-to-use DeviceProfileFile (Hiro 37e8a30).
 */
export async function provisionStore(
  http: HttpClient,
  id: DeviceIdentity,
  storefront = DEFAULT_STOREFRONT,
  signal?: AbortSignal,
  opts?: ProvisionStoreOptions,
): Promise<DeviceProfileFile> {
  const sf = storefront || DEFAULT_STOREFRONT;
  const hwHash = hardwareHashFromAndroidID(id.androidId);
  const storeGUID = id.storeGuid || storeGUIDFromAndroidID(id.androidId);
  const deviceID = id.deviceId || deviceIDFromAndroidID(id.androidId);
  const clock = opts?.nowMs === undefined ? (opts?.clock ?? new AuthoritativeClock()) : null;
  const formatClientTime = (unixSec: number) =>
    new Date(unixSec * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const initialUnixSec = opts?.nowMs !== undefined ? Math.floor(opts.nowMs / 1000) : clock!.nowSeconds();
  const storeAgent = androidUserAgent(id.androidId);
  const { locale, timeZone } = storefrontRegion(sf);
  const localUserHash = toHex(sha256(utf8(deviceID)));

  const adiHeaders: Record<string, string> = {
    "User-Agent": storeAgent,
    "Content-Type": "application/x-apple-plist",
    "Accept-Language": locale.replace("_", "-"),
  };
  const controlHeaders: Record<string, string> = {
    "User-Agent": ANDROID_CONTROL_UA,
    "Content-Type": "application/x-www-form-urlencoded",
    "X-Mme-Device-Id": deviceID,
    "X-Apple-I-MD-LU": localUserHash,
    "X-Apple-Client-App-Name": "Music",
    "X-Apple-I-Client-Time": formatClientTime(initialUnixSec),
    "X-Apple-I-TimeZone": timeZone,
    "X-Apple-Locale": locale,
    "X-MMe-Client-Info": androidClientInfo(id.androidId),
  };

  // 1. Store Bag
  const bagResp = await http.do({
    method: "GET",
    url: STORE_BAG_URL,
    headers: adiHeaders,
    signal,
  });
  if (clock?.updateFromResponse(bagResp.url || STORE_BAG_URL, bagResp.headers)) {
    controlHeaders["X-Apple-I-Client-Time"] = formatClientTime(clock.nowSeconds());
  }
  if (bagResp.status !== 200) throw new Error(`auth: bag request failed (HTTP ${bagResp.status})`);
  let bag = decodePlistOrJSON(bagResp.body);
  const urlBag = asDict(bag.urlBag);
  if (urlBag) bag = urlBag;
  const finishURL = typeof bag["amd-finish-provisioning"] === "string" ? bag["amd-finish-provisioning"] : "";
  if (!finishURL) throw new Error("auth: bag missing amd-finish-provisioning");
  validateAppleHttpsUrl(finishURL, "amd-finish-provisioning");

  // 2. GSA Lookup (unless caller supplied explicit startUrl)
  let startURL = opts?.startUrl?.trim() ?? "";
  if (!startURL) {
    let lookupResp;
    try {
      lookupResp = await doGsaRequest(http, {
        method: "GET",
        url: GSA_LOOKUP_URL,
        headers: controlHeaders,
        signal,
      });
    } catch (err) {
      const annotated = annotateGsaTlsError(err);
      throw new Error(`auth: GSA lookup: ${annotated.message}`, { cause: annotated });
    }
    if (lookupResp.status !== 200) throw new Error(`auth: GSA lookup failed (HTTP ${lookupResp.status})`);
    if (clock?.updateFromResponse(lookupResp.url || GSA_LOOKUP_URL, lookupResp.headers)) {
      controlHeaders["X-Apple-I-Client-Time"] = formatClientTime(clock.nowSeconds());
    }
    const lookup = decodePlistOrJSON(lookupResp.body);
    const urls = asDict(lookup.urls);
    startURL = typeof urls?.midStartProvisioning === "string" ? urls.midStartProvisioning : "";
    if (!startURL) throw new Error("auth: GSA lookup missing midStartProvisioning");
  }
  const parsedStartURL = validateAppleHttpsUrl(startURL, "midStartProvisioning");

  if (opts?.startHeaders) {
    for (const [k, v] of Object.entries(opts.startHeaders)) {
      for (const existing of Object.keys(controlHeaders)) {
        if (existing.toLowerCase() === k.toLowerCase()) delete controlHeaders[existing];
      }
      controlHeaders[k] = v;
    }
  }
  let effectiveLU = localUserHash;
  for (const [k, v] of Object.entries(controlHeaders)) {
    if (k.toLowerCase() === "x-apple-i-md-lu") {
      effectiveLU = v;
      break;
    }
  }

  // 3. StartProvisioning
  const emptyReq = utf8(plistEncode({ Header: {}, Request: {} }));
  const useGsaRoots = isAppleGsaHost(parsedStartURL.hostname);
  const startReq: HttpRequest = {
    method: "POST",
    url: startURL,
    headers: controlHeaders,
    body: emptyReq,
    signal,
  };
  let startResp;
  try {
    startResp = useGsaRoots ? await doGsaRequest(http, startReq) : await http.do(startReq);
  } catch (err) {
    const wrapped = useGsaRoots ? annotateGsaTlsError(err) : err instanceof Error ? err : new Error(String(err));
    throw new Error(`auth: start provisioning: ${wrapped.message}`, { cause: wrapped });
  }
  if (startResp.status !== 200) {
    throw new Error(`auth: start provisioning failed (HTTP ${startResp.status})`);
  }
  clock?.updateFromResponse(startResp.url || startURL, startResp.headers);
  const startDoc = decodePlistOrJSON(startResp.body);
  const started = asDict(startDoc.Response);
  if (!started) throw new Error("auth: start provisioning missing Response");
  const st = asDict(started.Status);
  if (st && typeof st.ec === "number" && st.ec !== 0) {
    throw new Error(`auth: start provisioning rejected (ec=${st.ec})`);
  }
  if (st && typeof st.ec === "bigint" && st.ec !== 0n) {
    throw new Error(`auth: start provisioning rejected (ec=${st.ec.toString()})`);
  }
  const spim = extractBytesField(started, "spim");

  const sess = new StoreProvisioningSession(
    spim,
    randomBytes(64),
    hwHash,
    {
      sessionRandom: randomBytes(32),
      firstNonce: randomBytes(20),
      secondNonce: randomBytes(20),
      padding: randomBytes(12),
    },
    randomBytes(16),
    opts?.nowMs !== undefined ? Math.floor(opts.nowMs / 1000) : clock!.nowSeconds(),
  );

  // 4. FinishProvisioning
  return finishStoreSession(http, sess, {
    finishURL,
    adiHeaders,
    storeGUID,
    id,
    storefront: sf,
    deviceID,
    localUserHash: effectiveLU,
    userAgent: storeAgent,
    clock,
    signal,
  });
}

/**
 * Provisions a Store DeviceProfile from an AMD-Action::SP challenge (`X-Apple-AMD-Data`
 * SPIM) captured during native Android Store login (Hiro 9bc4b00). Uses Android ADI
 * headers only (never GSA control headers).
 */
export async function provisionStoreFromChallenge(
  http: HttpClient,
  id: DeviceIdentity,
  spim: Uint8Array | string,
  opts?: ProvisionChallengeOptions,
): Promise<DeviceProfileFile> {
  const challenge =
    spim instanceof Uint8Array
      ? spim
      : (() => {
          let s = String(spim).trim();
          const rem = s.length % 4;
          if (rem !== 0) s += "=".repeat(4 - rem);
          return fromB64(s);
        })();
  const sf = opts?.storefront || DEFAULT_STOREFRONT;
  const hwHash = hardwareHashFromAndroidID(id.androidId);
  const storeGUID = id.storeGuid || storeGUIDFromAndroidID(id.androidId);
  const deviceID = id.deviceId || deviceIDFromAndroidID(id.androidId);
  const clock = opts?.nowMs === undefined ? (opts?.clock ?? new AuthoritativeClock()) : null;
  const agent = opts?.userAgent?.trim() || (id.androidId ? androidUserAgent(id.androidId) : DEFAULT_AGENT);
  const language = (opts?.locale?.trim() || storefrontRegion(sf).locale).replace("_", "-");

  const adiHeaders: Record<string, string> = {
    "User-Agent": agent,
    "Content-Type": "application/x-apple-plist",
    "Accept-Language": language,
  };

  let finishURL = opts?.finishUrl?.trim() ?? "";
  if (!finishURL) {
    const bagResp = await http.do({
      method: "GET",
      url: STORE_BAG_URL,
      headers: adiHeaders,
      signal: opts?.signal,
    });
    clock?.updateFromResponse(bagResp.url || STORE_BAG_URL, bagResp.headers);
    if (bagResp.status !== 200) throw new Error(`auth: bag request failed (HTTP ${bagResp.status})`);
    let bag = decodePlistOrJSON(bagResp.body);
    const urlBag = asDict(bag.urlBag);
    if (urlBag) bag = urlBag;
    finishURL = typeof bag["amd-finish-provisioning"] === "string" ? bag["amd-finish-provisioning"] : "";
  }
  if (!finishURL) throw new Error("auth: store provisioning endpoint is missing");
  validateAppleHttpsUrl(finishURL, "amd-finish-provisioning");

  const sess = new StoreProvisioningSession(
    challenge,
    randomBytes(64),
    hwHash,
    {
      sessionRandom: randomBytes(32),
      firstNonce: randomBytes(20),
      secondNonce: randomBytes(20),
      padding: randomBytes(12),
    },
    randomBytes(16),
    opts?.nowMs !== undefined ? Math.floor(opts.nowMs / 1000) : clock!.nowSeconds(),
  );

  return finishStoreSession(http, sess, {
    finishURL,
    adiHeaders,
    storeGUID,
    id,
    storefront: sf,
    deviceID,
    userAgent: agent,
    clock,
    signal: opts?.signal,
  });
}


export interface ProvisionWindowsOptions {
  deviceId?: string;
  localUserHash?: string;
  hardware?: Uint8Array;
  machineGuid?: string;
  storefront?: string;
  clock?: AuthoritativeClock;
  nowMs?: number;
  startUrl?: string;
  finishUrl?: string;
  entropy?: BodyEntropy;
  startHeaders?: Record<string, string>;
  selectorRandom?: Uint8Array;
  nonce?: Uint8Array;
  signal?: AbortSignal;
}

function randomUUIDUpper(rand: () => Uint8Array = () => randomBytes(16)): string {
  const b = rand();
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  let s = "";
  for (let i = 0; i < 16; i++) s += b[i]!.toString(16).padStart(2, "0");
  return `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20)}`.toUpperCase();
}

/**
 * Provisions a Windows GrandSlam ADI device profile (208-byte secondary) using the
 * GSA/GVN control headers and 276-byte CPIM exchange (Hiro provision_windows_device).
 */
export async function provisionWindowsDevice(
  http: HttpClient,
  opts: ProvisionWindowsOptions = {},
): Promise<DeviceProfileFile> {
  const clock = opts.nowMs === undefined ? (opts.clock ?? new AuthoritativeClock()) : null;
  const formatClientTime = (unixSec: number) =>
    new Date(unixSec * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const initialUnixSec = opts.nowMs !== undefined ? Math.floor(opts.nowMs / 1000) : clock!.nowSeconds();
  const deviceId = (opts.deviceId ?? randomUUIDUpper()).toUpperCase();
  const localUserHash = (opts.localUserHash ?? toHex(randomBytes(32))).toUpperCase();
  const hardware = opts.hardware ?? sha1(utf8(`hiro:win-hardware:v1:${deviceId}`));
  if (hardware.length !== 20) throw new Error("auth: windows hardware hash must be 20 bytes");
  const machineGuid = opts.machineGuid ?? windowsMachineGuid(hardware);
  const entropy = opts.entropy ?? {
    sessionRandom: randomBytes(32),
    firstNonce: randomBytes(20),
    secondNonce: randomBytes(20),
    padding: randomBytes(12),
  };
  const control: Record<string, string> = {
    "User-Agent": "iCloud/7.4",
    "Content-Type": "application/x-www-form-urlencoded",
    "X-Mme-Device-Id": deviceId,
    "X-Apple-I-MD-LU": localUserHash,
    "X-MMe-Client-Info": "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKitWin/1 (com.apple.iCloud/1)>",
    "X-Apple-Client-App-Name": "Setup",
    "X-Apple-I-Client-Time": formatClientTime(initialUnixSec),
    "X-Apple-I-TimeZone": "UTC",
    "X-Apple-Locale": "en_US",
  };
  if (opts.startHeaders) {
    for (const [k, v] of Object.entries(opts.startHeaders)) {
      for (const existing of Object.keys(control)) {
        if (existing.toLowerCase() === k.toLowerCase()) delete control[existing];
      }
      control[k] = v;
    }
  }
  const hasExplicitClientTime =
    opts.startHeaders !== undefined &&
    Object.keys(opts.startHeaders).some((k) => k.toLowerCase() === "x-apple-i-client-time");
  const syncClock = (url: string, headers: Map<string, string[]>) => {
    if (clock?.updateFromResponse(url, headers) && !hasExplicitClientTime) {
      control["X-Apple-I-Client-Time"] = formatClientTime(clock.nowSeconds());
    }
  };
  let startUrl = opts.startUrl?.trim() ?? "";
  let finishUrl = opts.finishUrl?.trim() ?? "";
  if (!startUrl || !finishUrl) {
    const lookupReq: HttpRequest = { method: "GET", url: GSA_LOOKUP_URL, headers: control, signal: opts.signal };
    let lookupResp: HttpResponse;
    try {
      lookupResp = await doGsaRequest(http, lookupReq);
    } catch (err) {
      const annotated = annotateGsaTlsError(err);
      throw new Error(`auth: windows GS lookup: ${annotated.message}`, { cause: annotated });
    }
    syncClock(lookupResp.url || GSA_LOOKUP_URL, lookupResp.headers);
    if (lookupResp.status !== 200) throw new Error(`auth: windows GS lookup failed (HTTP ${lookupResp.status})`);
    const lookup = decodePlistOrJSON(lookupResp.body);
    const urls = asDict(lookup.urls);
    if (!startUrl) startUrl = typeof urls?.midStartProvisioning === "string" ? urls.midStartProvisioning : "";
    if (!finishUrl) finishUrl = typeof urls?.midFinishProvisioning === "string" ? urls.midFinishProvisioning : "";
  }
  if (!startUrl || !finishUrl) throw new Error("auth: windows provisioning endpoints are missing");
  const parsedStart = validateAppleHttpsUrl(startUrl, "midStartProvisioning");
  const parsedFinish = validateAppleHttpsUrl(finishUrl, "midFinishProvisioning");
  const empty = utf8(plistEncode({ Header: {}, Request: {} }));
  const startIsGsa = isAppleGsaHost(parsedStart.hostname);
  let startResp: HttpResponse;
  try {
    startResp = startIsGsa
      ? await doGsaRequest(http, { method: "POST", url: startUrl, headers: control, body: empty, signal: opts.signal })
      : await http.do({ method: "POST", url: startUrl, headers: control, body: empty, signal: opts.signal });
  } catch (err) {
    const wrapped = startIsGsa ? annotateGsaTlsError(err) : err instanceof Error ? err : new Error(String(err));
    throw new Error(`auth: windows start provisioning: ${wrapped.message}`, { cause: wrapped });
  }
  syncClock(startResp.url || startUrl, startResp.headers);
  if (startResp.status !== 200) throw new Error(`auth: windows start provisioning failed (HTTP ${startResp.status})`);
  const startDoc = decodePlistOrJSON(startResp.body);
  const started = asDict(startDoc.Response) ?? {};
  const st = asDict(started.Status);
  if (st && ((typeof st.ec === "number" && st.ec !== 0) || (typeof st.ec === "bigint" && st.ec !== 0n))) {
    throw new Error(`auth: windows start provisioning rejected (ec=${String(st.ec)})`);
  }
  const spim = extractBytesField(started, "spim");
  const sessionUnixSec = opts.nowMs !== undefined ? Math.floor(opts.nowMs / 1000) : clock!.nowSeconds();
  const sess = new GrandSlamProvisioningSession(
    spim,
    opts.selectorRandom ?? randomBytes(64),
    hardware,
    entropy,
    opts.nonce ?? randomBytes(16),
    sessionUnixSec,
    { platform: PLATFORM_WINDOWS },
  );
  const finishBody = utf8(
    plistEncode({
      Header: {},
      Request: { cpim: toB64(sess.request()) },
    }),
  );
  const finishIsGsa = isAppleGsaHost(parsedFinish.hostname);
  let finishResp: HttpResponse;
  try {
    finishResp = finishIsGsa
      ? await doGsaRequest(http, { method: "POST", url: finishUrl, headers: control, body: finishBody, signal: opts.signal })
      : await http.do({ method: "POST", url: finishUrl, headers: control, body: finishBody, signal: opts.signal });
  } catch (err) {
    const wrapped = finishIsGsa ? annotateGsaTlsError(err) : err instanceof Error ? err : new Error(String(err));
    throw new Error(`auth: windows finish provisioning: ${wrapped.message}`, { cause: wrapped });
  }
  syncClock(finishResp.url || finishUrl, finishResp.headers);
  if (finishResp.status !== 200) throw new Error(`auth: windows finish provisioning failed (HTTP ${finishResp.status})`);
  const finishedDoc = decodePlistOrJSON(finishResp.body);
  const finished = asDict(finishedDoc.Response) ?? {};
  const status = asDict(finished.Status);
  if (status && ((typeof status.ec === "number" && status.ec !== 0) || (typeof status.ec === "bigint" && status.ec !== 0n))) {
    throw new Error(`auth: windows finish provisioning rejected (ec=${String(status.ec)})`);
  }
  const trustKey = extractBytesField(finished, "tk");
  const ptm = extractBytesField(finished, "ptm");
  if (trustKey.length !== 16) throw new Error("auth: windows trust key must be 16 bytes");
  const routingInfoRaw = finished["X-Apple-I-MD-RINFO"];
  const routingInfo = typeof routingInfoRaw === "string" ? routingInfoRaw.trim() : String(routingInfoRaw ?? "").trim();
  if (!routingInfo) throw new Error("auth: windows finish provisioning missing X-Apple-I-MD-RINFO");
  const state = sess.finish(ptm, trustKey);
  return {
    android_id: "",
    device_id: deviceId,
    store_guid: "",
    guid: machineGuid,
    storefront: opts.storefront ?? DEFAULT_STOREFRONT,
    local_user_hash: localUserHash,
    routing_info: routingInfo,
    platform_name: "windows",
    user_agent: "",
    state,
  };
}
