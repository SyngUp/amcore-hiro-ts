// Pure-TS ports of Kotone ExtDeviceAuthBlock / macOS DeviceIdentity codecs.
import { aesCbcDecrypt, aesCbcEncrypt } from "../crypto/aes.js";
import { sha1 } from "../crypto/sha1.js";
import { parseCertRsaPublicKeyAndSerial } from "../net/x509.js";
import { concat, putU32be, utf8 } from "../util/bytes.js";
import { cryptoRandom, type RandomSource } from "../util/rng.js";

export const EXT_DEVICE_AUTH_AES_KEY = Uint8Array.from([
  0xf7, 0x15, 0xc8, 0xfe, 0xbb, 0x21, 0x24, 0x3c, 0x64, 0xc4, 0x56, 0x13, 0xcf, 0x92, 0x42, 0xd5,
]);
export const EXT_DEVICE_AUTH_AES_IV = Uint8Array.from([
  0x3a, 0x27, 0xb2, 0x0f, 0xcb, 0x62, 0x67, 0x5a, 0xf4, 0x9a, 0x43, 0xa8, 0x79, 0x17, 0x8f, 0x67,
]);
export const EXT_AUTH_CONST8 = Uint8Array.from([0x0a, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06]);
export const EXT_DEVICE_AUTH_VERSION = 2;
export const EXT_DEVICE_AUTH_BODY_LEN = 80;
export const EXT_DEVICE_AUTH_TOTAL_LEN = 88;
export const EXT_DEVICE_AUTH_NONCE_LEN = 16;
export const EXT_DEVICE_AUTH_CERT_SHA1_LEN = 20;
export const EXT_DEVICE_AUTH_SESSION_MATERIAL_LEN = 32;
export const EXT_DEVICE_AUTH_FLAGS = 0x14080100;
export const EXT_DEVICE_AUTH_TYPE = 4;
export const EXT_DEVICE_AUTH_TYPE_MACOS = 2;
export const MACOS_DEVICE_IDENTITY_LEN = 36;

function readDerHeader(data: Uint8Array, off: number): { tag: number; length: number; header: number } {
  if (off + 2 > data.length || data[off] !== 0x30) throw new Error(`Expected ASN.1 SEQUENCE at ${off}`);
  const lb = data[off + 1]!;
  if ((lb & 0x80) === 0) return { tag: 0x30, length: lb, header: 2 };
  const n = lb & 0x7f;
  if (n === 0 || off + 2 + n > data.length) throw new Error(`Invalid DER length at ${off}`);
  let len = 0;
  for (let i = 0; i < n; i++) len = len * 256 + data[off + 2 + i]!;
  return { tag: 0x30, length: len, header: 2 + n };
}

export function splitDerCerts(bundle: Uint8Array): Array<[number, Uint8Array]> {
  if (!bundle.length) throw new Error("Empty certificate buffer");
  const out: Array<[number, Uint8Array]> = [];
  let off = 0;
  while (off < bundle.length) {
    const { length, header } = readDerHeader(bundle, off);
    let total = header + length;
    if ((bundle[off + 1]! & 0x80) === 0) total = 2 + length;
    if (off + total > bundle.length) throw new Error(`DER certificate at offset ${off} extends beyond buffer`);
    out.push([off, bundle.slice(off, off + total)]);
    off += total;
  }
  return out;
}

export interface SyncLeafCert {
  index: number;
  offset: number;
  length: number;
  der: Uint8Array;
  sha1: Uint8Array;
}

export function selectLeafCertSync(certBundle: Uint8Array): SyncLeafCert {
  const entries = splitDerCerts(certBundle);
  let chosen: SyncLeafCert | null = null;
  for (let i = 0; i < entries.length; i++) {
    const [offset, der] = entries[i]!;
    try {
      const { modulus } = parseCertRsaPublicKeyAndSerial(der);
      const keyBits = modulus.length === 256 ? 2048 : modulus.length * 8;
      if (keyBits === 2048) {
        chosen = { index: i, offset, length: der.length, der, sha1: sha1(der) };
      }
    } catch {
      // Ignore non-RSA/unparseable certs and continue scanning.
    }
  }
  if (!chosen) throw new Error("No RSA-2048 leaf certificate found in bundle");
  return chosen;
}

function asBytes(v: Uint8Array | ArrayBufferView, label: string): Uint8Array {
  if (!ArrayBuffer.isView(v)) throw new TypeError(`${label} must be bytes-like`);
  return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
}

function requireLen(value: Uint8Array | ArrayBufferView, size: number, name: string): Uint8Array {
  const raw = asBytes(value, name);
  if (raw.length !== size) throw new Error(`${name} must be ${size} bytes, got ${raw.length}`);
  return raw;
}

export function encodeExtDeviceAuthValue(body: Uint8Array, opts: { version?: number } = {}): Uint8Array {
  if (!body.length) throw new Error("ext_device_auth body must not be empty");
  const out = new Uint8Array(8 + body.length);
  putU32be(out, 0, (opts.version ?? EXT_DEVICE_AUTH_VERSION) >>> 0);
  putU32be(out, 4, body.length >>> 0);
  out.set(body, 8);
  return out;
}

export interface EncodeExtDeviceAuthOptions {
  certSha1?: Uint8Array;
  certDer?: Uint8Array;
  nonce?: Uint8Array;
  sessionMaterial?: Uint8Array;
  flags?: number;
  authType?: number;
  rand?: RandomSource;
}

function resolveCertSha1(certSha1?: Uint8Array, certDer?: Uint8Array): Uint8Array {
  if (certSha1) return requireLen(certSha1, EXT_DEVICE_AUTH_CERT_SHA1_LEN, "cert_sha1");
  if (!certDer) throw new Error("either cert_sha1 or cert_der is required for ExtDeviceAuthBlock");
  const raw = asBytes(certDer, "cert_der");
  if (!raw.length) throw new Error("cert_der must not be empty");
  try {
    return selectLeafCertSync(raw).sha1;
  } catch {
    const certs = splitDerCerts(raw);
    return sha1(certs[0]![1]);
  }
}

export function encodeExtDeviceAuthPlaintext(opts: EncodeExtDeviceAuthOptions = {}): Uint8Array {
  const rand = opts.rand ?? cryptoRandom;
  const nonce = opts.nonce ? requireLen(opts.nonce, EXT_DEVICE_AUTH_NONCE_LEN, "nonce") : rand(16);
  const certDigest = resolveCertSha1(opts.certSha1, opts.certDer);
  const material = opts.sessionMaterial
    ? requireLen(opts.sessionMaterial, EXT_DEVICE_AUTH_SESSION_MATERIAL_LEN, "session_material")
    : rand(32);
  const out = new Uint8Array(EXT_DEVICE_AUTH_BODY_LEN);
  out.set(nonce, 0);
  putU32be(out, 16, (opts.flags ?? EXT_DEVICE_AUTH_FLAGS) >>> 0);
  putU32be(out, 20, (opts.authType ?? EXT_DEVICE_AUTH_TYPE) >>> 0);
  out.set(certDigest, 24);
  putU32be(out, 44, material.length >>> 0);
  out.set(material, 48);
  return out;
}

export interface EncodeExtDeviceAuthBlockOptions extends EncodeExtDeviceAuthOptions {
  plaintextBody?: Uint8Array;
  version?: number;
}

export function encodeExtDeviceAuthBlock(opts: EncodeExtDeviceAuthBlockOptions = {}): Uint8Array {
  const plain = opts.plaintextBody
    ? requireLen(opts.plaintextBody, EXT_DEVICE_AUTH_BODY_LEN, "plaintext_body")
    : encodeExtDeviceAuthPlaintext(opts);
  const enc = aesCbcEncrypt(EXT_DEVICE_AUTH_AES_KEY, EXT_DEVICE_AUTH_AES_IV, plain);
  return encodeExtDeviceAuthValue(enc, { version: opts.version ?? EXT_DEVICE_AUTH_VERSION });
}

export interface DecodedExtDeviceAuthBlock {
  version: number;
  bodyLen: number;
  nonce: Uint8Array;
  flags: number;
  authType: number;
  certSha1: Uint8Array;
  sessionMaterialLen: number;
  sessionMaterial: Uint8Array;
  plaintextBody: Uint8Array;
}

export function decodeExtDeviceAuthBlock(raw: Uint8Array): DecodedExtDeviceAuthBlock {
  const data = asBytes(raw, "raw");
  if (data.length !== EXT_DEVICE_AUTH_TOTAL_LEN) {
    throw new Error(`ExtDeviceAuthBlock must be 88 bytes, got ${data.length}`);
  }
  const version = ((data[0]! << 24) | (data[1]! << 16) | (data[2]! << 8) | data[3]!) >>> 0;
  const bodyLen = ((data[4]! << 24) | (data[5]! << 16) | (data[6]! << 8) | data[7]!) >>> 0;
  if (bodyLen !== EXT_DEVICE_AUTH_BODY_LEN) {
    throw new Error(`ExtDeviceAuthBlock body length must be 80 bytes, got ${bodyLen}`);
  }
  const plain = aesCbcDecrypt(EXT_DEVICE_AUTH_AES_KEY, EXT_DEVICE_AUTH_AES_IV, data.subarray(8));
  const flags = ((plain[16]! << 24) | (plain[17]! << 16) | (plain[18]! << 8) | plain[19]!) >>> 0;
  const authType = ((plain[20]! << 24) | (plain[21]! << 16) | (plain[22]! << 8) | plain[23]!) >>> 0;
  const materialLen = ((plain[44]! << 24) | (plain[45]! << 16) | (plain[46]! << 8) | plain[47]!) >>> 0;
  return {
    version,
    bodyLen,
    nonce: plain.slice(0, 16),
    flags,
    authType,
    certSha1: plain.slice(24, 44),
    sessionMaterialLen: materialLen,
    sessionMaterial: plain.slice(48, 80),
    plaintextBody: plain,
  };
}

export function encodeMacosDeviceIdentityValue(
  platformUuid: Uint8Array,
  opts: { version?: number; flags?: number; osVersion?: number } = {},
): Uint8Array {
  const uuid = requireLen(platformUuid, 16, "platform_uuid");
  const out = new Uint8Array(MACOS_DEVICE_IDENTITY_LEN);
  putU32be(out, 0, (opts.version ?? 1) >>> 0);
  putU32be(out, 4, (opts.flags ?? 0) >>> 0);
  out.set(uuid, 8);
  putU32be(out, 24, 0);
  putU32be(out, 28, 0);
  putU32be(out, 32, (opts.osVersion ?? 0) >>> 0);
  return out;
}

function parseUuidBytes(value: string): Uint8Array {
  const trimmed = value.trim().replace(/^\{|\}$/g, "");
  const m = /^([0-9a-fA-F]{8})-?([0-9a-fA-F]{4})-?([0-9a-fA-F]{4})-?([0-9a-fA-F]{4})-?([0-9a-fA-F]{12})$/.exec(trimmed);
  if (!m) throw new Error("io_platform_uuid must be a valid UUID string");
  const hex = (m[1]! + m[2]! + m[3]! + m[4]! + m[5]!).toLowerCase();
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function formatUuidUpper(bytes: Uint8Array): string {
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`.toUpperCase();
}

export function encodeMacosDeviceIdentityFromUuid(
  ioPlatformUuid: string,
  opts: { version?: number; flags?: number; osVersion?: number } = {},
): Uint8Array {
  return encodeMacosDeviceIdentityValue(parseUuidBytes(ioPlatformUuid), opts);
}

export function decodeMacosDeviceIdentityValue(raw: Uint8Array): {
  version: number;
  flags: number;
  platformUuid: Uint8Array;
  platformUuidStr: string;
  reserved: [number, number];
  osVersion: number;
} {
  const data = requireLen(raw, MACOS_DEVICE_IDENTITY_LEN, "device_identity");
  const u32 = (o: number) => ((data[o]! << 24) | (data[o + 1]! << 16) | (data[o + 2]! << 8) | data[o + 3]!) >>> 0;
  const platformUuid = data.slice(8, 24);
  return {
    version: u32(0),
    flags: u32(4),
    platformUuid,
    platformUuidStr: formatUuidUpper(platformUuid),
    reserved: [u32(24), u32(28)],
    osVersion: u32(32),
  };
}

// Kotone fields.py-style ExtDeviceAuthBlock body builder/decoder (80-byte encrypted body).
export function buildExtDeviceAuthBody(
  certDer: Uint8Array,
  opts: { nonce16?: Uint8Array; tail32?: Uint8Array; rand?: RandomSource } = {},
): Uint8Array {
  const rand = opts.rand ?? cryptoRandom;
  const leaf = selectLeafCertSync(asBytes(certDer, "cert_der"));
  const certHash = leaf.sha1;
  const nonce = opts.nonce16 ?? rand(16);
  const tail = opts.tail32 ?? rand(32);
  if (nonce.length !== 16) throw new Error(`nonce16 must be 16 bytes, got ${nonce.length}`);
  if (tail.length !== 32) throw new Error(`tail32 must be 32 bytes, got ${tail.length}`);
  const pt = new Uint8Array(80);
  pt.set(nonce, 0);
  pt.set(EXT_AUTH_CONST8, 16);
  pt.set(certHash, 24);
  putU32be(pt, 44, 32);
  pt.set(tail, 48);
  return aesCbcEncrypt(EXT_DEVICE_AUTH_AES_KEY, EXT_DEVICE_AUTH_AES_IV, pt);
}

export function decryptExtDeviceAuthBody(
  body80: Uint8Array,
  opts: { expectedCertDer?: Uint8Array } = {},
): {
  valid: boolean;
  checks: Record<string, boolean>;
  nonce16Hex: string;
  const8Hex: string;
  certHashHex: string;
  tailLen: number;
  tail32Hex: string;
} {
  if (body80.length !== 80) throw new Error(`ExtDeviceAuthBlock body must be 80 bytes, got ${body80.length}`);
  const pt = aesCbcDecrypt(EXT_DEVICE_AUTH_AES_KEY, EXT_DEVICE_AUTH_AES_IV, body80);
  const const8 = pt.subarray(16, 24);
  const certHash = pt.subarray(24, 44);
  const tailLen = ((pt[44]! << 24) | (pt[45]! << 16) | (pt[46]! << 8) | pt[47]!) >>> 0;
  let const8Ok = true;
  for (let i = 0; i < 8; i++) if (const8[i] !== EXT_AUTH_CONST8[i]) const8Ok = false;
  const checks: Record<string, boolean> = { const8_ok: const8Ok, tail_len_ok: tailLen === 32 };
  if (opts.expectedCertDer) {
    const expected = selectLeafCertSync(opts.expectedCertDer).sha1;
    let ok = expected.length === certHash.length;
    for (let i = 0; ok && i < expected.length; i++) if (expected[i] !== certHash[i]) ok = false;
    checks.cert_hash_ok = ok;
  }
  const hex = (u: Uint8Array) => {
    let s = "";
    for (const v of u) s += v.toString(16).padStart(2, "0");
    return s;
  };
  return {
    valid: Object.values(checks).every(Boolean),
    checks,
    nonce16Hex: hex(pt.subarray(0, 16)),
    const8Hex: hex(const8),
    certHashHex: hex(certHash),
    tailLen,
    tail32Hex: hex(pt.subarray(48, 80)),
  };
}

export const deviceAuth = {
  EXT_DEVICE_AUTH_AES_KEY,
  EXT_DEVICE_AUTH_AES_IV,
  EXT_AUTH_CONST8,
  splitDerCerts,
  selectLeafCertSync,
  encodeExtDeviceAuthValue,
  encodeExtDeviceAuthPlaintext,
  encodeExtDeviceAuthBlock,
  decodeExtDeviceAuthBlock,
  encodeMacosDeviceIdentityValue,
  encodeMacosDeviceIdentityFromUuid,
  decodeMacosDeviceIdentityValue,
  buildExtDeviceAuthBody,
  decryptExtDeviceAuthBody,
};
