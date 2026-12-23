// Pure-TS port of Kotone kck.py / Hiro ckc.py CKC container, slab, and extended key helpers.
import { aesCbcDecrypt, aesEcbDecrypt, aesEcbEncrypt, sha1 } from "../crypto/index.js";
import { u32be } from "../util/bytes.js";
import { deriveVideoKey } from "./video-key.js";

export const TAG_R1 = 0xea74c4645d5efee9n;
export const TAG_ENCRYPTED_CK = 0x58b38165af0e3d5an;
export const TAG_EXTENDED_CK = 0x657f8b8da628ef83n;
export const TAG_SESSION_KEY_VERSION_USED = 0x42ca089e8e9fa924n;
export const TAG_DURATION_CK = 0x47acf6a418cd091an;
export const TAG_HDCP = 0x2e52f1530d8ddb4an;
export const TAG_SECURITY_LEVEL_REQUIRED = 0x644cb1dac0313250n;
export const TAG_OFFLINE_KEY = 0x6375d9727060218cn;

export const SESSION_KEY_GENERIC = 0x182b0bb9f37383d1n;
export const SESSION_KEY_VIDEO = 0x02a69d25f4b94c7cn;

export const HDCP_NOT_REQUIRED = 0xef72894ca7895b78n;
export const HDCP_TYPE_0 = 0x40791ac78bd5c571n;
export const HDCP_TYPE_1 = 0x285a0863bba8e1d3n;

export const SECURITY_LEVEL_AUDIO = 0x17d99d574eed567dn;
export const SECURITY_LEVEL_BASELINE = 0x32f0004966a5c4f8n;
export const SECURITY_LEVEL_MAIN = 0x4e7fd92421d588b4n;

export const EXTENDED_CK_PRIMARY_LEN = 0x20;
export const EXTENDED_CK_HEADER_LEN = 32;
export const HEADER_LEN = 28;
export const SLAB_HEADER_LEN = 16;

export const KNOWN_SLABS: Record<string, bigint> = {
  R1: TAG_R1,
  EncryptedCK: TAG_ENCRYPTED_CK,
  ExtendedCK: TAG_EXTENDED_CK,
  SessionKeyVersionUsed: TAG_SESSION_KEY_VERSION_USED,
  DurationCK: TAG_DURATION_CK,
  HDCPEnforcement: TAG_HDCP,
  SecurityLevelRequired: TAG_SECURITY_LEVEL_REQUIRED,
  OfflineKey: TAG_OFFLINE_KEY,
};

const SESSION_KEY_NAMES: Record<string, string> = {
  [SESSION_KEY_GENERIC.toString()]: "generic",
  [SESSION_KEY_VIDEO.toString()]: "video",
};
const HDCP_NAMES: Record<string, string> = {
  [HDCP_NOT_REQUIRED.toString()]: "none",
  [HDCP_TYPE_0.toString()]: "type-0",
  [HDCP_TYPE_1.toString()]: "type-1",
};
const SECURITY_LEVEL_NAMES: Record<string, string> = {
  [SECURITY_LEVEL_AUDIO.toString()]: "audio",
  [SECURITY_LEVEL_BASELINE.toString()]: "baseline",
  [SECURITY_LEVEL_MAIN.toString()]: "main",
};

export class CkcError extends Error {
  readonly detail: Record<string, unknown>;
  constructor(message: string, detail: Record<string, unknown> = {}) {
    const suffix = Object.keys(detail).length
      ? ` (${Object.entries(detail).map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(", ")})`
      : "";
    super(message + suffix);
    this.name = "CkcError";
    this.detail = detail;
  }
}

function hexBig(v: bigint): string {
  return `0x${v.toString(16)}`;
}

function u64FromBytes(b: Uint8Array, off: number): bigint {
  return (BigInt(u32be(b, off)) << 32n) | BigInt(u32be(b, off + 4));
}

export interface CkcMessage {
  version: number;
  reserved: number;
  iv: Uint8Array;
  payload: Uint8Array;
  payloadLen: number;
}

export interface Slab {
  tag: bigint;
  value: Uint8Array;
  total: number;
  name: string;
}

export interface SessionKeyVersionInfo {
  version: number;
  reserved: number;
  value: bigint;
  kind: string;
}

export interface ExtendedCkPayload {
  primaryLen: number;
  extendedLen: number;
  contentIv: Uint8Array;
  wrappedKey: Uint8Array;
  headerVersion: number;
  headerMagic: number;
  headerExtra: Uint8Array;
  extendedBlob: Uint8Array;
}

export interface CkcMetadata {
  keyFormatTag: bigint | null;
  sessionKeyVersion: SessionKeyVersionInfo | null;
  hdcpLevel: string | null;
  securityLevelRequired: string | null;
  extendedCk: ExtendedCkPayload | null;
}

export interface CkcKey {
  key: Uint8Array;
  iv: Uint8Array;
  r1: Uint8Array;
  slabs: Slab[];
}

export function parseSessionKeyVersion(value: Uint8Array): SessionKeyVersionInfo {
  if (value.length !== 16) throw new CkcError("SessionKeyVersionUsed must be 16 bytes", { length: value.length });
  const version = u32be(value, 0);
  const reserved = u32be(value, 4);
  const skVal = u64FromBytes(value, 8);
  return {
    version,
    reserved,
    value: skVal,
    kind: SESSION_KEY_NAMES[skVal.toString()] ?? hexBig(skVal),
  };
}

export function parseExtendedCk(value: Uint8Array): ExtendedCkPayload {
  if (value.length < 8 + EXTENDED_CK_PRIMARY_LEN + EXTENDED_CK_HEADER_LEN) {
    throw new CkcError("ExtendedCK block is truncated", { length: value.length });
  }
  const primaryLen = u32be(value, 0);
  const extendedLen = u32be(value, 4);
  if (primaryLen !== EXTENDED_CK_PRIMARY_LEN) {
    throw new CkcError("ExtendedCK primary block length must be 32 bytes", { primary_len: primaryLen });
  }
  const expectedLen = 8 + primaryLen + EXTENDED_CK_HEADER_LEN + extendedLen;
  if (value.length !== expectedLen) {
    throw new CkcError("ExtendedCK length does not match declared header sizes", {
      declared: expectedLen,
      actual: value.length,
      primary_len: primaryLen,
      extended_len: extendedLen,
    });
  }
  return {
    primaryLen,
    extendedLen,
    contentIv: value.slice(8, 24),
    wrappedKey: value.slice(24, 40),
    headerVersion: u32be(value, 40),
    headerMagic: u32be(value, 44),
    headerExtra: value.slice(48, 72),
    extendedBlob: value.slice(72, 72 + extendedLen),
  };
}

export function inspectCkcSlabs(slabs: readonly Slab[]): CkcMetadata {
  const byTag = new Map<string, Slab>();
  for (const s of slabs) byTag.set(s.tag.toString(), s);
  let keyFormatTag: bigint | null = null;
  let extendedCk: ExtendedCkPayload | null = null;
  const encrypted = byTag.get(TAG_ENCRYPTED_CK.toString());
  const extended = byTag.get(TAG_EXTENDED_CK.toString());
  if (encrypted) keyFormatTag = TAG_ENCRYPTED_CK;
  else if (extended) {
    keyFormatTag = TAG_EXTENDED_CK;
    extendedCk = parseExtendedCk(extended.value);
  }
  const skSlab = byTag.get(TAG_SESSION_KEY_VERSION_USED.toString());
  const sessionKeyVersion = skSlab ? parseSessionKeyVersion(skSlab.value) : null;
  let hdcpLevel: string | null = null;
  const hdcp = byTag.get(TAG_HDCP.toString());
  if (hdcp && hdcp.value.length === 16) {
    const v = u64FromBytes(hdcp.value, 0);
    hdcpLevel = HDCP_NAMES[v.toString()] ?? hexBig(v);
  }
  let securityLevelRequired: string | null = null;
  const sec = byTag.get(TAG_SECURITY_LEVEL_REQUIRED.toString());
  if (sec && sec.value.length === 16) {
    const v = u64FromBytes(sec.value, 8);
    securityLevelRequired = SECURITY_LEVEL_NAMES[v.toString()] ?? hexBig(v);
  }
  return { keyFormatTag, sessionKeyVersion, hdcpLevel, securityLevelRequired, extendedCk };
}

export function parseCkcMessage(data: Uint8Array): CkcMessage {
  if (data.length < HEADER_LEN) throw new CkcError("CKC is shorter than its header", { length: data.length });
  const version = u32be(data, 0);
  const reserved = u32be(data, 4);
  const iv = data.slice(8, 24);
  const payloadLen = u32be(data, 24);
  if (payloadLen % 16 !== 0) throw new CkcError("CKC payload is not 16-byte aligned", { payload_len: payloadLen });
  const expected = HEADER_LEN + payloadLen;
  if (data.length !== expected) {
    throw new CkcError("CKC length does not match its declared payload", {
      declared: expected,
      actual: data.length,
    });
  }
  return { version, reserved, iv, payload: data.slice(HEADER_LEN), payloadLen };
}

export function parseSlabs(buffer: Uint8Array): Slab[] {
  const slabs: Slab[] = [];
  let offset = 0;
  while (offset < buffer.length) {
    if (buffer.length - offset < SLAB_HEADER_LEN) {
      throw new CkcError("truncated TLV header", { offset });
    }
    const tag = u64FromBytes(buffer, offset);
    const total = u32be(buffer, offset + 8);
    const vlen = u32be(buffer, offset + 12);
    if (total % 16 !== 0) throw new CkcError("TLV total is not 16-byte aligned", { tag: hexBig(tag), total });
    if (vlen > total) throw new CkcError("TLV value is longer than its block", { tag: hexBig(tag), vlen, total });
    const end = offset + SLAB_HEADER_LEN + total;
    if (end > buffer.length) throw new CkcError("TLV overruns the buffer", { tag: hexBig(tag), offset });
    let name = hexBig(tag);
    for (const [k, v] of Object.entries(KNOWN_SLABS)) {
      if (v === tag) {
        name = k;
        break;
      }
    }
    slabs.push({
      tag,
      value: buffer.slice(offset + SLAB_HEADER_LEN, offset + SLAB_HEADER_LEN + vlen),
      total,
      name,
    });
    offset = end;
  }
  return slabs;
}

export function ckcWrapKey(r1: Uint8Array, antiReplaySeed: Uint8Array): Uint8Array {
  if (antiReplaySeed.length !== 16) {
    throw new CkcError("anti-replay seed must be 16 bytes", { length: antiReplaySeed.length });
  }
  if (r1.length === 0) throw new CkcError("R1 is empty");
  return aesEcbEncrypt(sha1(r1).slice(0, 16), antiReplaySeed);
}

export function decryptCkcSlabs(ckc: CkcMessage, r1: Uint8Array, antiReplaySeed: Uint8Array): Slab[] {
  const wrapKey = ckcWrapKey(r1, antiReplaySeed);
  const plaintext = aesCbcDecrypt(wrapKey, ckc.iv, ckc.payload);
  const slabs = parseSlabs(plaintext);
  for (const slab of slabs) {
    if (slab.tag === TAG_R1) {
      let same = slab.value.length === r1.length;
      for (let i = 0; same && i < r1.length; i++) if (slab.value[i] !== r1[i]) same = false;
      if (!same) throw new CkcError("CKC R1 does not echo the SPC R1");
      break;
    }
  }
  return slabs;
}

export function unwrapCkcExtended(
  ckc: CkcMessage,
  r1: Uint8Array,
  antiReplaySeed: Uint8Array,
): { extendedCk: ExtendedCkPayload; metadata: CkcMetadata; slabs: Slab[] } {
  const slabs = decryptCkcSlabs(ckc, r1, antiReplaySeed);
  const metadata = inspectCkcSlabs(slabs);
  if (!metadata.extendedCk) {
    throw new CkcError("CKC has no ExtendedCK (0x657f8b8da628ef83) block", {
      tags: slabs.map((s) => hexBig(s.tag)),
    });
  }
  return { extendedCk: metadata.extendedCk, metadata, slabs };
}

export function unwrapCkcMessage(
  ckc: CkcMessage,
  r1: Uint8Array,
  antiReplaySeed: Uint8Array,
  sk: Uint8Array,
): CkcKey {
  if (sk.length !== 16) throw new CkcError("session key must be 16 bytes", { length: sk.length });
  const slabs = decryptCkcSlabs(ckc, r1, antiReplaySeed);
  const byTag = new Map<string, Slab>();
  for (const s of slabs) byTag.set(s.tag.toString(), s);
  const encrypted = byTag.get(TAG_ENCRYPTED_CK.toString());
  if (!encrypted) {
    const extended = byTag.get(TAG_EXTENDED_CK.toString());
    if (extended) {
      const meta = inspectCkcSlabs(slabs);
      const ext = meta.extendedCk;
      throw new CkcError(
        "CKC uses extended video key format (0x657f8b8da628ef83) instead of v1 EncryptedCK",
        {
          key_format: hexBig(TAG_EXTENDED_CK),
          session_key_version: meta.sessionKeyVersion?.kind ?? null,
          hdcp_level: meta.hdcpLevel,
          security_level_required: meta.securityLevelRequired,
          primary_len: ext?.primaryLen ?? null,
          extended_len: ext?.extendedLen ?? null,
          header_magic: ext ? hexBig(BigInt(ext.headerMagic)) : null,
          content_iv_hex: ext ? toHexLower(ext.contentIv) : null,
        },
      );
    }
    throw new CkcError("CKC has no EncryptedCK block", { tags: slabs.map((s) => hexBig(s.tag)) });
  }
  if (encrypted.value.length !== 32) {
    throw new CkcError("EncryptedCK must hold a 16-byte IV and a 16-byte parcel", {
      length: encrypted.value.length,
    });
  }
  const contentIv = encrypted.value.slice(0, 16);
  const contentKey = aesEcbDecrypt(sk, encrypted.value.slice(16, 32));
  return { key: contentKey, iv: contentIv, r1: r1.slice(), slabs };
}

export function decryptExtendedBlobPayload(ext: ExtendedCkPayload, sessionKey: Uint8Array): Uint8Array {
  if (sessionKey.length !== 16) {
    throw new CkcError("session key must be 16 bytes", { length: sessionKey.length });
  }
  if (ext.wrappedKey.length !== 16) {
    throw new CkcError("ExtendedCK wrapped key (CBC IV) must be 16 bytes", { length: ext.wrappedKey.length });
  }
  if (ext.extendedBlob.length === 0 || ext.extendedBlob.length % 16 !== 0) {
    throw new CkcError("ExtendedCK extended blob must be 16-byte aligned", { length: ext.extendedBlob.length });
  }
  return aesCbcDecrypt(sessionKey, ext.wrappedKey, ext.extendedBlob);
}

/**
 * Unwraps a FairPlay CKC carrying an ExtendedCK video key block (0x657f8b8da628ef83),
 * decrypts its 448-byte payload with the SPC session key, and derives the 16-byte video AES key.
 */
export function unwrapCkcVideo(
  ckc: CkcMessage,
  r1: Uint8Array,
  antiReplaySeed: Uint8Array,
  sk: Uint8Array,
): { key: CkcKey; extendedPayload: Uint8Array; metadata: CkcMetadata } {
  if (sk.length !== 16) throw new CkcError("session key must be 16 bytes", { length: sk.length });
  const { extendedCk, metadata, slabs } = unwrapCkcExtended(ckc, r1, antiReplaySeed);
  const extendedPayload = decryptExtendedBlobPayload(extendedCk, sk);
  const contentKey = deriveVideoKey(extendedPayload);
  return {
    key: {
      key: contentKey,
      iv: extendedCk.contentIv.slice(),
      r1: r1.slice(),
      slabs,
    },
    extendedPayload,
    metadata,
  };
}

/**
 * Unwraps either a standard v1 EncryptedCK or an ExtendedCK video CKC into a 16-byte key + 16-byte IV.
 */
export function unwrapCkcAny(
  rawCkc: Uint8Array | CkcMessage,
  r1: Uint8Array,
  antiReplaySeed: Uint8Array,
  sk: Uint8Array,
): CkcKey & { extended: boolean; extendedPayload?: Uint8Array } {
  const msg = rawCkc instanceof Uint8Array ? parseCkcMessage(rawCkc) : rawCkc;
  const slabs = decryptCkcSlabs(msg, r1, antiReplaySeed);
  const byTag = new Map<string, Slab>();
  for (const s of slabs) byTag.set(s.tag.toString(), s);
  const encrypted = byTag.get(TAG_ENCRYPTED_CK.toString());
  if (encrypted) {
    if (encrypted.value.length !== 32) {
      throw new CkcError("EncryptedCK must hold a 16-byte IV and a 16-byte parcel", {
        length: encrypted.value.length,
      });
    }
    const contentIv = encrypted.value.slice(0, 16);
    const contentKey = aesEcbDecrypt(sk, encrypted.value.slice(16, 32));
    return { key: contentKey, iv: contentIv, r1: r1.slice(), slabs, extended: false };
  }
  const meta = inspectCkcSlabs(slabs);
  if (meta.extendedCk) {
    const extendedPayload = decryptExtendedBlobPayload(meta.extendedCk, sk);
    const contentKey = deriveVideoKey(extendedPayload);
    return {
      key: contentKey,
      iv: meta.extendedCk.contentIv.slice(),
      r1: r1.slice(),
      slabs,
      extended: true,
      extendedPayload,
    };
  }
  throw new CkcError("CKC has neither EncryptedCK nor ExtendedCK block", {
    tags: slabs.map((s) => hexBig(s.tag)),
  });
}

function toHexLower(u: Uint8Array): string {
  let s = "";
  for (const v of u) s += v.toString(16).padStart(2, "0");
  return s;
}

export const ckc = {
  parseCkcMessage,
  parseSlabs,
  inspectCkcSlabs,
  parseSessionKeyVersion,
  parseExtendedCk,
  ckcWrapKey,
  decryptCkcSlabs,
  decryptExtendedBlobPayload,
  unwrapCkcExtended,
  unwrapCkcVideo,
  unwrapCkcAny,
  unwrapCkcMessage,
};
