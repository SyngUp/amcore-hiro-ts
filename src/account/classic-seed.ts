// Instance-scoped Classic seed context and sinf2 metadata parsing (Hiro@e3e24da classic_seed.py).

import { sha256 } from "../crypto/index.js";
import { parseSinf2DerMetadata, findSinfBlock, type ClassicSeedProvider } from "../fairplay/classic.js";
import { fromHex, toHex, u32be, utf8 } from "../util/bytes.js";
import { deriveSeed as deriveClassicSeedExpansion } from "./classic-seed-expand.js";
import {
  deriveAccountFields as sidsDeriveAccountFields,
  type AccountField,
} from "./classic-sids.js";
import { decryptSubkeyBag, deriveH3AccountFields as keybagDeriveH3 } from "./classic-keybag.js";

export const DESCRIPTOR_META_MASK = 0x3a2623bb4dd32b71n;
const SINF_BLOCK_TAG = fromHex("0482015c");

export function validateSidsFraming(icInfoSids: Uint8Array | ArrayBufferView): Uint8Array {
  if (!ArrayBuffer.isView(icInfoSids)) throw new TypeError("ic_info_sids must be bytes-like");
  const sids = new Uint8Array(icInfoSids.buffer, icInfoSids.byteOffset, icInfoSids.byteLength);
  if (sids.length < 42 || sids.length > 0x100000) throw new Error("invalid sids length");
  if (sids[0] !== 0 || sids[1] !== 0x0a || sids[2] !== 0 || sids[3] !== 2) {
    throw new Error("unsupported sids format; expected 0x000a0002");
  }
  const n = sids[4]!;
  if (n < 1 || n > 16) throw new Error("sids header length must be between 1 and 16");
  const cipherLength = sids.length - 20 - (4 + n) - 1;
  const pad = sids[sids.length - 21]!;
  if (cipherLength <= 0 || cipherLength % 16 !== 0 || pad < 1 || pad > 16) {
    throw new Error("invalid sids ciphertext framing");
  }
  return sids.slice();
}

export type AccountMaterial = [Uint8Array, string, Uint8Array];
export type AccountFields = [Uint8Array, Uint8Array, Uint8Array];

function toBytes(v: Uint8Array | ArrayBufferView, label: string): Uint8Array {
  if (!ArrayBuffer.isView(v)) throw new TypeError(`${label} must be bytes-like`);
  return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
}

export function validateAccountMaterial(
  icInfoSids: Uint8Array | ArrayBufferView,
  androidId: string,
  mid60: Uint8Array | ArrayBufferView,
): AccountMaterial {
  if (!ArrayBuffer.isView(icInfoSids)) throw new TypeError("ic_info_sids must be bytes-like");
  if (typeof androidId !== "string") throw new TypeError("android_id must be str");
  if (!ArrayBuffer.isView(mid60)) throw new TypeError("mid60 must be bytes-like");
  const mid = new Uint8Array(mid60.buffer, mid60.byteOffset, mid60.byteLength).slice();
  if (mid.length !== 60) throw new Error(`mid60 must be 60 bytes, got ${mid.length}`);
  const sids = validateSidsFraming(icInfoSids);
  return [sids, androidId, mid];
}

export function validateAccountFields(
  x16: Uint8Array | ArrayBufferView,
  context384: Uint8Array | ArrayBufferView,
  mid60: Uint8Array | ArrayBufferView,
): AccountFields {
  if (!ArrayBuffer.isView(x16)) throw new TypeError("x16 must be bytes-like");
  if (!ArrayBuffer.isView(context384)) throw new TypeError("context384 must be bytes-like");
  if (!ArrayBuffer.isView(mid60)) throw new TypeError("mid60 must be bytes-like");
  const x16Bytes = new Uint8Array(x16.buffer, x16.byteOffset, x16.byteLength).slice();
  const context = new Uint8Array(context384.buffer, context384.byteOffset, context384.byteLength).slice();
  const mid = new Uint8Array(mid60.buffer, mid60.byteOffset, mid60.byteLength).slice();
  if (x16Bytes.length !== 16) throw new Error(`x16 must be 16 bytes, got ${x16Bytes.length}`);
  if (context.length !== 384) throw new Error(`context384 must be 384 bytes, got ${context.length}`);
  if (mid.length !== 60) throw new Error(`mid60 must be 60 bytes, got ${mid.length}`);
  return [x16Bytes, context, mid];
}

function findBytes(data: Uint8Array, needle: Uint8Array): number {
  outer: for (let i = 0; i + needle.length <= data.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (data[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

const FALLBACK_FOURCCS = ["avc1", "mp4a", "c608", "tx3g"].map((s) => utf8(s));

function findFallbackUserIds(data: Uint8Array): Set<bigint> {
  const values = new Set<bigint>();
  for (let i = 0; i + 6 <= data.length; i++) {
    for (const fourcc of FALLBACK_FOURCCS) {
      let match = true;
      for (let j = 0; j < 4; j++) {
        if (data[i + j] !== fourcc[j]) { match = false; break; }
      }
      if (!match) continue;
      if (data[i + 4] !== 0x02) continue;
      const nbytes = data[i + 5]!;
      if (nbytes < 1 || nbytes > 8) continue;
      const start = i + 6;
      if (start + nbytes > data.length) continue;
      let value = 0n;
      for (let k = 0; k < nbytes; k++) value = value * 256n + BigInt(data[start + k]!);
      values.add(value);
      // Python re.finditer consumes the 6-byte prefix but not the value bytes.
      i += 5;
      break;
    }
  }
  return values;
}

/** Return `(meta10_raw, meta18_raw)` as 64-bit BigInts from a Classic sinf2 payload. */
export function parseSinf2Metadata(sinf2Bytes: Uint8Array): [bigint, bigint] {
  const data = toBytes(sinf2Bytes, "sinf2_bytes");
  let pos = findSinfBlock(data).pos;
  if (pos < 0) pos = findBytes(data, SINF_BLOCK_TAG);
  if (pos < 0 || pos + 16 > data.length) {
    throw new Error("sinf2 does not contain the 04 82 01 5c block");
  }
  const keyId = u32be(data, pos + 12);

  const meta = parseSinf2DerMetadata(data);
  let userId: bigint | null;
  if (meta.isPkcs7) {
    if (meta.userId === null) throw new Error("sinf2 PKCS#7 metadata is missing the user id integer");
    userId = meta.userId;
  } else if (meta.userId === null) {
    const values = findFallbackUserIds(data);
    if (values.size !== 1) {
      throw new Error(
        `sinf2 must carry one track metadata user id integer, found ${values.size} distinct values`,
      );
    }
    userId = [...values][0]!;
  } else {
    userId = meta.userId;
  }
  const meta10Raw = BigInt(keyId) ^ DESCRIPTOR_META_MASK;
  const meta18Raw = userId ^ DESCRIPTOR_META_MASK;
  return [meta10Raw, meta18Raw];
}

export function deriveSeedForAccountFields(
  x16: Uint8Array,
  context384: Uint8Array,
  mid60: Uint8Array,
  sinf2Bytes: Uint8Array,
): Uint8Array {
  const [x16b, context, mid] = validateAccountFields(x16, context384, mid60);
  const [meta10Raw, meta18Raw] = parseSinf2Metadata(sinf2Bytes);
  return deriveClassicSeedExpansion(x16b, context, mid, meta10Raw, meta18Raw);
}

export function deriveSeedForSinf2(
  icInfoSids: Uint8Array,
  androidId: string,
  mid60: Uint8Array,
  sinf2Bytes: Uint8Array,
): Uint8Array {
  if (mid60.length !== 60) throw new Error(`mid60 must be 60 bytes, got ${mid60.length}`);
  const field = sidsDeriveAccountFields(icInfoSids, androidId);
  return deriveSeedForAccountFields(field[0], field[1], mid60, sinf2Bytes);
}

export interface ClassicSeedContextOptions {
  accountMaterial?: AccountMaterial | null;
  accountFields?: AccountFields | null;
  fallbackSeed?: Uint8Array | ArrayBufferView | null;
}

export class ClassicSeedContext implements ClassicSeedProvider {
  accountMaterial: AccountMaterial | null;
  accountFields: AccountFields | null;
  fallbackSeed: Uint8Array | null;
  private readonly cache = new Map<string, Uint8Array>();

  constructor(opts: ClassicSeedContextOptions = {}) {
    this.accountMaterial = opts.accountMaterial ? validateAccountMaterial(...opts.accountMaterial) : null;
    this.accountFields = opts.accountFields ? validateAccountFields(...opts.accountFields) : null;
    if (opts.fallbackSeed !== null && opts.fallbackSeed !== undefined) {
      const raw = toBytes(opts.fallbackSeed, "fallback_seed");
      if (raw.length !== 384 && raw.length !== 512) {
        throw new Error(`fallback_seed must be 384 bytes, got ${raw.length}`);
      }
      this.fallbackSeed = raw.slice(0, 384);
    } else {
      this.fallbackSeed = null;
    }
  }

  get hasAccountMaterial(): boolean {
    return this.accountMaterial !== null || this.accountFields !== null;
  }

  setAccountMaterial(
    icInfoSids: Uint8Array | ArrayBufferView,
    androidId: string,
    mid60: Uint8Array | ArrayBufferView,
  ): void {
    this.accountMaterial = validateAccountMaterial(icInfoSids, androidId, mid60);
    this.cache.clear();
  }

  setAccountFields(
    x16: Uint8Array | ArrayBufferView,
    context384: Uint8Array | ArrayBufferView,
    mid60: Uint8Array | ArrayBufferView,
  ): void {
    const fields = validateAccountFields(x16, context384, mid60);
    this.accountFields = fields;
  }

  bindSubkeybag(
    subkeybag: Uint8Array,
    sbsyncPlain: Uint8Array,
    opts: { dsid: number | bigint; mid18: Uint8Array; androidId: string; mid60: Uint8Array },
  ): boolean {
    const result = decryptSubkeyBag(subkeybag, sbsyncPlain, opts.dsid, opts.mid18);
    const fields = keybagDeriveH3(result.h3, opts.androidId);
    if (fields === null) return false;
    this.setAccountFields(fields[0], fields[1], opts.mid60);
    return true;
  }

  resolveSeed(sinf2Bytes: Uint8Array): Uint8Array | null {
    if (this.accountFields) {
      const [x16, context384, mid60] = this.accountFields;
      const [m10, m18] = parseSinf2Metadata(sinf2Bytes);
      const key = `fields:${toHex(x16)}:${toHex(context384)}:${toHex(mid60)}:${m10.toString(16)}:${m18.toString(16)}`;
      const cached = this.cache.get(key);
      if (cached) return cached.slice();
      const seed = deriveSeedForAccountFields(x16, context384, mid60, sinf2Bytes);
      this.cache.set(key, seed.slice());
      return seed;
    }
    if (this.accountMaterial) {
      const [sids, androidId, mid60] = this.accountMaterial;
      const [m10, m18] = parseSinf2Metadata(sinf2Bytes);
      const key = `sids:${toHex(sha256(sids))}:${androidId}:${toHex(sha256(mid60))}:${m10.toString(16)}:${m18.toString(16)}`;
      const cached = this.cache.get(key);
      if (cached) return cached.slice();
      const seed = deriveSeedForSinf2(sids, androidId, mid60, sinf2Bytes);
      this.cache.set(key, seed.slice());
      return seed;
    }
    return this.fallbackSeed ? this.fallbackSeed.slice() : null;
  }
}

// Optional process-level material (mirrors Hiro classic_seed.set_account_material).
let globalAccount: AccountMaterial | null = null;
const globalSeedCache = new Map<string, Uint8Array>();

export function setAccountMaterial(
  icInfoSids: Uint8Array | ArrayBufferView,
  androidId: string,
  mid60: Uint8Array | ArrayBufferView,
): void {
  globalAccount = validateAccountMaterial(icInfoSids, androidId, mid60);
  globalSeedCache.clear();
}

export function clearAccountMaterial(): void {
  globalAccount = null;
  globalSeedCache.clear();
}

export function accountMaterialBound(): boolean {
  return globalAccount !== null;
}

export function resolveSeedForSinf2(sinf2Bytes: Uint8Array): Uint8Array | null {
  if (globalAccount === null) return null;
  const [sids, androidId, mid60] = globalAccount;
  const [m10, m18] = parseSinf2Metadata(sinf2Bytes);
  const key = `${toHex(sha256(sids))}:${androidId}:${toHex(sha256(mid60))}:${m10.toString(16)}:${m18.toString(16)}`;
  const cached = globalSeedCache.get(key);
  if (cached) return cached;
  const seed = deriveSeedForSinf2(sids, androidId, mid60, sinf2Bytes);
  globalSeedCache.set(key, seed);
  return seed;
}

export const classicSeed = {
  DESCRIPTOR_META_MASK,
  validateSidsFraming,
  validateAccountMaterial,
  validateAccountFields,
  parseSinf2Metadata,
  deriveSeedForAccountFields,
  deriveSeedForSinf2,
  ClassicSeedContext,
  setAccountMaterial,
  clearAccountMaterial,
  accountMaterialBound,
  resolveSeedForSinf2,
};
