// SPC v2 construction and CKC unwrapping, ported from amcore-hiro-go/fairplay.
import { aesCmac, sha1, sha256 } from "../crypto/index.js";
import { concat, putU32be, u32be, utf8 } from "../util/bytes.js";
import { cryptoRandom, type RandomSource } from "../util/rng.js";
import {
  aesCbcDecrypt,
  aesCbcEncrypt,
  aesEcbDecrypt,
  aesEcbEncrypt,
  buildSessionKeyR1,
  buildTLLVStream,
  type SpcTllvOptions,
} from "./primitives.js";
import {
  TAG_R1,
  unwrapCkcAny,
  unwrapCkcMessage,
  unwrapCkcVideo,
} from "./ckc.js";
import { selectLeafCertSync } from "./device-auth.js";
import { parseTllvStream, windowsV3VideoOptions } from "./options.js";

interface TLV {
  tag: number;
  constructed: boolean;
  start: number;
  headerLen: number;
  contentStart: number;
  end: number;
}
function readTLV(buf: Uint8Array, pos: number): TLV {
  if (pos + 2 > buf.length) throw new Error(`DER truncated at ${pos}`);
  const first = buf[pos]!;
  const tag = first & 0x1f;
  if (tag === 0x1f) throw new Error("DER multi-byte tags unsupported");
  const lenByte = buf[pos + 1]!;
  let headerLen = 2;
  let len = lenByte;
  if (lenByte & 0x80) {
    const n = lenByte & 0x7f;
    if (!n || n > 4 || pos + 2 + n > buf.length) throw new Error(`invalid DER length at ${pos}`);
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | buf[pos + 2 + i]!;
    headerLen += n;
  }
  const contentStart = pos + headerLen;
  const end = contentStart + len;
  if (end > buf.length) throw new Error(`DER value at ${pos} overruns buffer`);
  return { tag, constructed: (first & 0x20) !== 0, start: pos, headerLen, contentStart, end };
}
function children(buf: Uint8Array, tlv: TLV): TLV[] {
  const out: TLV[] = [];
  for (let p = tlv.contentStart; p < tlv.end;) {
    const c = readTLV(buf, p);
    out.push(c);
    p = c.end;
  }
  return out;
}
function stripInt(buf: Uint8Array, tlv: TLV): Uint8Array {
  let out = buf.slice(tlv.contentStart, tlv.end);
  while (out.length > 1 && out[0] === 0) out = out.slice(1);
  return out;
}

export interface LeafCert {
  der: Uint8Array;
  sha1: Uint8Array;
  spki: Uint8Array;
  rsaKey?: CryptoKey;
}

/** Split concatenated X.509 DER certs and select the RSA-2048 leaf. */
export async function selectLeafCert(bundle: Uint8Array): Promise<LeafCert> {
  let chosen: LeafCert | undefined;
  for (let off = 0; off < bundle.length;) {
    const outer = readTLV(bundle, off);
    if (outer.tag !== 0x10 || !outer.constructed) throw new Error(`expected DER SEQUENCE at ${off}`);
    const der = bundle.slice(off, outer.end);
    off = outer.end;
    try {
      const certRoot = readTLV(der, 0);
      const top = children(der, certRoot);
      const tbs = top[0];
      if (!tbs) continue;
      const tbsChildren = children(der, tbs);
      // tbs: [version?], serial, signature, issuer, validity, subject, subjectPublicKeyInfo
      let i = 0;
      if (tbsChildren[0] && tbsChildren[0]!.tag === 0 && tbsChildren[0]!.constructed) i++;
      const spkiTLV = tbsChildren[i + 5];
      if (!spkiTLV) continue;
      const spki = der.slice(spkiTLV.start, spkiTLV.end);
      const spkiChildren = children(der, spkiTLV);
      const bitString = spkiChildren[1];
      if (!bitString || bitString.tag !== 0x03) continue;
      const rsaStart = bitString.contentStart + 1; // unused-bit-count byte
      if (rsaStart >= bitString.end) continue;
      const rsaSeq = readTLV(der, rsaStart);
      const ints = children(der, rsaSeq);
      if (ints.length < 2) continue;
      const modulus = stripInt(der, ints[0]!);
      if (modulus.length !== 256) continue;
      const key = await crypto.subtle.importKey("spki", spki as BufferSource, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
      chosen = { der, sha1: sha1(der), spki, rsaKey: key };
    } catch {
      // Try next concatenated cert.
    }
  }
  if (!chosen) throw new Error("no RSA-2048 leaf certificate found in FPS bundle");
  return chosen;
}

export interface BuiltSPC {
  data: Uint8Array;
  materials: {
    spck: Uint8Array;
    dataIV: Uint8Array;
    antiReplaySeed: Uint8Array;
    r2: Uint8Array;
    sk: Uint8Array;
    r1: Uint8Array;
    r1Integrity: Uint8Array;
  };
}

export async function buildSPC(
  certBundle: Uint8Array,
  keyURI: string,
  adamID: bigint,
  rand: RandomSource = cryptoRandom,
  tllvOptions?: SpcTllvOptions,
): Promise<BuiltSPC> {
  const leaf = await selectLeafCert(certBundle);
  const r2 = rand(21);
  const skr = buildSessionKeyR1(r2, rand);
  const spck = rand(16);
  const dataIV = rand(16);
  const t = buildTLLVStream(
    keyURI,
    adamID,
    rand,
    r2,
    skr.sessionKeyR1,
    skr.integrity,
    leaf.sha1,
    undefined,
    tllvOptions,
  );
  const wrapped = new Uint8Array(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, leaf.rsaKey!, spck as BufferSource));
  if (wrapped.length !== 256) throw new Error(`wrapped SPCK length ${wrapped.length}`);
  const payload = aesCbcEncrypt(spck, dataIV, t.stream);
  const out = new Uint8Array(304 + payload.length);
  putU32be(out, 0, 2);
  putU32be(out, 4, 0);
  out.set(dataIV, 8);
  out.set(wrapped, 0x18);
  out.set(leaf.sha1, 0x118);
  putU32be(out, 0x12c, payload.length);
  out.set(payload, 0x130);
  return {
    data: out,
    materials: {
      spck, dataIV, antiReplaySeed: t.antiReplaySeed, r2,
      sk: skr.sk, r1: skr.r1, r1Integrity: skr.integrity,
    },
  };
}

export interface CKCKey {
  key: Uint8Array;
  iv: Uint8Array;
  r1Echo?: Uint8Array;
}

export function parseCKC(data: Uint8Array): { iv: Uint8Array; payload: Uint8Array; version?: number; reserved?: number } {
  if (data.length < 28) throw new Error(`CKC shorter than header (${data.length})`);
  const payloadLen = u32be(data, 24);
  if (payloadLen % 16 || data.length !== 28 + payloadLen) {
    throw new Error(`CKC declared ${payloadLen} bytes, got ${data.length - 28}`);
  }
  return {
    version: u32be(data, 0),
    reserved: u32be(data, 4),
    iv: data.slice(8, 24),
    payload: data.slice(28),
  };
}

export function unwrapCKC(data: Uint8Array, r1: Uint8Array, antiReplaySeed: Uint8Array, sk: Uint8Array): CKCKey {
  const msg = parseCKC(data);
  const unwrapped = unwrapCkcMessage(
    {
      version: msg.version ?? 0,
      reserved: msg.reserved ?? 0,
      iv: msg.iv,
      payload: msg.payload,
      payloadLen: msg.payload.length,
    },
    r1,
    antiReplaySeed,
    sk,
  );
  const r1Slab = unwrapped.slabs.find((sl) => sl.tag === TAG_R1);
  return { key: unwrapped.key, iv: unwrapped.iv, r1Echo: r1Slab?.value };
}

export interface CKCVideoKey extends CKCKey {
  extended: boolean;
  extendedPayload?: Uint8Array;
}

/** Unwraps an ExtendedCK video CKC and derives the 16-byte video AES key. */
export function unwrapCKCVideo(
  data: Uint8Array,
  r1: Uint8Array,
  antiReplaySeed: Uint8Array,
  sk: Uint8Array,
): CKCVideoKey {
  const msg = parseCKC(data);
  const { key: unwrapped, extendedPayload } = unwrapCkcVideo(
    {
      version: msg.version ?? 0,
      reserved: msg.reserved ?? 0,
      iv: msg.iv,
      payload: msg.payload,
      payloadLen: msg.payload.length,
    },
    r1,
    antiReplaySeed,
    sk,
  );
  const r1Slab = unwrapped.slabs.find((sl) => sl.tag === TAG_R1);
  return {
    key: unwrapped.key,
    iv: unwrapped.iv,
    r1Echo: r1Slab?.value,
    extended: true,
    extendedPayload,
  };
}

/**
 * Unwraps either a standard v1 `EncryptedCK` response or a FairPlay `ExtendedCK`
 * enhanced-HLS video CKC response (matches `amcore-hiro-go/ckc_unwrap.go`).
 */
export function unwrapCKCAuto(
  data: Uint8Array,
  r1: Uint8Array,
  antiReplaySeed: Uint8Array,
  sk: Uint8Array,
): CKCVideoKey {
  const msg = parseCKC(data);
  const unwrapped = unwrapCkcAny(
    {
      version: msg.version ?? 0,
      reserved: msg.reserved ?? 0,
      iv: msg.iv,
      payload: msg.payload,
      payloadLen: msg.payload.length,
    },
    r1,
    antiReplaySeed,
    sk,
  );
  const r1Slab = unwrapped.slabs.find((sl) => sl.tag === TAG_R1);
  return {
    key: unwrapped.key,
    iv: unwrapped.iv,
    r1Echo: r1Slab?.value,
    extended: unwrapped.extended,
    extendedPayload: unwrapped.extendedPayload,
  };
}
// ---------------------------------------------------------------------------
// SPC v3 container (Kotone container.py; protocol version 3, 328-byte header,
// 16-byte AES-128-CMAC integrity tag).
// ---------------------------------------------------------------------------

export const SPC_V2_VERSION = 2;
export const SPC_V2_RESERVED = 0;
export const SPC_V2_HEADER_LEN = 304;
export const SPC_V3_VERSION = 3;
export const SPC_V3_RESERVED = 0;
export const SPC_V3_HEADER_LEN = 328;
export const SPC_V3_WRAPPED_KEY_LEN = 256;
export const SPC_V3_CERT_HASH_LEN = 32;
export const SPC_V3_INTEGRITY_TAG_LEN = 16;
export const SPC_V3_MIN_LEN = 328 + 16;
export const SPC_V3_PROTOCOL_VERSION_UUID = Uint8Array.from([
  0x66, 0x44, 0xff, 0x2b, 0xa8, 0x7c, 0x99, 0xb6, 0xff, 0x96, 0x55, 0x27, 0x0c, 0xd0, 0x68, 0xa6,
]);
export const SPC_V3_ENCRYPTION_KEY_SEED = Uint8Array.from([
  0x70, 0xd1, 0xe6, 0xc3, 0x4f, 0x07, 0xe8, 0x49, 0xb3, 0xa6, 0x24, 0x34, 0x0f, 0x4f, 0x17, 0x6d,
]);
export const SPC_V3_INTEGRITY_KEY_SEED = Uint8Array.from([
  0x96, 0xd3, 0x43, 0x5f, 0x6e, 0xf0, 0x8d, 0x7d, 0x12, 0x1f, 0xa8, 0x6b, 0x25, 0x3e, 0x4a, 0xc9,
]);
export const SPC_V3_ENCRYPTION_IV_SEED = Uint8Array.from([
  0xc1, 0x1b, 0x3e, 0xd1, 0xa3, 0x80, 0x3f, 0x4e, 0x13, 0x22, 0xa0, 0x88, 0x03, 0x14, 0x5a, 0xc6,
]);

export function deriveSpcV3Keys(masterKey: Uint8Array): {
  encryptionKey: Uint8Array;
  encryptionIv: Uint8Array;
  integrityKey: Uint8Array;
  dataIv: Uint8Array;
} {
  if (masterKey.length !== 16) throw new Error(`master_key must be 16 bytes, got ${masterKey.length}`);
  const encryptionKey = aesEcbEncrypt(masterKey, SPC_V3_ENCRYPTION_KEY_SEED);
  const dataIv = aesEcbEncrypt(masterKey, SPC_V3_ENCRYPTION_IV_SEED);
  const integrityKey = aesEcbEncrypt(masterKey, SPC_V3_INTEGRITY_KEY_SEED);
  return { encryptionKey, encryptionIv: dataIv, integrityKey, dataIv };
}

export function computeSpcV3Cmac(integrityKey: Uint8Array, data: Uint8Array): Uint8Array {
  if (integrityKey.length !== 16) throw new Error(`integrity_key must be 16 bytes, got ${integrityKey.length}`);
  return aesCmac(integrityKey, data);
}

export interface BuiltSpcV3Container {
  data: Uint8Array;
  masterKey: Uint8Array;
  dataIv: Uint8Array;
  encryptionKey: Uint8Array;
  integrityKey: Uint8Array;
  integrityTag: Uint8Array;
  protocolVersionUuid: Uint8Array;
}

export async function buildSpcV3Container(
  plaintextTllv: Uint8Array,
  certBundle: Uint8Array,
  opts: {
    masterKey?: Uint8Array;
    protocolVersionUuid?: Uint8Array;
    rand?: RandomSource;
  } = {},
): Promise<BuiltSpcV3Container> {
  if (!plaintextTllv.length || plaintextTllv.length % 16 !== 0) {
    throw new Error(
      `SPC v3 plaintext TLLV payload must be non-empty and 16-byte aligned, got ${plaintextTllv.length}`,
    );
  }
  const uuidBytes = opts.protocolVersionUuid ?? SPC_V3_PROTOCOL_VERSION_UUID;
  if (uuidBytes.length !== 16) {
    throw new Error(`protocol_version_uuid must be 16 bytes, got ${uuidBytes.length}`);
  }
  const rand = opts.rand ?? cryptoRandom;
  const masterKey = opts.masterKey ? opts.masterKey : rand(16);
  if (masterKey.length !== 16) throw new Error(`master_key must be 16 bytes, got ${masterKey.length}`);
  const leaf = await selectLeafCert(certBundle);
  const wrapped = new Uint8Array(
    await crypto.subtle.encrypt({ name: "RSA-OAEP" }, leaf.rsaKey!, masterKey as BufferSource),
  );
  if (wrapped.length !== SPC_V3_WRAPPED_KEY_LEN) {
    throw new Error(`wrapped master key must be 256 bytes, got ${wrapped.length}`);
  }
  const certHash256 = sha256(leaf.der);
  const keys = deriveSpcV3Keys(masterKey);
  const encPayload = aesCbcEncrypt(keys.encryptionKey, keys.dataIv, plaintextTllv);
  const lenField = new Uint8Array(16);
  putU32be(lenField, 12, encPayload.length);
  const cmacInput = concat(wrapped, certHash256, lenField, encPayload);
  const integrityTag = computeSpcV3Cmac(keys.integrityKey, cmacInput);
  const data = concat(
    new Uint8Array([0, 0, 0, SPC_V3_VERSION, 0, 0, 0, SPC_V3_RESERVED]),
    uuidBytes,
    cmacInput,
    integrityTag,
  );
  return {
    data,
    masterKey,
    dataIv: keys.dataIv,
    encryptionKey: keys.encryptionKey,
    integrityKey: keys.integrityKey,
    integrityTag,
    protocolVersionUuid: uuidBytes,
  };
}

export interface SpcV3ParseResult {
  valid: boolean;
  version: number | null;
  checks: Record<string, boolean>;
  reserved?: number;
  protocolVersionUuid?: Uint8Array;
  wrappedKey?: Uint8Array;
  certHash256?: Uint8Array;
  payloadLength?: number;
  integrityTag?: Uint8Array;
  masterKey?: Uint8Array | null;
  encryptionKey?: Uint8Array | null;
  dataIv?: Uint8Array | null;
  integrityKey?: Uint8Array | null;
  plaintextTllv: Uint8Array | null;
}

export function parseSpcV3Container(
  data: Uint8Array,
  opts: {
    expectedCertDer?: Uint8Array;
    masterKey?: Uint8Array;
  } = {},
): SpcV3ParseResult {
  const raw = data;
  const checks: Record<string, boolean> = {};
  if (raw.length < SPC_V3_MIN_LEN) {
    checks.min_length = false;
    return { valid: false, version: null, checks, plaintextTllv: null };
  }
  checks.min_length = true;
  const version = u32be(raw, 0);
  const reserved = u32be(raw, 4);
  const protoUuid = raw.slice(8, 24);
  const wrapped = raw.slice(24, 280);
  const certHash256 = raw.slice(280, 312);
  const reservedPad = raw.slice(312, 324);
  const payloadLength = u32be(raw, 324);
  const expectedTotal = SPC_V3_HEADER_LEN + payloadLength + SPC_V3_INTEGRITY_TAG_LEN;
  checks.version_is_3 = version === SPC_V3_VERSION;
  checks.reserved_zero = reserved === SPC_V3_RESERVED;
  checks.protocol_version_uuid = protoUuid.every((b, i) => b === SPC_V3_PROTOCOL_VERSION_UUID[i]);
  checks.reserved_pad_zero = reservedPad.every((b) => b === 0);
  checks.payload_aligned_16 = payloadLength > 0 && payloadLength % 16 === 0;
  checks.length_matches = raw.length === expectedTotal;
  if (opts.expectedCertDer) {
    const leaf = selectLeafCertSync(opts.expectedCertDer);
    const expectedHash = sha256(leaf.der);
    checks.cert_hash_matches = expectedHash.every((b, i) => b === certHash256[i]);
  }
  const encPayload = checks.length_matches ? raw.slice(SPC_V3_HEADER_LEN, SPC_V3_HEADER_LEN + payloadLength) : new Uint8Array(0);
  const integrityTag = checks.length_matches ? raw.slice(SPC_V3_HEADER_LEN + payloadLength) : new Uint8Array(0);
  let mk: Uint8Array | null = null;
  if (opts.masterKey) {
    if (opts.masterKey.length !== 16) {
      throw new Error(`master_key must be 16 bytes, got ${opts.masterKey.length}`);
    }
    mk = opts.masterKey;
  }
  let encryptionKey: Uint8Array | null = null;
  let dataIv: Uint8Array | null = null;
  let integrityKey: Uint8Array | null = null;
  let plaintext: Uint8Array | null = null;
  if (mk && checks.length_matches && checks.payload_aligned_16) {
    const keys = deriveSpcV3Keys(mk);
    encryptionKey = keys.encryptionKey;
    dataIv = keys.dataIv;
    integrityKey = keys.integrityKey;
    const calc = computeSpcV3Cmac(integrityKey, raw.slice(24, SPC_V3_HEADER_LEN + payloadLength));
    checks.cmac_valid = calc.every((b, i) => b === integrityTag[i]);
    if (checks.cmac_valid) {
      plaintext = aesCbcDecrypt(encryptionKey, dataIv, encPayload);
    }
  }
  const valid = Object.values(checks).every(Boolean);
  return {
    valid,
    version,
    reserved,
    protocolVersionUuid: protoUuid,
    wrappedKey: wrapped,
    certHash256,
    payloadLength,
    integrityTag,
    masterKey: mk,
    encryptionKey,
    dataIv,
    integrityKey,
    plaintextTllv: plaintext,
    checks,
  };
}

export function parseSpcV2Container(
  data: Uint8Array,
  opts: {
    expectedCertDer?: Uint8Array;
    expectedCertHash?: Uint8Array;
    spck?: Uint8Array;
  } = {},
): Record<string, unknown> {
  if (data.length < SPC_V2_HEADER_LEN) {
    throw new Error(`SPC buffer too short: ${data.length} < ${SPC_V2_HEADER_LEN}`);
  }
  const version = u32be(data, 0);
  const reserved = u32be(data, 4);
  const dataIv = data.slice(8, 24);
  const wrappedKey = data.slice(24, 280);
  const certHash = data.slice(280, 300);
  const payloadLen = u32be(data, 300);
  const payload = data.slice(SPC_V2_HEADER_LEN);
  let expectedHash: Uint8Array | undefined;
  if (opts.expectedCertHash) expectedHash = opts.expectedCertHash;
  else if (opts.expectedCertDer) expectedHash = selectLeafCertSync(opts.expectedCertDer).sha1;
  const checks: Record<string, boolean> = {
    version_eq_2: version === SPC_V2_VERSION,
    reserved_eq_0: reserved === SPC_V2_RESERVED,
    wrapped_len_256: wrappedKey.length === 256,
    cert_hash_len_20: certHash.length === 20,
    payload_non_empty: payloadLen > 0,
    payload_len_mod16: payloadLen % 16 === 0,
    size_conservation: SPC_V2_HEADER_LEN + payloadLen === data.length,
  };
  if (expectedHash) checks.cert_hash_match = expectedHash.every((b, i) => b === certHash[i]);
  let plaintextTllv: Uint8Array | null = null;
  if (
    opts.spck &&
    checks.size_conservation &&
    checks.payload_len_mod16 &&
    checks.payload_non_empty
  ) {
    if (opts.spck.length !== 16) throw new Error(`spck must be 16 bytes, got ${opts.spck.length}`);
    plaintextTllv = aesCbcDecrypt(opts.spck, dataIv, payload);
  }
  return {
    total_len: data.length,
    header_len: SPC_V2_HEADER_LEN,
    version,
    reserved,
    data_iv: dataIv,
    data_iv_hex: hexLower(dataIv),
    wrapped_key: wrappedKey,
    wrapped_key_hex: hexLower(wrappedKey),
    cert_hash: certHash,
    cert_hash_hex: hexLower(certHash),
    payload_len: payloadLen,
    payload,
    plaintext_tllv: plaintextTllv,
    checks,
    valid: Object.values(checks).every(Boolean),
  };
}

function hexLower(u: Uint8Array): string {
  let s = "";
  for (const b of u) s += b.toString(16).padStart(2, "0");
  return s;
}

/** Build a complete SPC v3 video message using the TS TLLV builder wrapped in an SPC v3 container. */
export async function buildSPCv3(
  certBundle: Uint8Array,
  keyURI: string,
  adamID: bigint,
  rand: RandomSource = cryptoRandom,
  tllvOptions?: SpcTllvOptions,
  opts: { masterKey?: Uint8Array; protocolVersionUuid?: Uint8Array } = {},
): Promise<{
  data: Uint8Array;
  materials: {
    spck: Uint8Array;
    dataIv: Uint8Array;
    antiReplaySeed: Uint8Array;
    r2: Uint8Array;
    sk: Uint8Array;
    r1: Uint8Array;
    r1Integrity: Uint8Array;
    encryptionKey: Uint8Array;
    integrityKey: Uint8Array;
  };
}> {
  const leaf = await selectLeafCert(certBundle);
  const effectiveOptions = tllvOptions ?? windowsV3VideoOptions();
  const r2 = rand(21);
  const skr = buildSessionKeyR1(r2, rand);
  const spck = opts.masterKey ?? rand(16);
  const t = buildTLLVStream(
    keyURI,
    adamID,
    rand,
    r2,
    skr.sessionKeyR1,
    skr.integrity,
    leaf.sha1,
    undefined,
    effectiveOptions,
  );
  const c = await buildSpcV3Container(t.stream, certBundle, {
    masterKey: spck,
    protocolVersionUuid: opts.protocolVersionUuid,
    rand,
  });
  return {
    data: c.data,
    materials: {
      spck,
      dataIv: c.dataIv,
      antiReplaySeed: t.antiReplaySeed,
      r2,
      sk: skr.sk,
      r1: skr.r1,
      r1Integrity: skr.integrity,
      encryptionKey: c.encryptionKey,
      integrityKey: c.integrityKey,
    },
  };
}


/** Parse and summarize an SPC v2 or v3 container (Kotone generator.inspect_spc). */
export function inspectSpc(
  data: Uint8Array,
  opts: {
    expectedCertDer?: Uint8Array;
    spck?: Uint8Array;
  } = {},
): Record<string, unknown> {
  const raw = data;
  if (raw.length >= 4 && u32be(raw, 0) === SPC_V3_VERSION) {
    const parsed = parseSpcV3Container(raw, {
      expectedCertDer: opts.expectedCertDer,
      masterKey: opts.spck,
    });
    const plain = parsed.plaintextTllv;
    const tllvs = plain ? parseTllvStream(plain) : null;
    return {
      ...parsed,
      decrypted: plain !== null,
      tllvs,
      blocks: tllvs
        ? tllvs.map((b) => ({
            index: b.index,
            offset: b.offset,
            tag: b.tagHex,
            name: b.name,
            is_semantic: b.isSemantic,
            total: b.total,
            vlen: b.vlen,
            value_hex: hexLower(b.value),
          }))
        : null,
    };
  }
  const parsed = parseSpcV2Container(raw, {
    expectedCertDer: opts.expectedCertDer,
    spck: opts.spck,
  });
  const plain = parsed.plaintext_tllv as Uint8Array | null;
  const tllvs = plain ? parseTllvStream(plain) : null;
  return {
    total_len: parsed.total_len,
    header_len: parsed.header_len,
    version: parsed.version,
    reserved: parsed.reserved,
    data_iv: parsed.data_iv_hex,
    wrapped_key: parsed.wrapped_key_hex,
    cert_hash: parsed.cert_hash_hex,
    payload_len: parsed.payload_len,
    checks: parsed.checks,
    valid: parsed.valid,
    decrypted: plain !== null,
    blocks: tllvs
      ? tllvs.map((b) => ({
          index: b.index,
          offset: b.offset,
          tag: b.tagHex,
          name: b.name,
          is_semantic: b.isSemantic,
          total: b.total,
          vlen: b.vlen,
          value_hex: hexLower(b.value),
        }))
      : null,
  };
}
