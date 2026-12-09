// SPC v2 construction and CKC unwrapping, ported from amcore-hiro-go/fairplay.
import { sha1 } from "../crypto/sha1.js";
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

const CKC_TAG_R1 = 0xEA74C4645D5EFEE9n;
const CKC_TAG_ENCRYPTED_CK = 0x58B38165AF0E3D5An;

export interface CKCKey {
  key: Uint8Array;
  iv: Uint8Array;
  r1Echo?: Uint8Array;
}
function readU64(b: Uint8Array, o: number): bigint {
  return (BigInt(u32be(b, o)) << 32n) | BigInt(u32be(b, o + 4));
}
export function parseCKC(data: Uint8Array): { iv: Uint8Array; payload: Uint8Array } {
  if (data.length < 28) throw new Error(`CKC shorter than header (${data.length})`);
  const payloadLen = u32be(data, 24);
  if (payloadLen % 16 || data.length !== 28 + payloadLen) throw new Error(`CKC declared ${payloadLen} bytes, got ${data.length - 28}`);
  return { iv: data.slice(8, 24), payload: data.slice(28) };
}

export function unwrapCKC(data: Uint8Array, r1: Uint8Array, antiReplaySeed: Uint8Array, sk: Uint8Array): CKCKey {
  const msg = parseCKC(data);
  if (antiReplaySeed.length !== 16 || sk.length !== 16 || !r1.length) throw new Error("invalid CKC unwrap material lengths");
  const wrapKey = aesEcbEncrypt(sha1(r1).slice(0, 16), antiReplaySeed);
  const plain = aesCbcDecrypt(wrapKey, msg.iv, msg.payload);
  let encryptedCK: Uint8Array | undefined;
  let r1Echo: Uint8Array | undefined;
  for (let off = 0; off < plain.length;) {
    if (off + 16 > plain.length) throw new Error("truncated CKC TLV");
    const tag = readU64(plain, off);
    const total = u32be(plain, off + 8);
    const vlen = u32be(plain, off + 12);
    if (total % 16 || vlen > total || off + 16 + total > plain.length) throw new Error("invalid CKC TLV");
    const val = plain.slice(off + 16, off + 16 + vlen);
    if (tag === CKC_TAG_ENCRYPTED_CK) encryptedCK = val;
    if (tag === CKC_TAG_R1) r1Echo = val;
    off += 16 + total;
  }
  if (!encryptedCK || encryptedCK.length !== 32) throw new Error(`CKC missing EncryptedCK (${encryptedCK?.length ?? 0})`);
  return { key: aesEcbDecrypt(sk, encryptedCK.slice(16, 32)), iv: encryptedCK.slice(0, 16), r1Echo };
}
