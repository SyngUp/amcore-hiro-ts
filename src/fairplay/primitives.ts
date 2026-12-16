// Pure-TS FairPlay primitives ported from amcore-hiro-go/fairplay.
import { aesCbcDecrypt, aesCbcEncrypt, aesEcbDecrypt, aesEcbEncrypt, hmacSha1, sha1 } from "../crypto/index.js";
import { concat, equal, fromHex, putU32be, putU64be, u32be, u64be, utf8 } from "../util/bytes.js";
import { cryptoRandom, type RandomSource } from "../util/rng.js";

export { aesCbcDecrypt, aesCbcEncrypt, aesEcbDecrypt, aesEcbEncrypt };

export function machineID18FromGUID(guid: string): Uint8Array {
  const first = guid.trim().split(".")[0] ?? "";
  if (first.length !== 36) throw new Error(`guid first segment must be 36 hex chars, got ${first.length}`);
  return fromHex(first);
}

// ---------------- sbsync ----------------

export const SYNC_TYPE_TRACK = 302;
export const SYNC_TYPE_LEASE = 308;
export const SBSYNC_PACKET_LEN = 708;
export const SBSYNC_BOOTSTRAP_PACKET_LEN = 628;
const SBSYNC_PLAINTEXT_LEN = 672;
const SBSYNC_BOOTSTRAP_PLAINTEXT_LEN = 592;
export const FSI_EXPIRY_WINDOW_SECONDS = 30 * 86400;
const PROV_BLOB_DEFAULT_LEN = 103;
const header4 = Uint8Array.from([0x04, 0x02, 0x00, 0x01]);
const macKeyMask20 = Uint8Array.from([0x29,0x8b,0x81,0xfb,0xf2,0x21,0x8c,0xfd,0xf4,0xda,0xfd,0x4f,0x09,0x99,0x0e,0xa5,0xc6,0x7a,0x26,0xc1]);
const wb3MasterKey = Uint8Array.from([0x7a,0x95,0x7c,0x7b,0xca,0x06,0xe4,0x62,0x2d,0x6c,0xea,0xaa,0xc9,0x39,0xc6,0x90]);
const innerIV16 = Uint8Array.from([0x26,0xec,0x5a,0xf1,0x2f,0x71,0xab,0x6a,0xd2,0x94,0x3e,0xae,0x68,0x4d,0xd8,0xc3]);
const tlv2Const42 = Uint8Array.from([0,0,0,0x42]);
const tlv3Const0 = new Uint8Array(4);
const tlv4Version = Uint8Array.from([0x01,0x49,0,0]);
const tlv12Const = Uint8Array.from([0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0]);
const tlv13Const = Uint8Array.from([0,0,0,1,0,0,0,0,5,0,0,2]);
const bootstrapTlv10 = Uint8Array.from([0,0,0,0,4,5,6,7,8,9,10,11,12,13,14,15,16]);
const bootstrapTlv13 = new Uint8Array(4);

export const SBSYNC_TLV_TAGS = [
  { name: "sync_type", tag: Uint8Array.from([0x0f,0xce,0x65,0x14,0xf2,0xff,0x48,0x60]), paddedLen: 16, defaultValLen: 4 },
  { name: "dsid", tag: Uint8Array.from([0x8e,0x33,0x8e,0xd8,0xf2,0x5c,0x1c,0xa1]), paddedLen: 16, defaultValLen: 8 },
  { name: "const_42", tag: Uint8Array.from([0x5f,0xca,0xc2,0xce,0x0b,0x03,0xac,0x4a]), paddedLen: 16, defaultValLen: 4 },
  { name: "const_0", tag: Uint8Array.from([0x31,0xae,0xc4,0x9c,0x4e,0x24,0xb1,0x22]), paddedLen: 16, defaultValLen: 4 },
  { name: "version_0149", tag: Uint8Array.from([0x99,0x1c,0xf0,0x4a,0xdd,0xdb,0x79,0x3e]), paddedLen: 16, defaultValLen: 4 },
  { name: "unix_ts", tag: Uint8Array.from([0x19,0x12,0x44,0xa8,0x20,0x46,0x60,0x3d]), paddedLen: 16, defaultValLen: 8 },
  { name: "in_payload_60", tag: Uint8Array.from([0x7c,0xec,0x55,0x8d,0x74,0x1c,0xf3,0xf5]), paddedLen: 64, defaultValLen: 60 },
  { name: "nonce_4b", tag: Uint8Array.from([0x2c,0x23,0xca,0xc3,0xac,0x54,0x1d,0x05]), paddedLen: 16, defaultValLen: 4 },
  { name: "token_48b", tag: Uint8Array.from([0x9c,0x89,0xd5,0x89,0x22,0x4c,0x9b,0x38]), paddedLen: 64, defaultValLen: 48 },
  { name: "field_16b", tag: Uint8Array.from([0x55,0x81,0xca,0xa1,0xd0,0xa8,0x45,0xb3]), paddedLen: 32, defaultValLen: 16 },
  { name: "prov_blob_103", tag: Uint8Array.from([0x8a,0xe0,0x76,0xc3,0xbc,0xdf,0xd5,0xd8]), paddedLen: 112, defaultValLen: 103 },
  { name: "fsi_expiry", tag: Uint8Array.from([0x38,0xed,0x59,0x84,0xca,0x76,0x52,0x9d]), paddedLen: 16, defaultValLen: 8 },
  { name: "const_16b", tag: Uint8Array.from([0xc4,0x82,0x73,0x00,0x0e,0x5f,0x48,0x95]), paddedLen: 32, defaultValLen: 16 },
  { name: "const_12b", tag: Uint8Array.from([0xbd,0xc3,0x67,0x84,0x3c,0xf5,0x68,0x53]), paddedLen: 16, defaultValLen: 12 },
] as const;

export interface SBSyncPlaintextOptions {
  timestamp?: number;
  nonce4?: Uint8Array;
  tlv8?: Uint8Array;
  tlv9?: Uint8Array;
  tlv10?: Uint8Array;
  tlv11?: Uint8Array;
  tlv12?: Uint8Array;
  tlv13?: Uint8Array;
  tlvPads?: Uint8Array[];
}

export interface SBSyncOptions extends SBSyncPlaintextOptions {
  bootstrap?: boolean;
  context?: Uint8Array;
}

export interface SBSyncDecryptResult {
  headerOk: boolean;
  macOk: boolean;
  context: Uint8Array;
  h20: Uint8Array;
  macKey: Uint8Array;
  rawK16: Uint8Array;
  plaintext: Uint8Array;
  tlvs: Array<{
    idx: number;
    name: string;
    tagOk: boolean;
    plenOk: boolean;
    vlenDefaultOk: boolean;
    plen: number;
    vlen: number;
    val: Uint8Array;
    pad: Uint8Array;
  }>;
}

function deriveSBSyncKeys(context12: Uint8Array, dsid: bigint, machineID18: Uint8Array, header: Uint8Array = header4): { h20: Uint8Array; macKey: Uint8Array; rawK16: Uint8Array } {
  if (header.length !== 4 || context12.length !== 12 || machineID18.length !== 18) throw new Error("sbsync key inputs have invalid lengths");
  const msg = new Uint8Array(42);
  msg.set(header, 0);
  msg.set(machineID18, 4);
  putU64be(msg, 22, dsid);
  msg.set(context12, 30);
  const h20 = sha1(msg);
  const macKey = h20.map((v, i) => v ^ macKeyMask20[i]!);
  const rawK16 = aesEcbEncrypt(wb3MasterKey, h20.slice(0, 16));
  return { h20, macKey, rawK16 };
}

function u32beBytes(v: number): Uint8Array {
  const b = new Uint8Array(4);
  putU32be(b, 0, v >>> 0);
  return b;
}
function u64beBytes(v: bigint | number): Uint8Array {
  const b = new Uint8Array(8);
  putU64be(b, 0, BigInt(v));
  return b;
}

export function buildSBSyncPlaintext(
  dsid: bigint,
  syncType: number,
  in60: Uint8Array,
  bootstrap: boolean,
  rand: RandomSource,
  opts: SBSyncPlaintextOptions = {},
): Uint8Array {
  if (in60.length !== 60) throw new Error(`sbsync in60 must be 60 bytes, got ${in60.length}`);
  const ts = opts.timestamp ?? Math.floor(Date.now() / 1000);
  const nonce4 = opts.nonce4 ?? rand(4);
  const tlv8 = opts.tlv8 ?? rand(48);
  if (nonce4.length !== 4) throw new Error(`nonce4 must be 4 bytes, got ${nonce4.length}`);
  if (tlv8.length !== 48) throw new Error(`tlv8 must be 48 bytes, got ${tlv8.length}`);
  let values: Uint8Array[];
  if (bootstrap) {
    values = [
      u32beBytes(syncType), u64beBytes(dsid), tlv2Const42, tlv3Const0, tlv4Version,
      u64beBytes(ts), in60, nonce4, tlv8, new Uint8Array(16), bootstrapTlv10,
      new Uint8Array(8), tlv12Const, bootstrapTlv13,
    ];
  } else {
    const tlv9 = opts.tlv9 ?? (() => {
      const b = new Uint8Array(16);
      putU64be(b, 8, BigInt(ts));
      return b;
    })();
    const tlv10 = opts.tlv10 ?? rand(PROV_BLOB_DEFAULT_LEN);
    const expiry = syncType === 303 ? ts : ts + FSI_EXPIRY_WINDOW_SECONDS;
    const tlv11 = opts.tlv11 ?? u64beBytes(expiry);
    const tlv12 = opts.tlv12 ?? tlv12Const;
    const tlv13 = opts.tlv13 ?? tlv13Const;
    if (tlv9.length !== 16) throw new Error(`tlv9 must be 16 bytes, got ${tlv9.length}`);
    if (tlv10.length < 1 || tlv10.length > 112) throw new Error(`tlv10 length must be in 1..112, got ${tlv10.length}`);
    if (tlv11.length !== 8) throw new Error(`tlv11 must be 8 bytes, got ${tlv11.length}`);
    if (tlv12.length !== 16) throw new Error(`tlv12 must be 16 bytes, got ${tlv12.length}`);
    if (tlv13.length < 1 || tlv13.length > 16) throw new Error(`tlv13 length must be in 1..16, got ${tlv13.length}`);
    values = [
      u32beBytes(syncType), u64beBytes(dsid), tlv2Const42, tlv3Const0, tlv4Version,
      u64beBytes(ts), in60, nonce4, tlv8, tlv9, tlv10, tlv11, tlv12, tlv13,
    ];
  }
  if (opts.tlvPads && opts.tlvPads.length !== 14) throw new Error(`tlv_pads must have 14 entries, got ${opts.tlvPads.length}`);
  const parts: Uint8Array[] = [];
  for (let i = 0; i < SBSYNC_TLV_TAGS.length; i++) {
    const spec = SBSYNC_TLV_TAGS[i]!;
    const val = values[i]!;
    const plen = bootstrap && i === 10 ? 32 : spec.paddedLen;
    const padLen = plen - val.length;
    if (padLen < 0) throw new Error(`sbsync TLV #${i} value length ${val.length} exceeds plen ${plen}`);
    let pad: Uint8Array;
    if (opts.tlvPads) {
      pad = opts.tlvPads[i]!;
      if (pad.length !== padLen) throw new Error(`sbsync TLV #${i} pad length mismatch: expected ${padLen}, got ${pad.length}`);
    } else {
      pad = rand(padLen);
    }
    const hdr = new Uint8Array(16);
    hdr.set(spec.tag, 0);
    putU32be(hdr, 8, plen);
    putU32be(hdr, 12, val.length);
    parts.push(hdr, val, pad);
  }
  const plain = concat(...parts);
  const expected = bootstrap ? SBSYNC_BOOTSTRAP_PLAINTEXT_LEN : SBSYNC_PLAINTEXT_LEN;
  if (plain.length !== expected) throw new Error(`sbsync internal plaintext length ${plain.length}`);
  return plain;
}

export function sealSBSync(plain: Uint8Array, dsid: bigint, machineID18: Uint8Array, context: Uint8Array): Uint8Array {
  if (context.length !== 12) throw new Error(`context must be 12 bytes, got ${context.length}`);
  if (plain.length % 16 !== 0) throw new Error(`sbsync plaintext must be 16-byte aligned, got ${plain.length}`);
  const { macKey, rawK16 } = deriveSBSyncKeys(context, dsid, machineID18);
  const ct = aesCbcEncrypt(rawK16, innerIV16, plain);
  const body = concat(header4, context, ct);
  return concat(body, hmacSha1(macKey, body));
}

/** Generate the 708-byte sbsync packet (or 628-byte bootstrap packet via opts.bootstrap). */
export function generateSBSync(
  dsid: bigint,
  syncType: number,
  in60: Uint8Array,
  machineID18: Uint8Array,
  rand: RandomSource = cryptoRandom,
  nowSec = Math.floor(Date.now() / 1000),
  opts: SBSyncOptions = {},
): Uint8Array {
  if (machineID18.length !== 18) throw new Error(`sbsync machine id must be 18 bytes, got ${machineID18.length}`);
  const context = opts.context ?? rand(12);
  const bootstrap = Boolean(opts.bootstrap);
  const plain = buildSBSyncPlaintext(dsid, syncType, in60, bootstrap, rand, {
    ...opts,
    timestamp: opts.timestamp ?? nowSec,
  });
  const pkt = sealSBSync(plain, dsid, machineID18, context);
  const expected = bootstrap ? SBSYNC_BOOTSTRAP_PACKET_LEN : SBSYNC_PACKET_LEN;
  if (pkt.length !== expected) throw new Error(`sbsync packet length ${pkt.length} != ${expected}`);
  return pkt;
}

function parsePlaintextTlvs(plain: Uint8Array, bootstrap: boolean): SBSyncDecryptResult["tlvs"] {
  const expectedLen = bootstrap ? SBSYNC_BOOTSTRAP_PLAINTEXT_LEN : SBSYNC_PLAINTEXT_LEN;
  if (plain.length !== expectedLen) throw new Error(`plaintext must be ${expectedLen} bytes, got ${plain.length}`);
  const out: SBSyncDecryptResult["tlvs"] = [];
  let off = 0;
  for (let idx = 0; idx < SBSYNC_TLV_TAGS.length; idx++) {
    const spec = SBSYNC_TLV_TAGS[idx]!;
    if (off + 16 > plain.length) throw new Error(`TLV #${idx} header exceeds ${plain.length}B plaintext at offset ${off}`);
    const tag = plain.slice(off, off + 8);
    const plen = u32be(plain, off + 8);
    const vlen = u32be(plain, off + 12);
    if (vlen > plen || off + 16 + plen > plain.length) throw new Error(`TLV #${idx} invalid lengths plen=${plen} vlen=${vlen} at offset ${off}`);
    const val = plain.slice(off + 16, off + 16 + vlen);
    const pad = plain.slice(off + 16 + vlen, off + 16 + plen);
    const expPlen = bootstrap && idx === 10 ? 32 : spec.paddedLen;
    let expVlen: number = spec.defaultValLen;
    if (bootstrap) {
      if (idx === 10) expVlen = bootstrapTlv10.length;
      else if (idx === 13) expVlen = bootstrapTlv13.length;
    }
    out.push({
      idx,
      name: spec.name,
      tagOk: equal(tag, spec.tag),
      plenOk: plen === expPlen,
      vlenDefaultOk: vlen === expVlen,
      plen,
      vlen,
      val,
      pad,
    });
    off += 16 + plen;
  }
  if (off !== plain.length) throw new Error(`TLV total offset mismatch: ${off}`);
  return out;
}

export function parseSBSyncPlaintext(plain: Uint8Array, bootstrap: boolean): SBSyncDecryptResult["tlvs"] {
  return parsePlaintextTlvs(plain, bootstrap);
}

/** Verify MAC (if valid) and decrypt a 628/708-byte sbsync packet. */
export function decryptSBSync(pkt: Uint8Array, dsid: bigint, machineID18: Uint8Array): SBSyncDecryptResult {
  if (pkt.length !== SBSYNC_PACKET_LEN && pkt.length !== SBSYNC_BOOTSTRAP_PACKET_LEN) {
    throw new Error(`sbsync packet must be 628 or 708 bytes, got ${pkt.length}`);
  }
  const bootstrap = pkt.length === SBSYNC_BOOTSTRAP_PACKET_LEN;
  const hdr = pkt.slice(0, 4);
  const context = pkt.slice(4, 16);
  const ct = pkt.slice(16, pkt.length - 20);
  const mac20 = pkt.slice(pkt.length - 20);
  const { h20, macKey, rawK16 } = deriveSBSyncKeys(context, dsid, machineID18, hdr);
  const expMac = hmacSha1(macKey, pkt.slice(0, pkt.length - 20));
  const macOk = equal(expMac, mac20);
  const plaintext = aesCbcDecrypt(rawK16, innerIV16, ct);
  let tlvs: SBSyncDecryptResult["tlvs"] = [];
  try {
    tlvs = parsePlaintextTlvs(plaintext, bootstrap);
  } catch {
    if (macOk) throw new Error("sbsync plaintext could not be parsed despite valid MAC");
    tlvs = [];
  }
  return {
    headerOk: equal(hdr, header4),
    macOk,
    context,
    h20,
    macKey,
    rawK16,
    plaintext,
    tlvs,
  };
}

// ---------------- SPC / session-key ----------------

const dfuncTail27 = Uint8Array.from([0x80,0xd3,0x5c,0xe9,0x7a,0x0f,0xa8,0x45,0xe6,0x8b,0x34,0xe1,0x92,0x47,0x00,0xbd,0x7e,0x43,0x0c,0xd9,0xaa,0x7f,0x58,0x35,0x16,0xfb,0xe4]);
const dfuncStage3Init = Uint8Array.from([0x05,0x06,0x89,0x9e,0xdf,0xbe,0x48,0x1c,0x97,0x4f,0x0a,0xdd,0x1b,0x18,0x72,0xa5]);
const dfuncK3 = Uint8Array.from([0x2c,0x27,0x2c,0xab,0x2d,0x8c,0x32,0xfc,0xac,0xb3,0xa4,0xaa,0x37,0x53,0x45,0x63]);
const dfuncStage3Sbox = Uint8Array.from([
0xFD,0x64,0x21,0x0E,0xBA,0x8C,0xBF,0xD7,0xEE,0x79,0x86,0x63,0x16,0x2B,0xCD,0x7A,
0xF5,0x25,0xC0,0x14,0xA5,0x80,0x52,0x0B,0xDC,0xD8,0xB7,0x13,0x7E,0xC1,0x2F,0x2A,
0x56,0x04,0x1B,0x4C,0xF8,0x54,0x2E,0xCE,0x3B,0xA8,0xE8,0xF1,0x03,0x6B,0xED,0xFE,
0x58,0x37,0x87,0xDA,0x93,0xB6,0xC9,0x50,0x0F,0xA1,0x35,0x60,0x66,0x72,0x6A,0xDF,
0x32,0x94,0x42,0xE3,0x78,0xE5,0x5F,0xB0,0x19,0xD9,0xF0,0x15,0x17,0xB1,0xEA,0xA9,
0x71,0x73,0x0D,0x77,0x31,0x92,0xCC,0x44,0xE2,0xF9,0x7C,0x05,0x9E,0x97,0x9D,0xC8,
0xC3,0x06,0x5D,0x43,0x5C,0x85,0x6F,0xBC,0x3D,0xF3,0xD2,0xAB,0x09,0x00,0x5B,0x51,
0x1C,0xB8,0x5A,0xE4,0x83,0x38,0xC2,0xD3,0xA7,0x26,0x8E,0x70,0xC7,0x18,0xCB,0xBD,
0x74,0x2D,0xBE,0x7F,0xEF,0x57,0xD1,0x99,0xE6,0x6D,0xE9,0xD0,0x9B,0x40,0xA3,0xDD,
0xCF,0x90,0x69,0xCA,0x48,0xD4,0xA6,0xB9,0x11,0x8F,0xB4,0xAC,0x7B,0xD5,0x59,0xB2,
0x84,0x55,0x67,0x65,0x91,0x1E,0x3F,0x82,0x1F,0x1D,0x07,0x9F,0x45,0x8D,0x34,0xEB,
0xE7,0xC6,0x88,0x68,0x36,0x75,0x53,0x46,0xAE,0x89,0xF7,0x02,0xF4,0x41,0x33,0x98,
0xC5,0x12,0xA4,0xA2,0xAD,0x0A,0x4D,0x10,0xB5,0xFB,0x08,0xE0,0x01,0x95,0x22,0x3C,
0xAF,0x3E,0x96,0x29,0x23,0xFF,0x49,0xF6,0xBB,0xFA,0xEC,0x24,0x9A,0x0C,0xE1,0x20,
0x6C,0x61,0x28,0x9C,0x2C,0x76,0xFC,0xD6,0x4E,0xC4,0x8B,0xF2,0x4F,0x47,0xDB,0x4B,
0x27,0x4A,0xDE,0x30,0x8A,0xAA,0x6E,0xB3,0x5E,0x3A,0xA0,0x81,0x39,0x62,0x7D,0x1A]);

export function dFunc(r2: Uint8Array): Uint8Array {
  if (r2.length !== 21) throw new Error(`R2 must be 21 bytes, got ${r2.length}`);
  const buf48 = new Uint8Array(48);
  buf48.set(r2, 0);
  buf48.set(dfuncTail27, 21);
  const h16 = sha1(buf48).slice(0, 16);
  const st = Uint8Array.from(dfuncStage3Init);
  for (let i = 0; i < 47; i++) {
    const c = buf48[i]!;
    for (let j = 0; j < 16; j++) st[j] = dfuncStage3Sbox[st[j]! ^ c]!;
  }
  const last = buf48[47]!;
  for (let j = 0; j < 16; j++) st[j]! ^= last;
  const y = aesEcbEncrypt(dfuncK3, h16);
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = y[i]! ^ st[i]!;
  return out;
}

export interface SessionKeyParts {
  sk: Uint8Array;
  hu: Uint8Array;
  r1: Uint8Array;
  integrity: Uint8Array;
  sessionKeyR1: Uint8Array;
  dask: Uint8Array;
}

export function deriveHuFromConfig(
  configHex?: string | null,
  serialBytes?: Uint8Array,
): Uint8Array {
  if (serialBytes) return sha1(serialBytes);
  if (configHex) {
    let cleaned = configHex.trim().toLowerCase();
    if (cleaned.startsWith("0x")) cleaned = cleaned.slice(2);
    return sha1(utf8(cleaned.toUpperCase()));
  }
  return sha1(utf8("0123456789ABCDEF"));
}

export function buildSessionKeyR1(r2: Uint8Array, rand: RandomSource = cryptoRandom): SessionKeyParts {
  const sk = rand(16);
  const hu = sha1(utf8("0123456789ABCDEF"));
  const r1 = rand(44);
  const iv = rand(16);
  const integrity = rand(16);
  const dask = dFunc(r2);
  const pt96 = concat(sk, hu, r1, integrity);
  const ct96 = aesCbcEncrypt(dask, iv, pt96);
  return { sk, hu, r1, integrity, sessionKeyR1: concat(iv, ct96), dask };
}

export interface VerifySessionKeyR1Result {
  valid: boolean;
  daskHex: string;
  skHex: string;
  huHex: string;
  r1Hex: string;
  integrityDecryptedHex: string;
}

export function verifySessionKeyR1(
  r2: Uint8Array,
  sessionKeyR1: Uint8Array,
  integrity: Uint8Array,
): VerifySessionKeyR1Result {
  if (sessionKeyR1.length !== 112) {
    throw new Error(`SessionKeyR1 must be 112 bytes, got ${sessionKeyR1.length}`);
  }
  if (integrity.length !== 16) {
    throw new Error(`SessionKeyR1Integrity must be 16 bytes, got ${integrity.length}`);
  }
  const dask = dFunc(r2);
  const iv = sessionKeyR1.slice(0, 16);
  const ct = sessionKeyR1.slice(16, 112);
  const pt = aesCbcDecrypt(dask, iv, ct);
  const hex = (b: Uint8Array) => {
    let out = "";
    for (const v of b) out += v.toString(16).padStart(2, "0");
    return out;
  };
  return {
    valid: equal(pt.subarray(80, 96), integrity),
    daskHex: hex(dask),
    skHex: hex(pt.subarray(0, 16)),
    huHex: hex(pt.subarray(16, 36)),
    r1Hex: hex(pt.subarray(36, 80)),
    integrityDecryptedHex: hex(pt.subarray(80, 96)),
  };
}

// TLLV tags.
export const Tag = {
  SecurityLevelReport: 0xB18EE16EA50F6C02n,
  AntiReplaySeed: 0x89C90F12204106B2n,
  AssetID: 0x1BF7F53F5D5D5A1Fn,
  TransactionID: 0x47AA7AD3440577DEn,
  ProtocolVersionUsed: 0x5D81BCBCC7F61703n,
  ProtocolVersionsSupported: 0x67B8FB79ECCE1A13n,
  ExtClientVersion: 0x90AC153DACFF0416n,
  ExtDeviceAuthBlock: 0x82C2A59E989CD817n,
  ReturnRequest: 0x19F9D4E5AB7609CBn,
  StreamingIndicator: 0xABB0256A31843974n,
  ExtBuildCapability: 0xA8F47E43AF7E84E8n,
  MediaPlaybackState: 0xEB8EFDF2B25AB3A0n,
  ExtSessionNonce: 0xC392EC5891EFA7D0n,
  OfflineSync: 0x77966DE1DC1083ADn,
  ClientCapabilities: 0x9C02AF3253C07FB2n,
  DeviceInfo: 0xD43FC6ABC596AAE7n,
  SessionKeyR1Integrity: 0xB349D4809E910687n,
  SessionKeyR1: 0x3D1A10B8BFFAC2ECn,
  R2: 0x71B5595AC1521133n,
  SupportedKeyFormats: 0x8D8E84FA6CC35EB7n,
  KextDenyList: 0x70ECA6573388E329n,
  DeviceIdentity: 0x94C17CD676C69B59n,
  SessionKeyR1V3: 0x697AF6213858562Fn,
  R2V3: 0xDB30B89DCB5834B3n,
  WindowsExtContext: 0xC7C67FDBAF10FB7En,
  WindowsExtFlags: 0xCDE1413EB749A58Cn,
  MacosPlatformExt: 0x44D4A37A8E2A749En,
  AppleSiliconAttestation: 0x43EFAE046D5449A5n,
  AppleSiliconChipId: 0x756440E240499F70n,
} as const;
const baseSemanticTags: readonly bigint[] = [
  Tag.SecurityLevelReport,
  Tag.AntiReplaySeed,
  Tag.AssetID,
  Tag.TransactionID,
  Tag.ProtocolVersionUsed,
  Tag.ProtocolVersionsSupported,
  Tag.ExtClientVersion,
  Tag.ExtDeviceAuthBlock,
  Tag.ReturnRequest,
  Tag.StreamingIndicator,
  Tag.ExtBuildCapability,
  Tag.MediaPlaybackState,
  Tag.ExtSessionNonce,
  Tag.OfflineSync,
  Tag.ClientCapabilities,
  Tag.DeviceInfo,
  Tag.SessionKeyR1Integrity,
  Tag.SessionKeyR1,
  Tag.R2,
];
const semanticSet = new Set(Object.values(Tag).map(String));

export interface SpcTllvOptions {
  protocolVersionUsed?: number;
  protocolVersionsSupported?: number[];
  capabilities?: bigint;
  capabilitiesHigh?: bigint;
  securityLevel?: bigint;
  securityLevelKdl?: number;
  deviceType?: bigint;
  deviceOsVersion?: number;
  deviceClass?: number;
  streamingIndicator?: bigint;
  supportedKeyFormats?: bigint[];
  kextDenyListVersion?: number;
  windowsExtFlags?: number;
  windowsExtContext?: Uint8Array;
  extDeviceAuth?: Uint8Array;
  deviceIdentity?: Uint8Array;
  r2V3?: Uint8Array;
  skR1V3?: Uint8Array;
  macosPlatformExt?: Uint8Array;
  appleSiliconAttestation?: Uint8Array;
  appleSiliconChipId?: Uint8Array;
}

export const WINDOWS_EXT_CONTEXT_MAGIC = 0x87E5AC08;

export function encodeWindowsExtContextValue(
  valueU64: bigint | number,
  opts: { magic?: number; reserved?: number; trailing?: Uint8Array } = {},
): Uint8Array {
  const tail = opts.trailing ?? new Uint8Array(0);
  const out = new Uint8Array(20 + tail.length);
  putU32be(out, 0, (opts.magic ?? WINDOWS_EXT_CONTEXT_MAGIC) >>> 0);
  putU32be(out, 4, (opts.reserved ?? 0) >>> 0);
  putU64be(out, 8, BigInt(valueU64));
  putU32be(out, 16, tail.length >>> 0);
  out.set(tail, 20);
  return out;
}
const align16Min = (n: number) => n === 0 ? 16 : (n + 15) & ~15;

function packTLLV(tag: bigint, value: Uint8Array, rand: RandomSource, total = align16Min(value.length)): Uint8Array {
  if (total % 16 || total < value.length) throw new Error("invalid TLLV total length");
  const out = new Uint8Array(16 + total);
  putU64be(out, 0, tag);
  putU32be(out, 8, total);
  putU32be(out, 12, value.length);
  out.set(value, 16);
  out.set(rand(total - value.length), 16 + value.length);
  return out;
}

const u32b = (v: number) => { const b = new Uint8Array(4); putU32be(b, 0, v >>> 0); return b; };
const u64b = (v: bigint | number) => { const b = new Uint8Array(8); putU64be(b, 0, BigInt(v)); return b; };

function constSecurityLevelReport(): Uint8Array {
  const b = new Uint8Array(20);
  putU32be(b, 0, 1);
  putU64be(b, 8, 0x32F0004966A5C4F8n);
  return b;
}
function constExtClientVersion(): Uint8Array { return concat(u64b(1), u64b(10)); }
function constReturnRequestFixed(): Uint8Array { return concat(u64b(Tag.AssetID), u64b(Tag.TransactionID), u64b(Tag.ExtSessionNonce)); }
function constExtBuildCapability(): Uint8Array { return u64b(0x000000018A447B20n); }
function constClientCapabilities(): Uint8Array { return concat(u64b(0), u64b(0x5f)); }
function constDeviceInfo(): Uint8Array { return concat(u64b(0x61F568A4799CEF9Bn), u64b(1)); }

const extAuthKey = Uint8Array.from([0xf7,0x15,0xc8,0xfe,0xbb,0x21,0x24,0x3c,0x64,0xc4,0x56,0x13,0xcf,0x92,0x42,0xd5]);
const extAuthIV = Uint8Array.from([0x3a,0x27,0xb2,0x0f,0xcb,0x62,0x67,0x5a,0xf4,0x9a,0x43,0xa8,0x79,0x17,0x8f,0x67]);
const extAuthConst8 = Uint8Array.from([0x0a,0x0e,0,0,0,0,0,0x06]);

function buildExtDeviceAuthBody(certSHA1: Uint8Array, rand: RandomSource): Uint8Array {
  const pt80 = new Uint8Array(80);
  pt80.set(rand(16), 0);
  pt80.set(extAuthConst8, 16);
  pt80.set(certSHA1, 24);
  putU32be(pt80, 44, 32);
  pt80.set(rand(32), 48);
  return aesCbcEncrypt(extAuthKey, extAuthIV, pt80);
}

export interface SPCArtifact {
  data: Uint8Array;
  tllv: Uint8Array;
  materials: {
    spck: Uint8Array;
    dataIV: Uint8Array;
    antiReplaySeed: Uint8Array;
    r2: Uint8Array;
    dask: Uint8Array;
    sk: Uint8Array;
    hu: Uint8Array;
    r1: Uint8Array;
    r1Integrity: Uint8Array;
    assetID: string;
  };
}

function randomTag(rand: RandomSource, used: Set<string>): bigint {
  for (;;) {
    const b = rand(8);
    const t = u64be(b);
    if (t !== 0n && !semanticSet.has(String(t)) && !used.has(String(t))) {
      used.add(String(t));
      return t;
    }
  }
}

export function buildTLLVStream(
  keyURI: string,
  adamID: bigint,
  rand: RandomSource,
  r2: Uint8Array,
  skr1: Uint8Array,
  r1Integrity: Uint8Array,
  certSHA1: Uint8Array,
  nowSec = Math.floor(Date.now() / 1000),
  tllvOptions?: SpcTllvOptions,
): { stream: Uint8Array; antiReplaySeed: Uint8Array } {
  const used = new Set(Object.values(Tag).map(String));
  // Five realistic padding decoys before ReturnRequest; these exact tags are echoed in ReturnRequest.
  const decoys: bigint[] = [];
  const gapBlocks: Uint8Array[] = [];
  for (let i = 0; i < 5; i++) {
    const tag = randomTag(rand, used);
    decoys.push(tag);
    gapBlocks.push(packTLLV(tag, rand(16), rand, 32));
  }
  const antiReplay = rand(16);
  const movieBytes = rand(8);
  if (movieBytes.every((b) => b === 0)) movieBytes[7] = 1;
  const movieID = u64be(movieBytes);
  const extBody = buildExtDeviceAuthBody(certSHA1, rand);
  const extAuthBlock = concat(Uint8Array.from([0,0,0,2,0,0,0,0x50]), extBody);
  const rrValParts = [constReturnRequestFixed(), ...decoys.map(u64b)];
  const mediaPlayback = new Uint8Array(16);
  putU32be(mediaPlayback, 0, nowSec >>> 0);
  putU32be(mediaPlayback, 4, 0xF4DEE5A2);
  putU64be(mediaPlayback, 8, movieID);
  const offlineSync = concat(u32b(0), rand(36));

  const secLevelBuf = constSecurityLevelReport();
  if (tllvOptions?.securityLevel !== undefined) {
    putU64be(secLevelBuf, 8, tllvOptions.securityLevel);
  }
  if (tllvOptions?.securityLevelKdl !== undefined) {
    putU32be(secLevelBuf, 16, tllvOptions.securityLevelKdl >>> 0);
  }
  const protoUsed = u32b(tllvOptions?.protocolVersionUsed ?? 1);
  const protoSupported =
    tllvOptions?.protocolVersionsSupported && tllvOptions.protocolVersionsSupported.length > 0
      ? concat(...tllvOptions.protocolVersionsSupported.map(u32b))
      : u32b(1);
  const streamingInd =
    tllvOptions?.streamingIndicator !== undefined ? u64b(tllvOptions.streamingIndicator) : rand(8);
  const clientCaps =
    tllvOptions?.capabilities !== undefined || tllvOptions?.capabilitiesHigh !== undefined
      ? concat(u64b(tllvOptions.capabilitiesHigh ?? 0n), u64b(tllvOptions.capabilities ?? 0x5fn))
      : constClientCapabilities();
  const devInfo =
    tllvOptions?.deviceType !== undefined
      ? concat(
          u64b(tllvOptions.deviceType),
          u32b(tllvOptions.deviceOsVersion ?? 0),
          u32b(tllvOptions.deviceClass ?? 1),
        )
      : constDeviceInfo();

  const extDeviceAuthValue = tllvOptions?.extDeviceAuth ?? extAuthBlock;
  const values = new Map<bigint, Uint8Array>([
    [Tag.SecurityLevelReport, secLevelBuf],
    [Tag.AntiReplaySeed, antiReplay],
    [Tag.AssetID, utf8(keyURI)],
    [Tag.TransactionID, rand(8)],
    [Tag.ProtocolVersionUsed, protoUsed],
    [Tag.ProtocolVersionsSupported, protoSupported],
    [Tag.ExtClientVersion, constExtClientVersion()],
    [Tag.ExtDeviceAuthBlock, extDeviceAuthValue],
    [Tag.ReturnRequest, concat(...rrValParts)],
    [Tag.StreamingIndicator, streamingInd],
    [Tag.ExtBuildCapability, constExtBuildCapability()],
    [Tag.MediaPlaybackState, mediaPlayback],
    [Tag.ExtSessionNonce, rand(8)],
    [Tag.OfflineSync, offlineSync],
    [Tag.ClientCapabilities, clientCaps],
    [Tag.DeviceInfo, devInfo],
    [Tag.SessionKeyR1Integrity, r1Integrity],
    [Tag.SessionKeyR1, skr1],
    [Tag.R2, r2],
  ]);
  const insertions = new Map<bigint, Uint8Array[]>();
  const insertAfter = (anchor: bigint, tag: bigint, value: Uint8Array) => {
    const list = insertions.get(anchor) ?? [];
    list.push(packTLLV(tag, value, rand));
    insertions.set(anchor, list);
  };
  if (tllvOptions?.supportedKeyFormats && tllvOptions.supportedKeyFormats.length > 0) {
    const formats = tllvOptions.supportedKeyFormats;
    insertAfter(
      Tag.SecurityLevelReport,
      Tag.SupportedKeyFormats,
      concat(
        u32b(1),
        u32b(0),
        u32b(formats.length),
        ...formats.map(u64b),
      ),
    );
  }
  if (tllvOptions?.windowsExtContext) {
    if (tllvOptions.windowsExtContext.length === 0) throw new Error("windows_ext_context must not be empty");
    insertAfter(Tag.OfflineSync, Tag.WindowsExtContext, tllvOptions.windowsExtContext);
  }
  if (tllvOptions?.deviceIdentity) {
    if (tllvOptions.deviceIdentity.length === 0) throw new Error("device_identity must not be empty");
    insertAfter(Tag.DeviceInfo, Tag.DeviceIdentity, tllvOptions.deviceIdentity);
  }
  if (tllvOptions?.kextDenyListVersion !== undefined) {
    insertAfter(Tag.DeviceInfo, Tag.KextDenyList, u32b(tllvOptions.kextDenyListVersion));
  }
  if (tllvOptions?.windowsExtFlags !== undefined) {
    insertAfter(Tag.DeviceInfo, Tag.WindowsExtFlags, u32b(tllvOptions.windowsExtFlags));
  }
  if (tllvOptions?.macosPlatformExt) {
    if (tllvOptions.macosPlatformExt.length !== 8) throw new Error("macos_platform_ext must be 8 bytes");
    insertAfter(Tag.DeviceInfo, Tag.MacosPlatformExt, tllvOptions.macosPlatformExt);
  }
  if (tllvOptions?.appleSiliconAttestation) {
    if (tllvOptions.appleSiliconAttestation.length === 0) {
      throw new Error("apple_silicon_attestation must not be empty");
    }
    insertAfter(Tag.DeviceInfo, Tag.AppleSiliconAttestation, tllvOptions.appleSiliconAttestation);
  }
  if (tllvOptions?.appleSiliconChipId) {
    if (tllvOptions.appleSiliconChipId.length !== 28) {
      throw new Error("apple_silicon_chip_id must be 28 bytes");
    }
    insertAfter(Tag.DeviceInfo, Tag.AppleSiliconChipId, tllvOptions.appleSiliconChipId);
  }
  if (tllvOptions?.r2V3) {
    if (tllvOptions.r2V3.length < 1 || tllvOptions.r2V3.length > 64) {
      throw new Error("r2_v3 length must be between 1 and 64 bytes");
    }
    insertAfter(Tag.R2, Tag.R2V3, tllvOptions.r2V3);
  }
  if (tllvOptions?.skR1V3) {
    if (tllvOptions.skR1V3.length < 1 || tllvOptions.skR1V3.length > 256) {
      throw new Error("sk_r1_v3 length must be between 1 and 256 bytes");
    }
    insertAfter(Tag.R2, Tag.SessionKeyR1V3, tllvOptions.skR1V3);
  }
  const out: Uint8Array[] = [];
  baseSemanticTags.forEach((tag, idx) => {
    if (idx === 8) out.push(...gapBlocks);
    out.push(packTLLV(tag, values.get(tag)!, rand));
    const ins = insertions.get(tag);
    if (ins) out.push(...ins);
  });
  const stream = concat(...out);
  if (stream.length % 16) throw new Error("internal TLLV alignment error");
  return { stream, antiReplaySeed: antiReplay };
}
