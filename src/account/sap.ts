// Pure-TS port of amcore-hiro-go/account/sap.go (FairPlay SAP handshake & X-Apple-ActionSignature).
import { hmacSha1, sha1 } from "../crypto/index.js";
import type { HttpClient } from "../net/http.js";
import { parseCertRsaPublicKeyAndSerial } from "../net/x509.js";
import { plistEncode, type PlistDict } from "../util/plist.js";
import { concat, putU32be, toB64, u32be, utf8 } from "../util/bytes.js";
import { cryptoRandom as randomBytes } from "../util/rng.js";
import {
  sapAESInvSBox,
  sapAESSBox,
  sapDecoderConstants,
  sapInitialKeyStream,
  sapKeyMaterialMask,
  sapKeyStreamCoeffs,
  sapMacDivisors,
  sapMacOffsets,
  sapMacPairs,
  sapMacRawSources,
  sapMacRcon,
  sapMacRows,
  sapMacWidths,
  sapPairOutputs,
  sapPairPermutation,
  sapPairSources,
  sapPayloadPadding,
  sapProfilePattern,
} from "./auth-tables.generated.js";
import {
  aesBlockDecrypt,
  aesBlockEncrypt,
  aesMultiply,
  applyLinear,
  decodePlistOrJSON,
  expandAES128Key,
  extractBytesField,
} from "./provisioning.js";

const SAP_INITIAL_PACKET_LEN = 354;
const SAP_REPLY_LEN = 1428;
const SAP_MATERIAL_LEN = 1248;
const SAP_TICKET_OFFSET = 1269;
const SAP_PROFILE_CERT_LEN = 256;
const SAP_MIN_BLOB = 448;
const SAP_MAX_BLOB = 464;

/** Best-effort registration probe sent by Android clients before SAP cert fetch (Hiro 9bc4b00). */
export const XP_REGISTER_URL = "https://xp.apple.com/register";
export const XP_REGISTER_TIMEOUT_MS = 3_000;

export interface SAPEntropy {
  initial: Uint8Array; // 104B
  profile: Uint8Array; // 33B
  certificate: Uint8Array; // 16B non-zero
}

function randomSAPEntropy(): SAPEntropy {
  const initial = randomBytes(104);
  const profile = randomBytes(33);
  const certificate = randomBytes(16);
  for (let i = 0; i < certificate.length; i++) {
    while (certificate[i] === 0) {
      certificate[i] = randomBytes(1)[0]!;
    }
  }
  return { initial, profile, certificate };
}

export interface SAPCertificateParams {
  modulus: Uint8Array; // 256B
  identifier: Uint8Array; // 8B
}

export function parseSAPCertificate(data: Uint8Array): SAPCertificateParams {
  if (data.length < 6 || data[0] !== 1) {
    throw new Error("auth: unsupported SAP certificate container");
  }
  const count = data[1]!;
  if (count === 0 || count > 8) {
    throw new Error("auth: unsupported SAP certificate count");
  }
  let off = 2;
  let leafDER: Uint8Array | null = null;
  for (let i = 0; i < count; i++) {
    if (data.length - off < 4) throw new Error("auth: truncated SAP certificate length");
    const n = u32be(data, off);
    off += 4;
    if (n === 0 || n > data.length - off) throw new Error("auth: truncated SAP certificate data");
    leafDER = data.subarray(off, off + n);
    off += n;
  }
  if (!leafDER) throw new Error("auth: empty SAP certificate container");

  const { modulus: modRaw, exponent, serial } = parseCertRsaPublicKeyAndSerial(leafDER);
  if (exponent !== 65537 || modRaw.length !== 256 || (modRaw[0]! & 0x80) === 0) {
    throw new Error("auth: SAP certificate must be RSA-2048 with e=65537");
  }
  const modulus = new Uint8Array(256);
  modulus.set(modRaw, 256 - modRaw.length);

  const identifier = new Uint8Array(8);
  if (serial.length >= 8) {
    identifier.set(serial.subarray(0, 8), 0);
  } else {
    identifier.set(serial, 8 - serial.length);
  }
  return { modulus, identifier };
}

function mgf1SHA1(seed: Uint8Array, length: number): Uint8Array {
  const out = new Uint8Array(length);
  const cnt = new Uint8Array(4);
  let off = 0;
  for (let c = 0; off < length; c++) {
    putU32be(cnt, 0, c);
    const digest = sha1(concat(seed, cnt));
    const take = Math.min(digest.length, length - off);
    out.set(digest.subarray(0, take), off);
    off += take;
  }
  return out;
}

function encodeInitialOAEP(msg: Uint8Array, seed: Uint8Array): Uint8Array {
  if (msg.length > 214 || seed.length !== 20) {
    throw new Error("auth: OAEP expects msg<=214B and seed=20B");
  }
  const labelHash = sha1(new Uint8Array(0));
  const db = new Uint8Array(235);
  db.set(labelHash, 0);
  db[db.length - msg.length - 1] = 1;
  db.set(msg, db.length - msg.length);

  const dbMask = mgf1SHA1(seed, db.length);
  for (let i = 0; i < db.length; i++) db[i] = db[i]! ^ dbMask[i]!;

  const seedMask = mgf1SHA1(db, 20);
  const out = new Uint8Array(256);
  for (let i = 0; i < 20; i++) out[1 + i] = seed[i]! ^ seedMask[i]!;
  out.set(db, 21);
  return out;
}

function bytesToBigInt(b: Uint8Array): bigint {
  let acc = 0n;
  for (let i = 0; i < b.length; i++) acc = (acc << 8n) | BigInt(b[i]!);
  return acc;
}

function bigIntToFixedBytes(v: bigint, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let cur = v;
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let res = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) !== 0n) res = (res * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return res;
}

function rsaPublicRaw(block: Uint8Array, modulus: Uint8Array): Uint8Array {
  const m = bytesToBigInt(block);
  const n = bytesToBigInt(modulus);
  if (m >= n) throw new Error("auth: RSA input >= modulus");
  const c = modPow(m, 65537n, n);
  return bigIntToFixedBytes(c, modulus.length);
}

function encryptInitialPayload(
  loaderKey: Uint8Array,
  payloadNonce: Uint8Array,
  padding: Uint8Array,
  transportKey: Uint8Array,
  iv: Uint8Array,
  deviceType: number,
): Uint8Array {
  const pt = new Uint8Array(48);
  pt[0] = 2;
  putU32be(pt, 1, deviceType);
  pt.set(loaderKey, 5);
  pt.set(payloadNonce, 21);
  pt.set(padding, 37);

  let prev: Uint8Array = iv.slice();
  const ct = new Uint8Array(48);
  for (let off = 0; off < 48; off += 16) {
    const blk = new Uint8Array(16);
    for (let i = 0; i < 16; i++) blk[i] = pt[off + i]! ^ prev[i]!;
    prev = aesBlockEncrypt(transportKey, blk);
    ct.set(prev, off);
  }
  return ct;
}

function assembleInitialRequest(
  keyID: Uint8Array,
  rsaBlock: Uint8Array,
  iv: Uint8Array,
  encrypted: Uint8Array,
  authKey: Uint8Array,
): Uint8Array {
  const pkt = new Uint8Array(SAP_INITIAL_PACKET_LEN);
  pkt[0] = 1;
  pkt[1] = 8;
  pkt.set(keyID, 2);
  pkt.set(rsaBlock, 10);
  pkt.set(iv, 266);
  pkt[285] = 48;
  pkt.set(encrypted, 286);
  const mac = hmacSha1(authKey, encrypted);
  pkt.set(mac, 334);
  return pkt;
}

interface KeyStreamState {
  first: number;
  second: number;
  third: number;
  fourth: number;
}

function decodeKeyStreamByte(st: KeyStreamState, val: number): [number, KeyStreamState] {
  const { first: a, second: b, third: c, fourth: d } = st;
  const mixed = (a + Math.imul(val, sapKeyStreamCoeffs[0]!) + sapKeyStreamCoeffs[1]!) >>> 0;
  const reduced = (mixed ^ (mixed % 257)) >>> 0;
  const combined = (reduced + b - c) >>> 0;
  const fb = ((combined ^ d) + sapKeyStreamCoeffs[2]!) >>> 0;
  const first = ((b + fb + c - ((d ^ fb) >>> 0)) ^ sapKeyStreamCoeffs[3]!) >>> 0;
  const out = (val ^ (a & 0xff)) & 0xff;
  return [
    out,
    {
      first,
      second: (((b + fb) >>> 0) ^ first) >>> 0,
      third: (((c ^ fb) >>> 0) - first) >>> 0,
      fourth: (((d ^ fb) >>> 0) - first) >>> 0,
    },
  ];
}

function decodeSAPKeyMaterial(
  data: Uint8Array,
  loaderKey: Uint8Array,
  iv: Uint8Array,
  inputMask: Uint8Array,
  outputMask: Uint8Array,
): Uint8Array {
  if (data.length !== SAP_MATERIAL_LEN) {
    throw new Error(`auth: expected ${SAP_MATERIAL_LEN}B SAP key material, got ${data.length}`);
  }
  const initSt: KeyStreamState = {
    first: sapInitialKeyStream[0]!,
    second: sapInitialKeyStream[1]!,
    third: sapInitialKeyStream[2]!,
    fourth: sapInitialKeyStream[3]!,
  };
  let st = initSt;
  const staged = new Uint8Array(SAP_MATERIAL_LEN);
  for (let i = 0; i < SAP_MATERIAL_LEN; i++) {
    const unmasked = data[i]! ^ sapKeyMaterialMask[i % sapKeyMaterialMask.length]!;
    const [out, next] = decodeKeyStreamByte(st, unmasked);
    staged[i] = out;
    st = next;
  }

  st = initSt;
  let prev: Uint8Array = iv.slice();
  const out = new Uint8Array(SAP_MATERIAL_LEN);
  for (let off = 0; off < SAP_MATERIAL_LEN; off += 16) {
    const ct = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      const dec = (staged[off + i]! ^ (st.first & 0xff)) & 0xff;
      [, st] = decodeKeyStreamByte(st, dec);
      ct[i] = dec ^ inputMask[i]!;
    }
    const pt = aesBlockDecrypt(loaderKey, ct);
    for (let i = 0; i < 16; i++) {
      out[off + i] = pt[i]! ^ prev[i]! ^ outputMask[i]!;
    }
    prev = ct;
  }
  return out;
}

interface SAPMaterialFields {
  small: Uint8Array[]; // 3 x 16B
  large: Uint8Array[]; // 2 x 576B
  final: Uint8Array; // 16B
}

function parseSAPMaterialFields(material: Uint8Array, posMask: Uint8Array): SAPMaterialFields {
  let off = 0;
  const readByte = (): number => {
    const v = material[off]! ^ posMask[off % 16]!;
    off++;
    return v;
  };
  const readField = (want: number): Uint8Array => {
    if (off + 4 > material.length) throw new Error("auth: truncated SAP material field");
    let n = 0;
    for (let i = 0; i < 4; i++) n = ((n << 8) | readByte()) >>> 0;
    if (n !== want || off + want > material.length) {
      throw new Error(`auth: unexpected SAP material field length ${n} (want ${want})`);
    }
    const buf = new Uint8Array(want);
    for (let i = 0; i < want; i++) buf[i] = readByte();
    return buf;
  };
  const small = [readField(16), readField(16), readField(16)];
  const large = [readField(576), readField(576)];
  const final = readField(16);
  while (off < material.length) {
    if (readByte() !== 0) throw new Error("auth: SAP material tail is not zero padded");
  }
  return { small, large, final };
}

function sapMixColumns16(block: Uint8Array): Uint8Array {
  const out = new Uint8Array(16);
  for (let base = 0; base < 16; base += 4) {
    for (let row = 0; row < 4; row++) {
      out[base + row] =
        aesMultiply(block[base + row]!, 2) ^
        aesMultiply(block[base + ((row + 1) % 4)]!, 3) ^
        block[base + ((row + 2) % 4)]! ^
        block[base + ((row + 3) % 4)]!;
    }
  }
  return out;
}

function recoverSAPMacKey(field: Uint8Array): Uint8Array {
  if (field.length !== 576) throw new Error("auth: expected 576B SAP MAC field");

  const prog: number[][] = Array.from({ length: 16 }, () => new Array<number>(11).fill(0));
  for (let idx = 0; idx < 44; idx++) {
    const src = idx >= 32 ? 192 + idx - 32 : 224 + idx;
    const val = field[src]! ^ field[48 + (idx % 16)]!;
    const divBase = Math.floor(idx / 16) * 4;
    for (let digit = 0; digit < 4; digit++) {
      const div = sapMacDivisors[divBase + digit]!;
      prog[4 * (idx % 4) + digit]![Math.floor(idx / 4)] = sapMacWidths[(val % div) & 3]!;
    }
  }
  const seed = (field[193]! ^ field[49]!) & 15;
  for (let col = 0; col < 11; col++) {
    let cost = 0;
    for (let row = 0; row < 16; row++) cost += prog[row]![col]!;
    let row = seed;
    while (cost > 32) {
      cost -= prog[row]![col]! - 1;
      prog[row]![col] = 1;
      row = (row + 5) & 15;
    }
  }

  const pairMasks = sapDecoderConstants.subarray(596, 596 + 2304);
  const pool = new Uint8Array(576);
  for (let stage = 0; stage < 9; stage++) {
    let cursor = 0;
    for (let row = 0; row < 16; row++) {
      const width = prog[row]![stage + 1]!;
      let val = 0x66;
      for (let b = 0; b < width; b++) {
        val ^= field[sapPairSources[stage]! + cursor + b]!;
        val ^= pairMasks[256 * stage + 16 * row + ((cursor + b) & 15)]!;
      }
      pool[sapPairOutputs[stage]! + 2 * sapPairPermutation[row]! + 1] = val & 0xff;
      cursor += width;
    }
  }

  const wordBias = sapDecoderConstants.subarray(48, 52);
  const words = new Uint8Array(144);
  for (let r = 0; r < 9; r++) {
    for (let w = 0; w < 4; w++) {
      const srcBase = sapMacRawSources[r * 4 + w]!;
      for (let b = 0; b < 4; b++) {
        words[16 * r + 4 * w + b] =
          field[srcBase + b]! ^ field[208 + 4 * ((r + w) % 4) + b]! ^ wordBias[b]!;
      }
    }
  }

  const observed: Uint8Array[] = Array.from({ length: 8 }, () => new Uint8Array(4));
  let cursor = 52;
  for (let r = 0; r < 8; r++) {
    const wordCols: Uint8Array[] = [];
    for (let i = 0; i < 4; i++) {
      wordCols.push(sapDecoderConstants.subarray(cursor, cursor + 8));
      cursor += 8;
    }
    const pairCols: Uint8Array[] = [];
    for (let i = 0; i < 4; i++) {
      pairCols.push(sapDecoderConstants.subarray(cursor, cursor + 8));
      cursor += 8;
    }
    const constant = sapDecoderConstants.subarray(cursor, cursor + 4);
    cursor += 4;

    const trans = new Uint8Array(16);
    for (let b = 0; b < 4; b++) {
      trans[b] = applyLinear(wordCols[b]!, words[16 * (8 - r) + 4 + b]!);
    }
    const mixed = sapMixColumns16(trans);
    for (let b = 0; b < 4; b++) observed[r]![b] = mixed[b]! ^ constant[b]!;
    for (let j = 0; j < 4; j++) {
      const addr = sapMacOffsets[r]! + 2 * sapMacPairs[j]!;
      const total = (pool[addr]! + pool[addr + 1]!) & 0xff;
      observed[r]![sapMacRows[j]!] = observed[r]![sapMacRows[j]!]! ^ applyLinear(pairCols[j]!, total);
    }
  }

  const second: Uint8Array[] = Array.from({ length: 10 }, () => new Uint8Array(4));
  for (let i = 0; i < 8; i++) second[9 - i] = observed[i]!;
  const first: Uint8Array[] = Array.from({ length: 10 }, () => new Uint8Array(4));
  for (let r = 3; r < 10; r++) {
    for (let b = 0; b < 4; b++) first[r]![b] = second[r]![b]! ^ second[r - 1]![b]!;
  }
  const lastWord = (r: number): Uint8Array => {
    const diff = new Uint8Array(4);
    for (let b = 0; b < 4; b++) diff[b] = first[r + 1]![b]! ^ first[r]![b]!;
    return Uint8Array.from([
      sapAESInvSBox[diff[3]!]!,
      sapAESInvSBox[diff[0]! ^ sapMacRcon[r + 1]!]!,
      sapAESInvSBox[diff[1]!]!,
      sapAESInvSBox[diff[2]!]!,
    ]);
  };
  const last3 = lastWord(3);
  const last4 = lastWord(4);
  let cur = new Uint8Array(16);
  for (let b = 0; b < 4; b++) {
    cur[b] = first[4]![b]!;
    cur[4 + b] = second[4]![b]!;
    cur[8 + b] = last4[b]! ^ last3[b]!;
    cur[12 + b] = last4[b]!;
  }
  for (let r = 4; r >= 1; r--) {
    const prev = new Uint8Array(16);
    for (let b = 4; b < 16; b++) prev[b] = cur[b]! ^ cur[b - 4]!;
    const trans = [
      sapAESSBox[prev[13]!]! ^ sapMacRcon[r]!,
      sapAESSBox[prev[14]!]!,
      sapAESSBox[prev[15]!]!,
      sapAESSBox[prev[12]!]!,
    ];
    for (let b = 0; b < 4; b++) prev[b] = cur[b]! ^ trans[b]!;
    cur = prev;
  }
  const sched = expandAES128Key(cur);
  for (let i = 0; i < 8; i++) {
    for (let b = 0; b < 4; b++) {
      if (observed[i]![b] !== sched[9 - i]![4 + b]) {
        throw new Error("auth: SAP material does not form valid AES-128 key schedule");
      }
    }
  }
  return cur;
}

function makeSAPSessionBlob(
  cert256: Uint8Array,
  profileInfo: Uint8Array,
  profileKey: Uint8Array,
  serverTicket: Uint8Array,
  deviceType: number,
): Uint8Array {
  if (
    cert256.length !== SAP_PROFILE_CERT_LEN ||
    profileInfo.length < 16 ||
    profileInfo.length > 32 ||
    profileKey.length !== 16 ||
    serverTicket.length !== 159
  ) {
    throw new Error("auth: invalid SAP session blob inputs");
  }
  const size = (432 + profileInfo.length + 15) & ~15;
  const out = new Uint8Array(size);
  let cur = 0;
  const putU32 = (v: number) => {
    putU32be(out, cur, v);
    cur += 4;
  };
  const putBytes = (b: Uint8Array) => {
    out.set(b, cur);
    cur += b.length;
  };
  out[cur++] = 3;
  putU32(deviceType);
  putU32(cert256.length);
  putBytes(cert256);
  putU32(profileInfo.length);
  putBytes(aesBlockEncrypt(profileKey, profileInfo.subarray(0, 16)));
  putBytes(profileInfo.subarray(16));
  putU32(serverTicket.length);
  putBytes(serverTicket);
  return out;
}

export function signSAPRequest(
  sessionKey: Uint8Array,
  nonce: Uint8Array,
  sessionBlob: Uint8Array,
  body: Uint8Array,
): Uint8Array {
  if (sessionKey.length !== 16 || nonce.length !== 16) {
    throw new Error("auth: SAP session key and nonce must be 16 bytes");
  }
  if (sessionBlob.length !== SAP_MIN_BLOB && sessionBlob.length !== SAP_MAX_BLOB) {
    throw new Error("auth: unsupported SAP session blob length");
  }
  if (body.length > 1 << 20) {
    throw new Error("auth: SAP request body too large");
  }
  const msg = new Uint8Array(32);
  msg.set(sha1(concat(sessionBlob, body)), 0);

  let prev: Uint8Array = nonce.slice();
  for (let off = 0; off < 32; off += 16) {
    const blk = new Uint8Array(16);
    for (let i = 0; i < 16; i++) blk[i] = prev[i]! ^ msg[off + i]!;
    prev = aesBlockDecrypt(sessionKey, blk);
  }
  const out = new Uint8Array(1 + 16 + 16 + 4 + sessionBlob.length);
  out[0] = 2;
  out.set(nonce, 1);
  out.set(prev, 17);
  putU32be(out, 33, sessionBlob.length);
  out.set(sessionBlob, 37);
  return out;
}

export class SAPSession {
  private readonly deviceType: number;
  private readonly loader: Uint8Array;
  private readonly setupNonce: Uint8Array;
  private readonly profile: Uint8Array;
  private readonly certificate: Uint8Array;
  private readonly reqPacket: Uint8Array;
  private macKey?: Uint8Array;
  private blob?: Uint8Array;

  constructor(certContainer: Uint8Array, entropy?: SAPEntropy, deviceType = 66) {
    this.deviceType = deviceType || 66;
    const ent = entropy ?? randomSAPEntropy();
    if (ent.initial.length !== 104 || ent.profile.length !== 33) {
      throw new Error("auth: invalid SAP entropy lengths");
    }
    const params = parseSAPCertificate(certContainer);
    this.loader = ent.initial.slice(56, 72);
    this.setupNonce = ent.initial.slice(72, 88);
    const profLen = 16 + (ent.profile[32]! % 17);
    this.profile = ent.profile.slice(0, profLen);
    this.certificate = new Uint8Array(SAP_PROFILE_CERT_LEN);
    for (let i = 0; i < SAP_PROFILE_CERT_LEN; i++) {
      this.certificate[i] = sapProfilePattern[i % sapProfilePattern.length]!;
    }

    const oaep = encodeInitialOAEP(ent.initial.subarray(0, 36), ent.initial.subarray(36, 56));
    const rsaBlk = rsaPublicRaw(oaep, params.modulus);
    const ct = encryptInitialPayload(
      this.loader,
      this.setupNonce,
      sapPayloadPadding,
      ent.initial.subarray(0, 16),
      ent.initial.subarray(88, 104),
      this.deviceType,
    );
    this.reqPacket = assembleInitialRequest(
      params.identifier,
      rsaBlk,
      ent.initial.subarray(88, 104),
      ct,
      ent.initial.subarray(16, 36),
    );
  }

  request(): Uint8Array {
    return this.reqPacket.slice();
  }

  ready(): boolean {
    return Boolean(this.blob && this.blob.length > 0);
  }

  finish(reply: Uint8Array): void {
    if (this.ready()) throw new Error("auth: SAP session already established");
    if (
      reply.length !== SAP_REPLY_LEN ||
      reply[0] !== 2 ||
      reply[17] !== 0 ||
      reply[18] !== 0 ||
      reply[19] !== 4 ||
      reply[20] !== 0xe0
    ) {
      throw new Error("auth: unsupported SAP setup reply framing");
    }
    const logical = decodeSAPKeyMaterial(
      reply.subarray(21, 21 + SAP_MATERIAL_LEN),
      this.loader,
      reply.subarray(1, 17),
      sapDecoderConstants.subarray(0, 16),
      sapDecoderConstants.subarray(16, 32),
    );
    const fields = parseSAPMaterialFields(logical, sapDecoderConstants.subarray(32, 48));
    let diff = 0;
    for (let i = 0; i < 16; i++) diff |= fields.final[i]! ^ this.setupNonce[i]!;
    if (diff !== 0) throw new Error("auth: SAP reply does not match setup nonce");

    const macKey = recoverSAPMacKey(fields.large[1]!);
    const blob = makeSAPSessionBlob(
      this.certificate,
      this.profile,
      fields.small[2]!,
      reply.subarray(SAP_TICKET_OFFSET),
      this.deviceType,
    );
    this.macKey = macKey;
    this.blob = blob;
  }

  signWithNonce(body: Uint8Array, nonce: Uint8Array): Uint8Array {
    if (!this.macKey || !this.blob) throw new Error("auth: SAP session not established");
    return signSAPRequest(this.macKey, nonce, this.blob, body);
  }

  sign(body: Uint8Array): Uint8Array {
    return this.signWithNonce(body, randomBytes(16));
  }

  base64Sign(body: Uint8Array): string {
    return toB64(this.sign(body));
  }
}

export async function openSAPSession(
  http: HttpClient,
  bag: PlistDict,
  commonHeaders: Record<string, string>,
  signal?: AbortSignal,
): Promise<SAPSession> {
  const certURL = typeof bag["sign-sap-setup-cert"] === "string" ? bag["sign-sap-setup-cert"] : "";
  const setupURL = typeof bag["sign-sap-setup"] === "string" ? bag["sign-sap-setup"] : "";
  if (!certURL || !setupURL) throw new Error("auth: bag missing SAP setup endpoints");

  const probeController = new AbortController();
  const onParentAbort = () => probeController.abort(signal?.reason);
  if (signal?.aborted) {
    probeController.abort(signal.reason);
  } else if (signal) {
    signal.addEventListener("abort", onParentAbort, { once: true });
  }
  const probeTimer = setTimeout(
    () => probeController.abort(new Error("xp register probe timeout")),
    XP_REGISTER_TIMEOUT_MS,
  );
  try {
    await http.do({
      method: "GET",
      url: XP_REGISTER_URL,
      headers: { "User-Agent": commonHeaders["User-Agent"] ?? "" },
      signal: probeController.signal,
    });
  } catch {
    // best-effort Android registration probe
  } finally {
    clearTimeout(probeTimer);
    signal?.removeEventListener("abort", onParentAbort);
  }

  const certResp = await http.do({ method: "GET", url: certURL, headers: commonHeaders, signal });
  if (certResp.status !== 200) throw new Error(`auth: SAP cert HTTP ${certResp.status}`);
  const certDoc = decodePlistOrJSON(certResp.body);
  const certRaw = extractBytesField(certDoc, "sign-sap-setup-cert");

  const sess = new SAPSession(certRaw, undefined, 66);
  const setupBody = utf8(plistEncode({ "sign-sap-setup-buffer": sess.request() }));
  const setupResp = await http.do({
    method: "POST",
    url: setupURL,
    headers: { ...commonHeaders, "Content-Type": "application/x-apple-plist" },
    body: setupBody,
    signal,
  });
  if (setupResp.status !== 200) throw new Error(`auth: SAP setup HTTP ${setupResp.status}`);
  const setupDoc = decodePlistOrJSON(setupResp.body);
  const reply = extractBytesField(setupDoc, "sign-sap-setup-buffer");
  sess.finish(reply);
  return sess;
}
