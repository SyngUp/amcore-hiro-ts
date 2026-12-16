// Pure-TS port of Hiro@e3e24da hiro/kbsync.py (164-byte 00040004 kbsync packets).
import { aesCbcDecrypt, aesCbcEncrypt, aesEcbEncrypt, hmacSha1, md5 } from "../crypto/index.js";
import { concat, equal, fromHex, putU32be, putU64be, u32be } from "../util/bytes.js";
import { cryptoRandom, type RandomSource } from "../util/rng.js";
import { prehashByteKernel } from "./kbsync-kernel.generated.js";

export const KBSYNC_HEADER = fromHex("00040004");
export const KBSYNC_LENGTH = 164;
export const CONTEXT_LENGTH = 12;
export const INNER_LENGTH = 128;
export const MAC_LENGTH = 20;
export const VALID_HARDWARE_LENGTHS = [6, 18, 20] as const;

export const FIXED_RECORD_MAGIC = 0x92da105c;
export const POSTHASH_INPUT_MASK = fromHex("0e14635dc426fcd760c73a14dec416dc");
export const POSTHASH_KEY = fromHex("9ea3849961020c95fd51e296fe1b720c");
export const PACKET_IV = fromHex("934db640fb2035a135f98dd6bbdfb2ab");
export const MAC_KEY_MASK = fromHex("02c140a39eafbd1a711dc4a77e3d645d");

export const PREHASH_TEMPLATE = fromHex(
  "187c22473292a756c0e8e8d496366ede6d0a4188f6a0e461ec3e036613a89186" +
  "73bf9fbd38a9868cba425b4cf23ec9e96075f8057dbcbaff40344b4832e11189" +
  "adad5d152e4d46bee04eed5d2f0af5c5cf03725909cc7cd7535b2848f2ca282a" +
  "dd0054334157a9db24bddef35ae154e426f4b6665ccf287611729cc5e5e0339c" +
  "e5be6067ecea4c0dd64a87bc0a94d36aa995d3b80c4629c789059274ec227fce" +
  "20187dc5d0ea920c55d4f1c40afb3fcc836acee0a7b97be6b3df727c2c39c225" +
  "97dbb490e165a89076d7e22d451d711d925c4697ec24f22f6da9448ac44c0b94" +
  "33def61859cb6b15e0f846f43cd77185795d434c744ef8bf82c9c71bfa8f81",
);
export const PREHASH_TABLE = fromHex(
  "20dda3b8b9f8dc2aaba417db86a8b73163cfd3cffc43a8559938dda047ce3d31" +
  "3c7553871d2f08c2404988a0883a61a36bb329abc16bfe68599e332899779ebf",
);
export const PREHASH_PAD = fromHex(
  "dd25bc389d4f3e1ed4bcc4011c866691b61019b9725faf95df307ec21e3e3584" +
  "3d1d5603c30da989d1359141b1cc6dbd24137e36531a8bbe321b20e1aca2c04c",
);
export const K_SCRAMBLE = fromHex("3d3539393d3539393d5559595d5559595d5559595d5559595d757979");

const MIX319_ADD_END = ((-0x41) * 0xa7) & 0xff;

function rol8(value: number, shift: number): number {
  const v = value & 0xff;
  const s = shift & 7;
  return ((v << s) | (v >>> ((8 - s) & 7))) & 0xff;
}

function asBytes(v: Uint8Array | ArrayBufferView, label: string): Uint8Array {
  if (!ArrayBuffer.isView(v)) throw new TypeError(`${label} must be bytes-like`);
  return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
}

export function sampleNonzero(length: number, rand: RandomSource = cryptoRandom): Uint8Array {
  if (length < 0) throw new Error("length must be non-negative");
  const out = new Uint8Array(length);
  let n = 0;
  while (n < length) {
    const chunk = rand(Math.max(length - n + 8, 16));
    for (let i = 0; i < chunk.length && n < length; i++) {
      if (chunk[i] !== 0) out[n++] = chunk[i]!;
    }
  }
  return out;
}

export function hardwareFromGuid(guid: string): Uint8Array {
  if (typeof guid !== "string" || !guid.trim()) throw new Error("guid must be a non-empty string");
  const head = guid.trim().split(".")[0]!.trim();
  let raw: Uint8Array;
  try {
    raw = fromHex(head);
  } catch {
    throw new Error(`guid prefix is not valid hex: ${JSON.stringify(head)}`);
  }
  if (!(VALID_HARDWARE_LENGTHS as readonly number[]).includes(raw.length)) {
    throw new Error(`hardware length must be one of (6, 18, 20), got ${raw.length}B`);
  }
  return raw;
}

export function paddedInteger(value: number | bigint, randomBits: number | bigint): number {
  const v = BigInt(value);
  if (v < 0n) throw new Error("padded_integer value must be non-negative");
  const width = v === 0n ? 1 : v.toString(2).length;
  if (width > 27) throw new Error(`padded_integer value exceeds 27 bits: ${v.toString(16)}`);
  const r = BigInt.asUintN(32, BigInt(randomBits));
  return Number(((r << BigInt(width)) & 0x07ffffffn) | (BigInt(width) << 27n) | v & 0xffffffffn);
}

export function decodePaddedInteger(word: number): [number, number] {
  const w = word >>> 0;
  const width = (w >>> 27) & 0x1f;
  if (width === 0 || width > 27) {
    throw new Error(`invalid padded integer width ${width} in word ${w.toString(16)}`);
  }
  const mask = (1 << width) - 1;
  const value = w & mask;
  const randBits = (w & 0x07ffffff) >>> width;
  return [value, randBits];
}

function prehashMix319(inp: Uint8Array): Uint8Array {
  const n = inp.length;
  const st = new Uint8Array(319);
  for (let i = 0; i < 319; i++) st[i] = inp[i % n]!;
  const addEnd = MIX319_ADD_END;
  for (let i = 0; i < 1276; i++) {
    const a = st[i % 319]!;
    const b = st[((i - 13) >>> 0) % 319]!;
    const c = st[((i - 57) >>> 0) % 319]!;
    const d = st[((i - 155) >>> 0) % 319]!;
    st[i % 319] = ((a ^ rol8(b, 3)) + rol8(c, 5) + 0x67 - rol8(d, 7) + addEnd) & 0xff;
  }
  return st;
}

export function prepareKeyBody(
  hardware: Uint8Array | ArrayBufferView,
  context: Uint8Array | ArrayBufferView,
): Uint8Array {
  const hw = asBytes(hardware, "hardware");
  const ctx = asBytes(context, "context");
  if (!(VALID_HARDWARE_LENGTHS as readonly number[]).includes(hw.length)) {
    throw new Error(`hardware must be 6, 18, or 20 bytes, got ${hw.length}B`);
  }
  if (ctx.length !== CONTEXT_LENGTH) {
    throw new Error(`context must be ${CONTEXT_LENGTH} bytes, got ${ctx.length}`);
  }
  const body = new Uint8Array(PREHASH_TEMPLATE);
  const hlen = hw.length;
  for (let i = 0; i < hlen; i++) body[i] = body[i]! ^ hw[i]!;
  for (let i = 0; i < CONTEXT_LENGTH; i++) body[hlen + i] = body[hlen + i]! ^ ctx[i]!;
  for (let i = 0; i < hlen + 8; i++) body[i] = (body[i]! + K_SCRAMBLE[i]!) & 0xff;

  const st = prehashMix319(body.subarray(0, hlen + 20));
  const [st2, tab2, pad2, out] = prehashByteKernel(st, PREHASH_TABLE, PREHASH_PAD);
  const acc = Uint8Array.from(out);
  for (let i = 0; i < 64; i++) acc[i & 15] = acc[i & 15]! ^ pad2[i]!;
  for (let i = 0; i < 64; i++) acc[i & 15] = acc[i & 15]! ^ tab2[i]!;
  for (let i = 0; i < 319; i++) acc[i & 15] = acc[i & 15]! ^ st2[i]!;
  for (let i = 0; i < 256; i++) {
    acc[i & 15] =
      acc[i & 15]! ^
      (rol8(acc[(i - 7) & 15]!, 1) ^
        rol8(acc[(i - 37) & 15]!, 6) ^
        rol8(acc[(i - 177) & 15]!, 5));
  }
  body.set(acc, 0);
  return body;
}

export function deriveInnerKey(
  dsid: bigint | number,
  hardware: Uint8Array,
  context: Uint8Array,
): Uint8Array {
  const dsidInt = BigInt(dsid);
  if (dsidInt <= 0n || dsidInt >= 1n << 64n) {
    throw new Error(`dsid must be a positive 64-bit integer, got ${dsidInt}`);
  }
  const body = prepareKeyBody(hardware, context);
  const prefix = new Uint8Array(8);
  putU64be(prefix, 0, dsidInt);
  const digest = md5(concat(prefix, body));
  const masked = new Uint8Array(16);
  for (let i = 0; i < 16; i++) masked[i] = digest[i]! ^ POSTHASH_INPUT_MASK[i]!;
  return aesEcbEncrypt(POSTHASH_KEY, masked);
}

export function deriveMacKey(innerKey: Uint8Array): Uint8Array {
  if (innerKey.length !== 16) throw new Error(`inner_key must be 16 bytes, got ${innerKey.length}`);
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = innerKey[i]! ^ MAC_KEY_MASK[i]!;
  return out;
}

export function deriveKeys(
  dsid: bigint | number,
  hardware: Uint8Array,
  context: Uint8Array,
): { innerKey: Uint8Array; macKey: Uint8Array } {
  const innerKey = deriveInnerKey(dsid, hardware, context);
  return { innerKey, macKey: deriveMacKey(innerKey) };
}

export interface InnerPlaintextOptions {
  txType?: number;
  rand1?: number | bigint;
  rand52?: number | bigint;
  nonce31?: number | bigint;
  payload48?: Uint8Array;
  trailer16?: Uint8Array;
  rand?: RandomSource;
}

function randU32(rand: RandomSource): number {
  return u32be(rand(4), 0);
}

export function buildInnerPlaintext(opts: InnerPlaintextOptions = {}): Uint8Array {
  const rand = opts.rand ?? cryptoRandom;
  const txType = opts.txType ?? 1;
  const r1 = opts.rand1 !== undefined ? BigInt(opts.rand1) : BigInt(randU32(rand));
  const r52 = opts.rand52 !== undefined ? BigInt(opts.rand52) : BigInt(randU32(rand));
  const u31 = opts.nonce31 !== undefined ? BigInt(opts.nonce31) & 0x7fffffffn : BigInt(randU32(rand) & 0x7fffffff);
  const p48 = opts.payload48 ? asBytes(opts.payload48, "payload48") : sampleNonzero(48, rand);
  const t16 = opts.trailer16 ? asBytes(opts.trailer16, "trailer16") : sampleNonzero(16, rand);
  if (p48.length !== 48) throw new Error(`payload48 must be 48 bytes, got ${p48.length}`);
  if (t16.length !== 16) throw new Error(`trailer16 must be 16 bytes, got ${t16.length}`);

  const buf = new Uint8Array(INNER_LENGTH);
  putU32be(buf, 0, 0x00000069);
  buf[4] = 0x01;
  buf[5] = 0x49;
  // bytes 6..14 remain zero
  buf[14] = 0x00;
  buf[15] = 0x42;
  buf[16] = 0x00;
  buf[17] = 0x06;
  buf[18] = 0x00;
  buf[19] = 0x04;
  putU32be(buf, 20, txType >>> 0);
  putU32be(buf, 24, 0x00000041);
  buf[28] = 0x01;
  putU32be(buf, 29, paddedInteger(1, r1));
  putU32be(buf, 33, FIXED_RECORD_MAGIC);
  putU32be(buf, 37, paddedInteger(52, r52));
  putU32be(buf, 41, Number(u31 & 0xffffffffn));
  buf.set(p48, 45);
  buf.set(t16, 93);
  return buf;
}

export function assemblePacket(
  dsid: bigint | number,
  hardware: Uint8Array,
  context: Uint8Array,
  plaintext128: Uint8Array,
): Uint8Array {
  if (plaintext128.length !== INNER_LENGTH) {
    throw new Error(`plaintext128 must be ${INNER_LENGTH} bytes, got ${plaintext128.length}`);
  }
  const { innerKey, macKey } = deriveKeys(dsid, hardware, context);
  const ciphertext = aesCbcEncrypt(innerKey, PACKET_IV, plaintext128);
  const body = concat(KBSYNC_HEADER, context, ciphertext);
  const mac = hmacSha1(macKey, body);
  return concat(body, mac);
}

export interface KBSyncGenerateOptions extends Omit<InnerPlaintextOptions, "rand"> {
  context?: Uint8Array;
  rand?: RandomSource;
}

export function generateKbsync(
  dsid: bigint | number,
  hardware: Uint8Array,
  opts: KBSyncGenerateOptions = {},
): Uint8Array {
  const rand = opts.rand ?? cryptoRandom;
  const ctx = opts.context ? asBytes(opts.context, "context") : sampleNonzero(CONTEXT_LENGTH, rand);
  const pt128 = buildInnerPlaintext({ ...opts, rand });
  return assemblePacket(dsid, hardware, ctx, pt128);
}

export function generateKbsyncForGuid(
  dsid: bigint | number,
  guid: string,
  opts: KBSyncGenerateOptions = {},
): Uint8Array {
  return generateKbsync(dsid, hardwareFromGuid(guid), opts);
}

export function verifyKbsync(packet: Uint8Array, dsid: bigint | number, hardware: Uint8Array): boolean {
  const pkt = asBytes(packet, "packet");
  if (pkt.length !== KBSYNC_LENGTH || !equal(pkt.subarray(0, 4), KBSYNC_HEADER)) return false;
  const { macKey } = deriveKeys(dsid, hardware, pkt.subarray(4, 16));
  const expected = hmacSha1(macKey, pkt.subarray(0, 144));
  return equal(pkt.subarray(144, 164), expected);
}

export interface KBSyncDecoded {
  header: Uint8Array;
  context: Uint8Array;
  innerKey: Uint8Array;
  macKey: Uint8Array;
  recordLength: number;
  magicHi: number;
  zero8: Uint8Array;
  field42: number;
  tlvTag: number;
  tlvLen: number;
  txType: number;
  subLen: number;
  subVersion: number;
  padded1Val: number;
  padded1Rand: number;
  fixedMagic: number;
  padded52Val: number;
  padded52Rand: number;
  nonce31: number;
  payload48: Uint8Array;
  trailer16: Uint8Array;
  padding19: Uint8Array;
  plaintext128: Uint8Array;
}

export function decryptKbsync(
  packet: Uint8Array,
  dsid: bigint | number,
  hardware: Uint8Array,
): KBSyncDecoded {
  const pkt = asBytes(packet, "packet");
  if (pkt.length !== KBSYNC_LENGTH) {
    throw new Error(`expected ${KBSYNC_LENGTH}B kbsync packet, got ${pkt.length}B`);
  }
  if (!equal(pkt.subarray(0, 4), KBSYNC_HEADER)) {
    throw new Error(`unexpected kbsync header: ${BufferlessHex(pkt.subarray(0, 4))}`);
  }
  const context = pkt.slice(4, 16);
  const { innerKey, macKey } = deriveKeys(dsid, hardware, context);
  const expected = hmacSha1(macKey, pkt.subarray(0, 144));
  if (!equal(pkt.subarray(144, 164), expected)) {
    throw new Error("kbsync HMAC-SHA1 verification failed");
  }
  const pt = aesCbcDecrypt(innerKey, PACKET_IV, pkt.subarray(16, 144));
  const u16 = (o: number) => ((pt[o]! << 8) | pt[o + 1]!) & 0xffff;
  const [p1Val, p1Rand] = decodePaddedInteger(u32be(pt, 29));
  const [p52Val, p52Rand] = decodePaddedInteger(u32be(pt, 37));
  return {
    header: pkt.slice(0, 4),
    context,
    innerKey,
    macKey,
    recordLength: u32be(pt, 0),
    magicHi: u16(4),
    zero8: pt.slice(6, 14),
    field42: u16(14),
    tlvTag: u16(16),
    tlvLen: u16(18),
    txType: u32be(pt, 20),
    subLen: u32be(pt, 24),
    subVersion: pt[28]!,
    padded1Val: p1Val,
    padded1Rand: p1Rand,
    fixedMagic: u32be(pt, 33),
    padded52Val: p52Val,
    padded52Rand: p52Rand,
    nonce31: u32be(pt, 41),
    payload48: pt.slice(45, 93),
    trailer16: pt.slice(93, 109),
    padding19: pt.slice(109, 128),
    plaintext128: pt,
  };
}

function BufferlessHex(b: Uint8Array): string {
  let s = "";
  for (const v of b) s += v.toString(16).padStart(2, "0");
  return s;
}

export const kbsync = {
  KBSYNC_HEADER,
  KBSYNC_LENGTH,
  CONTEXT_LENGTH,
  INNER_LENGTH,
  MAC_LENGTH,
  VALID_HARDWARE_LENGTHS,
  FIXED_RECORD_MAGIC,
  sampleNonzero,
  hardwareFromGuid,
  paddedInteger,
  decodePaddedInteger,
  prepareKeyBody,
  deriveInnerKey,
  deriveMacKey,
  deriveKeys,
  buildInnerPlaintext,
  assemblePacket,
  generateKbsync,
  generateKbsyncForGuid,
  verifyKbsync,
  decryptKbsync,
};
