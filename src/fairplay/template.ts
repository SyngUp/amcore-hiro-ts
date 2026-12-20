// Remote wrapper /key template parser and x86_64 Temari white-box to AES-128-CBC
// key/IV extractor with fail-closed 3-block self-verification.
//
// Strictly isomorphic to SyngUp/amcore-hiro-go/fairplay/template.go:
//   - compact AES-128-CBC payloads ({"arch":"aes128cbc","key":"...","iv":"..."}),
//   - additive AES-128-CBC fields ("aesKey"+"aesIv") alongside legacy templates,
//   - x86_64 Temari white-box templates (ctx, state, rcx, rax, rdx, r9, rbp),
//     ignoring additive metadata such as device_id or short contentKey.

import { Aes128CbcDecrypter, INV_SBOX, SBOX } from "../crypto/aes.js";
import { equal, fromB64, fromUtf8, toB64, u32le } from "../util/bytes.js";
import {
  ST_SIZE,
  ctxb,
  round1_mid,
  round1_tail,
  round2_sub6400,
  round3_sub8000,
  t4,
  type CtxTable,
  type Round1Regs,
  type TupleU32U8,
} from "./rounds.generated.js";

const CTX_SIZE = 0x8000;
const CTX_WORDS = CTX_SIZE >>> 2;
const STATE_SIZE = 0x2000;
const KEY_SIZE = 16;
const IV_SIZE = 16;

const AES_RCON = new Uint8Array([0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]);

const VERIFY_INPUT = new Uint8Array([
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
  0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
  0x20, 0x31, 0x42, 0x53, 0x64, 0x75, 0x86, 0x97,
  0xa8, 0xb9, 0xca, 0xdb, 0xec, 0xfd, 0x0e, 0x1f,
]);

// stSlots are the kdContext offsets carried by the state field (ST_SLOTS in Temari).
const ST_SLOTS = new Uint16Array([
  0x30, 0x40, 0x48, 0x50, 0x58, 0x5a, 0x60, 0x68, 0x70, 0x72, 0x78, 0x80, 0x88, 0x90, 0x96,
  0x98, 0xa0, 0xb0, 0xc0, 0xc8, 0xd0, 0xd8, 0xe0, 0xe8, 0xf0, 0xf8, 0x100, 0x104, 0x108,
  0x112, 0x118, 0x120, 0x130, 0x144, 0x150, 0x152, 0x158, 0x160, 0x168, 0x170, 0x178,
  0x180, 0x188, 0x190, 0x192, 0x198, 0x1a0, 0x1a8, 0x1b0, 0x1b8, 0x1c0, 0x200, 0x208,
  0x210, 0x216, 0x218, 0x220, 0x224, 0x228, 0x230, 0x232, 0x238, 0x240, 0x248, 0x250,
  0x256, 0x258, 0x260, 0x264, 0x268, 0x270, 0x280, 0x288, 0x290, 0x298, 0x2a0, 0x2a8,
  0x2b0, 0x2b8, 0x2c0, 0x2c8, 0x2d0, 0x2d8, 0x2e0, 0x2e8, 0x2f0, 0x2f8, 0x300, 0x304,
  0x308, 0x310, 0x318, 0x320, 0x328, 0x330, 0x336, 0x338, 0x340, 0x344, 0x348, 0x350,
  0x352, 0x358, 0x360, 0x368, 0x370, 0x376, 0x378, 0x380, 0x384, 0x388, 0x390, 0x392,
  0x398, 0x3b0, 0x3b8, 0x3c0, 0x3c8, 0x3d0, 0x3e0, 0x3e8, 0x3f8, 0x400, 0x408, 0x410,
  0x416, 0x418, 0x420, 0x424, 0x428, 0x430, 0x432, 0x440, 0x448, 0x450, 0x460, 0x468,
  0x470, 0x478, 0x480, 0x488, 0x490, 0x4d8, 0x4e0, 0x4e8, 0x4f0, 0x4f8, 0x500, 0x508,
  0x510, 0x512, 0x518, 0x520, 0x528, 0x530, 0x536, 0x538, 0x540, 0x548, 0x550, 0x552,
  0x558, 0x560, 0x568, 0x570, 0x576, 0x578, 0x580, 0x584, 0x588, 0x590, 0x592, 0x598,
  0x5a0, 0x5a8, 0x5b0, 0x5b8, 0x5c0, 0x5c8, 0x5d8, 0x5e8, 0x5f0, 0x5f8, 0x600, 0x608,
  0x610, 0x616, 0x618, 0x620, 0x624, 0x628, 0x638, 0x640, 0x648, 0x656, 0x658, 0x660,
  0x664, 0x668, 0x670, 0x672, 0x678, 0x680, 0x688, 0x690, 0x696, 0x698, 0x6a8, 0x6b0,
  0x6b8, 0x6c0, 0x6c8, 0x6d8, 0x6e0, 0x6e8, 0x6f0, 0x6f8, 0x700, 0x708, 0x720, 0x728,
  0x736, 0x740, 0x752, 0x760, 0x768, 0x770, 0x778, 0x780, 0x792, 0x816, 0x824, 0x872,
  0x912, 0x944, 0x952, 0x960, 0x992, 0x1040, 0x1088, 0x1328, 0x1360, 0x1368, 0x1384,
  0x1408, 0x1416, 0x1424, 0x1432, 0x1440, 0x1448, 0x1456, 0x1480, 0x1512, 0x1528,
  0x1536, 0x1552, 0x1560, 0x1568, 0x1576, 0x1632, 0x1704, 0x1720, 0x1760,
]);

const X86_IV_SLOTS = new Uint16Array([
  376, 400, 280, 992,
  352, 392, 224, 288,
  256, 208, 248, 264,
  240, 232, 1040, 192,
]);

export type TemplateErrorCode = "invalid_template" | "extract_failed" | "verify_failed";

export class TemplateError extends Error {
  readonly code: TemplateErrorCode;

  constructor(code: TemplateErrorCode, message: string) {
    super(message);
    this.name = "TemplateError";
    this.code = code;
  }
}

export interface CompactAesCbcPayload {
  arch: "aes128cbc";
  key: string;
  iv: string;
}

export interface ParsedTemplateKey {
  readonly key: Uint8Array;
  readonly iv: Uint8Array;
  decryptSample(sample: Uint8Array): void;
  toCompactPayload(): CompactAesCbcPayload;
}

interface RawTemplateObject {
  arch?: unknown;
  key?: unknown;
  iv?: unknown;
  aesKey?: unknown;
  aesIv?: unknown;
  ctx?: unknown;
  state?: unknown;
  rcx?: unknown;
  rax?: unknown;
  rdx?: unknown;
  r9?: unknown;
  rbp?: unknown;
}

interface R1Entry {
  rdx: number;
  rcx: number;
  rax: number;
  r9: number;
  rbp: number;
}

/**
 * Formats a 16-byte AES-128 key and 16-byte IV into the canonical unpadded
 * compact payload understood by amcore-hiro-go's zero-alloc fast path.
 */
export function formatCompactAesCbc(key: Uint8Array, iv: Uint8Array): CompactAesCbcPayload {
  if (key.byteLength !== KEY_SIZE) {
    throw new TemplateError("invalid_template", `fairplay: aes key must be ${KEY_SIZE} bytes, got ${key.byteLength}`);
  }
  if (iv.byteLength !== IV_SIZE) {
    throw new TemplateError("invalid_template", `fairplay: aes iv must be ${IV_SIZE} bytes, got ${iv.byteLength}`);
  }
  return {
    arch: "aes128cbc",
    key: toB64(key).replace(/=+$/, ""),
    iv: toB64(iv).replace(/=+$/, ""),
  };
}

/**
 * Recovers the original AES-128 key K_0 from the final round key K_10.
 */
export function invertAes128KeySchedule(k10: Uint8Array): Uint8Array {
  if (k10.byteLength !== KEY_SIZE) {
    throw new TemplateError("invalid_template", `fairplay: k10 must be ${KEY_SIZE} bytes, got ${k10.byteLength}`);
  }
  let rk = new Uint8Array(k10);
  for (let r = 9; r >= 0; r--) {
    const prev = new Uint8Array(16);
    for (let i = 0; i < 4; i++) {
      prev[12 + i] = rk[12 + i]! ^ rk[8 + i]!;
      prev[8 + i] = rk[8 + i]! ^ rk[4 + i]!;
      prev[4 + i] = rk[4 + i]! ^ rk[i]!;
    }
    prev[0] = rk[0]! ^ SBOX[prev[13]!]! ^ AES_RCON[r]!;
    prev[1] = rk[1]! ^ SBOX[prev[14]!]!;
    prev[2] = rk[2]! ^ SBOX[prev[15]!]!;
    prev[3] = rk[3]! ^ SBOX[prev[12]!]!;
    rk = prev;
  }
  return rk;
}

/**
 * Parses one remote wrapper /key response data object (JSON string, UTF-8
 * bytes, or already-decoded object) into an AES-128-CBC key + IV with sample
 * decrypter and canonical compact serializer.
 *
 * For x86_64 Temari white-box templates, extracts the equivalent AES-128-CBC
 * key and IV and cryptographically self-verifies them against 3 blocks of the
 * white-box (fail-closed with TemplateError code "extract_failed" or
 * "verify_failed").
 */
export function parseTemplate(input: string | Uint8Array | Record<string, unknown>): ParsedTemplateKey {
  let raw: RawTemplateObject;
  if (typeof input === "string" || input instanceof Uint8Array) {
    const text = typeof input === "string" ? input : fromUtf8(input);
    let decoded: unknown;
    try {
      decoded = JSON.parse(text);
    } catch (err) {
      throw new TemplateError(
        "invalid_template",
        `fairplay: parse key template: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    if (!decoded || typeof decoded !== "object" || Array.isArray(decoded)) {
      throw new TemplateError("invalid_template", "fairplay: key template must be a JSON object");
    }
    raw = decoded as RawTemplateObject;
  } else if (input && typeof input === "object" && !Array.isArray(input)) {
    raw = input as RawTemplateObject;
  } else {
    throw new TemplateError("invalid_template", "fairplay: key template must be a JSON object");
  }

  if (raw.arch === "aes128cbc") {
    if (typeof raw.key !== "string" || typeof raw.iv !== "string") {
      throw new TemplateError("invalid_template", "fairplay: aes128cbc template requires key and iv fields");
    }
    return makeParsedKey(decodeCompactPair(raw.key, raw.iv));
  }

  if (typeof raw.aesKey === "string" && typeof raw.aesIv === "string") {
    try {
      return makeParsedKey(decodeCompactPair(raw.aesKey, raw.aesIv));
    } catch (err) {
      if (typeof raw.ctx !== "string") {
        throw err;
      }
    }
  }

  if (typeof raw.ctx !== "string") {
    throw new TemplateError("invalid_template", "fairplay: key template has no ctx field");
  }
  if (typeof raw.state !== "string") {
    throw new TemplateError("invalid_template", "fairplay: key template has no state field");
  }

  let ctxBytes: Uint8Array;
  try {
    ctxBytes = fromB64(raw.ctx);
  } catch (err) {
    throw new TemplateError(
      "invalid_template",
      `fairplay: decode key template ctx: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (ctxBytes.byteLength < CTX_SIZE) {
    throw new TemplateError(
      "invalid_template",
      `fairplay: key template ctx is ${ctxBytes.byteLength} bytes, want at least ${CTX_SIZE}`,
    );
  }

  let stateBytes: Uint8Array;
  try {
    stateBytes = fromB64(raw.state);
  } catch (err) {
    throw new TemplateError(
      "invalid_template",
      `fairplay: decode key template state: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (stateBytes.byteLength < STATE_SIZE) {
    throw new TemplateError(
      "invalid_template",
      `fairplay: key template state is ${stateBytes.byteLength} bytes, want at least ${STATE_SIZE}`,
    );
  }

  const ctxB = new Uint8Array(CTX_SIZE);
  ctxB.set(ctxBytes.subarray(0, CTX_SIZE));
  const ctxW = new Uint32Array(CTX_WORDS);
  for (let i = 0; i < CTX_WORDS; i++) {
    ctxW[i] = u32le(ctxB, i << 2);
  }
  const ctx: CtxTable = { b: ctxB, w: ctxW };

  const stInit = new Uint32Array(ST_SIZE);
  for (let i = 0; i < ST_SLOTS.length; i++) {
    const off = ST_SLOTS[i]!;
    if (off >= ST_SIZE) continue;
    const pos = STATE_SIZE - off;
    stInit[off] = u32le(stateBytes, pos);
  }

  const r1: R1Entry = {
    rcx: parseOptionalRegister("rcx", raw.rcx),
    rax: parseOptionalRegister("rax", raw.rax),
    rdx: parseOptionalRegister("rdx", raw.rdx),
    r9: parseOptionalRegister("r9", raw.r9),
    rbp: parseOptionalRegister("rbp", raw.rbp),
  };

  return makeParsedKey(extractX86AesKey(ctx, stInit, r1));
}

function makeParsedKey({ key, iv }: { key: Uint8Array; iv: Uint8Array }): ParsedTemplateKey {
  const decrypter = new Aes128CbcDecrypter(key);
  const keyCopy = new Uint8Array(key);
  const ivCopy = new Uint8Array(iv);
  return {
    key: keyCopy,
    iv: ivCopy,
    decryptSample(sample: Uint8Array): void {
      decrypter.decryptBlocks(ivCopy, sample, sample, sample.byteLength);
    },
    toCompactPayload(): CompactAesCbcPayload {
      return formatCompactAesCbc(keyCopy, ivCopy);
    },
  };
}

function decodeCompactPair(keyB64: string, ivB64: string): { key: Uint8Array; iv: Uint8Array } {
  let key: Uint8Array;
  try {
    key = fromB64(keyB64);
  } catch (err) {
    throw new TemplateError(
      "invalid_template",
      `fairplay: decode template aes key: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (key.byteLength !== KEY_SIZE) {
    throw new TemplateError(
      "invalid_template",
      `fairplay: template aes key is ${key.byteLength} bytes, want ${KEY_SIZE}`,
    );
  }

  let iv: Uint8Array;
  try {
    iv = fromB64(ivB64);
  } catch (err) {
    throw new TemplateError(
      "invalid_template",
      `fairplay: decode template aes iv: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (iv.byteLength !== IV_SIZE) {
    throw new TemplateError(
      "invalid_template",
      `fairplay: template aes iv is ${iv.byteLength} bytes, want ${IV_SIZE}`,
    );
  }

  return { key, iv };
}

function parseOptionalRegister(name: string, val: unknown): number {
  if (val === undefined || val === null) return 0;
  if (typeof val !== "string") {
    throw new TemplateError("invalid_template", `fairplay: key template ${name} must be a hex string`);
  }
  const clean = val.trim().replace(/^0x/i, "");
  if (!clean || !/^[0-9a-fA-F]{1,16}$/.test(clean)) {
    throw new TemplateError("invalid_template", `fairplay: key template ${name} is not valid hex`);
  }
  return Number(BigInt(`0x${clean}`) & 0xffffffffn) >>> 0;
}

function gfXtime(a: number): number {
  return ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff;
}

function gfMul(a: number, b: number): number {
  let r = 0;
  let aa = a & 0xff;
  let bb = b & 0xff;
  for (let i = 0; i < 8; i++) {
    if (bb & 1) r ^= aa;
    aa = gfXtime(aa);
    bb >>>= 1;
  }
  return r;
}

function isGF2Linear(tbl: Uint8Array): boolean {
  if (tbl[0] !== 0) return false;
  for (let i = 1; i < 256; i++) {
    const lb = i & -i;
    if (tbl[i] !== (tbl[i ^ lb]! ^ tbl[lb]!)) {
      return false;
    }
  }
  return true;
}

function buildLinearMaps(tIn: Uint8Array, tOut: Uint8Array): { L: Uint8Array; Linv: Uint8Array } | null {
  if (tIn.byteLength < 256 || tOut.byteLength < 256) return null;
  const L = new Uint8Array(256);
  const Linv = new Uint8Array(256);
  const cIn = tIn[0]!;
  const cOut = tOut[0]!;
  for (let i = 0; i < 256; i++) {
    L[i] = tIn[i]! ^ cIn;
    Linv[i] = tOut[i]! ^ cOut;
  }
  if (!isGF2Linear(L)) return null;
  for (let i = 0; i < 256; i++) {
    if (Linv[L[i]!] !== i) return null;
  }
  return { L, Linv };
}

function findTdCin(words: Uint32Array, L: Uint8Array, Linv: Uint8Array): number {
  if (words.length < 256) return -1;
  const target = new Uint8Array(256);
  for (let x = 0; x < 256; x++) {
    target[x] = gfMul(INV_SBOX[x]!, 0x0e);
  }
  const check = (cin: number): boolean => {
    for (let shift = 0; shift < 32; shift += 8) {
      const c0 = Linv[(words[L[0]! ^ cin]! >>> shift) & 0xff]! ^ target[0]!;
      let match = true;
      for (let x = 1; x < 256; x++) {
        if ((Linv[(words[L[x]! ^ cin]! >>> shift) & 0xff]! ^ target[x]!) !== c0) {
          match = false;
          break;
        }
      }
      if (match) return true;
    }
    return false;
  };
  if (check(0xe5)) return 0xe5;
  for (let c = 0; c < 256; c++) {
    if (c === 0xe5) continue;
    if (check(c)) return c;
  }
  return -1;
}

function extractX86AesKey(ctx: CtxTable, stInit: Uint32Array, r1: R1Entry): { key: Uint8Array; iv: Uint8Array } {
  const maps = buildLinearMaps(ctx.b.subarray(0x4180, 0x4280), ctx.b.subarray(0x5300, 0x5400));
  if (!maps) {
    throw new TemplateError(
      "extract_failed",
      "fairplay: AES-128-CBC key extraction failed: x86 input/output tables are not a GF(2)-linear bijection",
    );
  }
  const { L, Linv } = maps;
  const tdBase = 19136 >>> 2;
  const cin = findTdCin(ctx.w.subarray(tdBase, tdBase + 256), L, Linv);
  if (cin < 0) {
    throw new TemplateError(
      "extract_failed",
      "fairplay: AES-128-CBC key extraction failed: x86 Td input mask not found",
    );
  }

  const zeroCT = new Uint8Array(16);
  const st = new Uint32Array(stInit);
  const regs: Round1Regs = {
    rdi: 0x1eb2c6b4,
    rsi: 0x8,
    rdx: r1.rdx,
    rcx: r1.rcx,
    r8: 0,
    r9: r1.r9,
    rax: r1.rax,
    rbx: 0,
    r10: 0,
    r11: 0,
    r12: 0,
    r13: 0,
    r14: 0,
    r15: 0,
    rbp: r1.rbp,
  };
  const mid = round1_mid(ctx, st, zeroCT, regs);
  const r2 = round1_tail(ctx, st, mid.rax, mid.r13 & 0xff, mid.r15 & 0xff, mid.r8 & 0xff, mid.r14 & 0xff);

  const r8_2 = ctxb(ctx, 0x2ee0 + (stInit[1288]! & 255));
  const idx = new Uint8Array([
    r2.rax & 0xff,
    ((r2.rdx >>> 16) ^ 191) & 0xff,
    (r2.rsi ^ 93) & 0xff,
    (r2.r8 ^ r2.r10 ^ 77) & 0xff,
    ((r2.r9 >>> 24) ^ 38) & 0xff,
    ((r2.r13 >>> 16) ^ 197) & 0xff,
    (r2.r15 ^ 225) & 0xff,
    (r8_2 ^ st[96]! ^ 77) & 0xff,
    ((st[536]! >>> 24) ^ 115) & 0xff,
    ((st[80]! >>> 16) ^ 209) & 0xff,
    (st[600]! ^ 37) & 0xff,
    (st[144]! ^ st[72]! ^ 77) & 0xff,
    ((r2.r11 >>> 24) ^ 50) & 0xff,
    r2.r12 & 0xff,
    (st[616]! ^ 68) & 0xff,
    (st[592]! ^ r2.r14 ^ 77) & 0xff,
  ]);

  const k10 = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    k10[i] = Linv[idx[i]! ^ cin]!;
  }
  const key = invertAes128KeySchedule(k10);

  const iv = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    iv[i] = Linv[stInit[X86_IV_SLOTS[i]!]! & 0xff]!;
  }

  const want = new Uint8Array(VERIFY_INPUT);
  decryptSampleX86(ctx, stInit, r1, want);

  const got = new Uint8Array(VERIFY_INPUT);
  const dec = new Aes128CbcDecrypter(key);
  dec.decryptBlocks(iv, got, got, got.byteLength);

  if (!equal(got, want)) {
    throw new TemplateError(
      "verify_failed",
      "fairplay: AES-128-CBC self-verification failed: x86 3-block plaintext mismatch against white-box",
    );
  }

  return { key, iv };
}

function decryptSampleX86(ctx: CtxTable, stInit: Uint32Array, r1: R1Entry, sample: Uint8Array): void {
  const blocks = sample.byteLength >>> 4;
  if (blocks === 0) return;
  const ct = sample.subarray(0, blocks << 4);
  const st = new Uint32Array(stInit);
  const regs: Round1Regs = {
    rdi: 0,
    rsi: 0,
    rdx: r1.rdx,
    rcx: r1.rcx,
    r8: 0,
    r9: r1.r9,
    rax: r1.rax,
    rbx: 0,
    r10: 0,
    r11: 0,
    r12: 0,
    r13: 0,
    r14: 0,
    r15: 0,
    rbp: r1.rbp,
  };
  for (let bi = 0; bi < blocks; bi++) {
    regs.rdi = (0x1eb2c6b4 ^ ((bi << 4) >>> 0)) >>> 0;
    regs.rsi = (0x8 + ((bi << 4) >>> 0)) >>> 0;
    decryptBlockX86(ctx, st, regs, ct, bi);
  }
}

function decryptBlockX86(ctx: CtxTable, st: Uint32Array, regs: Round1Regs, ct: Uint8Array, bi: number): void {
  const mid = round1_mid(ctx, st, ct, regs);
  const r2 = round1_tail(ctx, st, mid.rax, mid.r13 & 0xff, mid.r15 & 0xff, mid.r8 & 0xff, mid.r14 & 0xff);
  const r2v = round2_sub6400(
    ctx,
    st,
    r2.rdi,
    r2.rsi,
    r2.rdx,
    r2.rcx,
    r2.r8,
    r2.r9,
    r2.rax,
    r2.rbx,
    r2.r10,
    r2.r11,
    r2.r13,
    r2.r14,
    r2.r15,
    0,
  );

  const cp12 = r2v.cp12;
  const r8p = (cp12[2]! ^ st[0x5b8]! ^ cp12[1]!) >>> 0;
  const v6 =
    (t4(ctx, 0x46a0, (st[0x390]! ^ 0x2b) >>> 0) ^
      st[0x5f0]! ^
      t4(ctx, 0x4ac0, (((r8p >>> 24) & 0xff) ^ 0x29) >>> 0) ^
      t4(ctx, 0x2ff0, (((st[0x298]! >>> 16) & 0xff) ^ 0xd6) >>> 0)) >>>
    0;
  const v9 =
    (t4(ctx, 0x4ac0, cp12[0]!) ^
      st[0x540]! ^
      t4(ctx, 0x2ff0, (((r2v.v171 >>> 16) & 0xff) ^ 0x69) >>> 0)) >>>
    0;
  const v11 =
    (t4(ctx, 0x3950, ((st[0x298]! & 0xff) ^ 0x57) >>> 0) ^
      st[0x538]! ^
      t4(ctx, 0x46a0, (((r8p >>> 8) & 0xff) ^ 0x2f) >>> 0)) >>>
    0;

  const r3v = round3_sub8000(
    ctx,
    st,
    st[0x270]!,
    r2v.v189,
    r8p & 0xff,
    (r8p >>> 16) & 0xffff,
    st[0x280]!,
    v6,
    (r8p >>> 16) & 0xff,
    v9,
    r2v.v187 & 0xff,
    v11,
    r2v.v189,
  );

  const blk = new Uint8Array(16);
  reconstructBlock(r3v.pt, blk);
  ct.set(blk, bi << 4);

  st[0x108] = st[0x180]!;
  st[0x220] = (st[0x220]! + 0x10) >>> 0;
}

function reconstructBlock(pt: TupleU32U8[], blk: Uint8Array): void {
  let base = pt[0]!.f0;
  for (let i = 1; i < pt.length; i++) {
    if (pt[i]!.f0 < base) base = pt[i]!.f0;
  }
  for (let i = 0; i < pt.length; i++) {
    const idx = (pt[i]!.f0 - base) >>> 0;
    if (idx < 16) {
      blk[idx] = pt[i]!.f1 & 0xff;
    }
  }
}
