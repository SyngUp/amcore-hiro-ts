// Pure-TS ports of Hiro@e3e24da ADI profile cores:
// adi_core.py (Android hash/OTP), adi_device.py (Android GSA 384B),
// adi_windows.py (Windows GSA 208B), adi_mac.py (macOS GSA 400B).
import { SBOX, aesEcbDecrypt, aesEcbEncrypt } from "../crypto/aes.js";
import { sha256 } from "../crypto/sha256.js";
import { fromHex, toB64 } from "../util/bytes.js";
import { cryptoRandom, type RandomSource } from "../util/rng.js";
import {
  WINDOWS_GSA_HASH_INITIAL_STATE,
  WINDOWS_GSA_HASH_ROUND_CONSTANTS,
  WINDOWS_GSA_MIX_POSITIONS,
  androidHashInitial,
  androidHashRoundConstants,
  androidProfileKeyMap,
  androidProfileKeyOffsets,
  androidProfileKeySources,
  androidProfileMixingPositions,
  androidProfileSecondary,
  macHashInitial,
  macHashRoundConstants,
  macProfileKeyMap,
  macProfileKeyOffsets,
  macProfileKeySources,
  macProfileMixingPositions,
  macProfileSecondary,
} from "./adi-profile-tables.generated.js";
import { counterModuli } from "./adi-tables.generated.js";
import { stateParameters, type SecondaryCipher } from "./adi-parameters.js";

const MASK32 = 0xffffffff;

function rotr32(value: number, count: number): number {
  const v = value >>> 0;
  const c = count & 31;
  return ((v >>> c) | (v << ((32 - c) & 31))) >>> 0;
}

function linear(columns: Uint8Array | readonly number[], value: number): number {
  let result = 0;
  for (let bit = 0; bit < 8; bit++) {
    if ((value & (1 << bit)) !== 0) result ^= columns[bit]!;
  }
  return result & 0xff;
}

export function xorshiftDecode(values: readonly number[], width: number, seed: number): number[] {
  let state = seed >>> 0;
  const mask = width === 32 ? 0xffffffff : (1 << width) - 1;
  const out: number[] = [];
  for (const value of values) {
    state = (state ^ ((state << 13) >>> 0)) >>> 0;
    state = (state ^ (state >>> 17)) >>> 0;
    state = (state ^ ((state << 5) >>> 0)) >>> 0;
    state = state >>> 0;
    out.push(((value ^ (state & mask)) & mask) >>> 0);
  }
  return out;
}

// ---------------- Android custom hash + shared OTP primitives ----------------

function androidHashRound(state: readonly number[], message: number, constant: number): number[] {
  const [a, b, c, d, e, f, g, h] = state as unknown as [number, number, number, number, number, number, number, number];
  const sigmaE = (rotr32(e, 25) - rotr32(e, 6) - rotr32(e, 11)) >>> 0;
  const mixedEfg = ((((e + g) >>> 0) ^ ((e + f) >>> 0) ^ g) >>> 0);
  const first = (h + sigmaE + mixedEfg + (message >>> 0) + (constant >>> 0)) >>> 0;
  const sigmaA = (((rotr32(a, 2) - rotr32(a, 13)) >>> 0) ^ rotr32(a, 22)) >>> 0;
  const mixedAbc = ((b ^ c) + (((a ^ b) ^ ((a + c) >>> 0)) >>> 0)) >>> 0;
  const second = (sigmaA ^ mixedAbc) >>> 0;
  return [(first + second) >>> 0, a, b, c, (d + first) >>> 0, e, f, g];
}

function androidHashScheduleWord(oldest: number, fifteen: number, seven: number, two: number): number {
  const first = ((rotr32(fifteen, 7) ^ rotr32(fifteen, 18)) + (fifteen >>> 3)) >>> 0;
  const second = ((rotr32(two, 17) - rotr32(two, 19)) ^ (two >>> 10)) >>> 0;
  return ((first ^ seven ^ second) - oldest) >>> 0;
}

function androidHashCompress(initial: readonly number[], block: Uint8Array): number[] {
  const words = new Uint32Array(64);
  for (let i = 0; i < 16; i++) {
    const o = i * 4;
    words[i] = ((block[o]! << 24) | (block[o + 1]! << 16) | (block[o + 2]! << 8) | block[o + 3]!) >>> 0;
  }
  for (let i = 16; i < 64; i++) {
    words[i] = androidHashScheduleWord(words[i - 16]!, words[i - 15]!, words[i - 7]!, words[i - 2]!);
  }
  let state: number[] = [...initial];
  for (let i = 0; i < 64; i++) state = androidHashRound(state, words[i]!, androidHashRoundConstants[i]!);
  return [
    (state[0]! - initial[0]!) >>> 0,
    (state[1]! + initial[1]!) >>> 0,
    (state[2]! + initial[2]!) >>> 0,
    (state[3]! + initial[3]!) >>> 0,
    (state[4]! ^ initial[4]!) >>> 0,
    (state[5]! - initial[5]!) >>> 0,
    (state[6]! + initial[6]!) >>> 0,
    (state[7]! ^ initial[7]!) >>> 0,
  ];
}

export function androidHash(message: Uint8Array): Uint8Array {
  let state: number[] = Array.from(androidHashInitial);
  const complete = message.length - (message.length % 64);
  for (let off = 0; off < complete; off += 64) {
    state = androidHashCompress(state, message.subarray(off, off + 64));
  }
  const remaining = message.length - complete;
  const padded = remaining < 56 ? 64 : 128;
  const tail = new Uint8Array(128);
  tail.set(message.subarray(complete, complete + remaining), 0);
  tail[remaining] = 0x80;
  let bitLen = BigInt(message.length) * 8n;
  for (let b = 0; b < 8; b++) {
    tail[padded - 1 - b] = Number(bitLen & 0xffn);
    bitLen >>= 8n;
  }
  for (let off = 0; off < padded; off += 64) {
    state = androidHashCompress(state, tail.subarray(off, off + 64));
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    out[i * 4] = (state[i]! >>> 24) & 0xff;
    out[i * 4 + 1] = (state[i]! >>> 16) & 0xff;
    out[i * 4 + 2] = (state[i]! >>> 8) & 0xff;
    out[i * 4 + 3] = state[i]! & 0xff;
  }
  return out;
}

export function expandArithmeticDigest(digest: Uint8Array): Uint8Array {
  const out = new Uint8Array(64);
  const size = digest.length;
  for (let i = 0; i < 64; i++) {
    const left = (5 * i + 7) % size;
    const right = (5 * i * i + 9) % size;
    out[i] = digest[left]! ^ ((digest[right]! + 42) & 0xff);
  }
  return out;
}

export function storeCounterMessage(seed: Uint8Array, counter: number): Uint8Array {
  const message = new Uint8Array(55);
  const c = counter >>> 0;
  counterModuli.forEach((mod, i) => {
    const rem = c % mod;
    message[i * 2] = (rem >>> 8) & 0xff;
    message[i * 2 + 1] = rem & 0xff;
  });
  let rolling = 0x6b532d89;
  for (let i = 0; i < seed.length * 3; i++) {
    const dst = (i + 7) % 55;
    const mixed = (((rolling ^ 0x1a) & 0xff) + seed[(i * 2 + 1) % seed.length]!) & 0xff;
    message[dst] = message[dst]! ^ mixed;
    rolling = (rolling ^ Math.imul(message[dst]!, 0x5d809044)) >>> 0;
  }
  return message;
}

export function computeOtpMac(hashes: readonly Uint8Array[], deviceKey: Uint8Array): Uint8Array {
  if (deviceKey.length !== 16) throw new Error("device key must be 16 bytes");
  let state: Uint8Array = new Uint8Array(16);
  for (const digest of hashes) {
    for (let off = 0; off < digest.length; off += 16) {
      const block = digest.subarray(off, Math.min(off + 16, digest.length));
      for (let i = 0; i < block.length; i++) state[i] = state[i]! ^ block[i]!;
      state = aesEcbEncrypt(deviceKey, state);
    }
  }
  return state;
}

export function otpEnvelope(payload: Uint8Array, opts: { grandslam: boolean; platform: number }): Uint8Array {
  const out = new Uint8Array(8 + payload.length + (opts.grandslam ? 4 : 0));
  out[3] = opts.grandslam ? 5 : 4;
  out[7] = 16;
  out.set(payload, 8);
  if (opts.grandslam) {
    out[8 + payload.length + 3] = opts.platform & 0xff;
  }
  return out;
}

export function otpHeader(payload: Uint8Array, opts: { grandslam?: boolean; platform?: number } = {}): string {
  return toB64(otpEnvelope(payload, { grandslam: opts.grandslam ?? false, platform: opts.platform ?? 4 }));
}

export function machineIdHeader(machineId: Uint8Array): string {
  return toB64(machineId);
}

export function timeCounter(seconds: number): number {
  if (seconds < 0 || Math.floor(seconds / 30) > MASK32) {
    throw new Error("time is outside the supported OTP counter range");
  }
  return (Math.floor(seconds / 30) & MASK32) >>> 0;
}

export function deriveAndroidHashMaterial(seed: Uint8Array, counter: number): [Uint8Array, Uint8Array, Uint8Array] {
  const seedHash = androidHash(seed);
  return [seedHash, androidHash(expandArithmeticDigest(seedHash)), androidHash(storeCounterMessage(seed, counter))];
}

export function generateAndroidOtp(seed: Uint8Array, counter: number, deviceKey: Uint8Array): Uint8Array {
  return computeOtpMac(deriveAndroidHashMaterial(seed, counter), deviceKey);
}

// ---------------- Secondary cipher / device keys ----------------

export interface SecondaryCipherParams {
  key: Uint8Array;
  iv: Uint8Array;
  whitening: Uint8Array;
  outputMaps: [Uint8Array, Uint8Array, Uint8Array, Uint8Array];
}

export function parseSecondaryCipherParams(data: Uint8Array, expectedLen = 80): SecondaryCipherParams {
  if (data.length !== expectedLen) throw new Error(`expected ${expectedLen}-byte secondary cipher block`);
  if (expectedLen !== 80) throw new Error("expected the 80-byte secondary cipher block");
  return {
    key: data.slice(0, 16),
    iv: data.slice(16, 32),
    whitening: data.slice(32, 48),
    outputMaps: [0, 1, 2, 3].map((i) => data.slice(48 + 8 * i, 56 + 8 * i)) as SecondaryCipherParams["outputMaps"],
  };
}

function decodeSecondaryGeneric(ciphertext: Uint8Array, params: {
  key: Uint8Array;
  iv: Uint8Array;
  whitening: Uint8Array;
  outputMaps: Array<{ basis: Uint8Array } | Uint8Array>;
}): Uint8Array {
  if (!ciphertext.length || ciphertext.length % 16 !== 0) {
    throw new Error("secondary cipher input must be complete AES blocks");
  }
  let previous = params.iv;
  const out = new Uint8Array(ciphertext.length);
  for (let off = 0; off < ciphertext.length; off += 16) {
    const block = ciphertext.slice(off, off + 16);
    const plaintext = aesEcbDecrypt(params.key, block);
    for (let i = 0; i < 16; i++) {
      const value = plaintext[i]! ^ previous[i]! ^ params.whitening[i]!;
      const map = params.outputMaps[i % 4]!;
      const basis = map instanceof Uint8Array ? map : map.basis;
      out[off + i] = linear(basis, value);
    }
    previous = block;
  }
  return out;
}

function fromParams(p: SecondaryCipher): SecondaryCipherParams {
  return {
    key: p.key,
    iv: p.iv,
    whitening: p.whitening,
    outputMaps: p.outputMaps.map((m) => m.basis) as SecondaryCipherParams["outputMaps"],
  };
}

function androidSecondaryParameters(data = androidProfileSecondary): SecondaryCipherParams {
  return parseSecondaryCipherParams(data);
}
function macSecondaryParameters(data = macProfileSecondary): SecondaryCipherParams {
  return parseSecondaryCipherParams(data);
}

export function decodeGsaSecondary(ciphertext: Uint8Array, params: SecondaryCipherParams): Uint8Array {
  return decodeSecondaryGeneric(ciphertext, params);
}

export function decodeAndroidDeviceKey(opaqueState: Uint8Array): Uint8Array {
  if (opaqueState.length !== 384) throw new Error("expected a 384-byte android opaque state");
  const decoded = decodeSecondaryGeneric(opaqueState, androidSecondaryParameters());
  const mixed = mixAndroidKeyState(decoded);
  return recoverAES128Key(decodeAndroidFinalRoundKey(mixed));
}

function mixAndroidKeyState(state: Uint8Array): Uint8Array {
  if (state.length !== 384) throw new Error("expected a 384-byte android opaque state");
  const value = new Uint8Array(384);
  for (let i = 0; i < 384; i++) value[i] = state[i]! ^ 0x46;
  let feedback = (value[378]! + value[286]! + value[106]! + value[93]!) & 0xff;
  value[74] = (value[74]! - feedback) & 0xff;
  for (const destination of androidProfileMixingPositions) {
    let current = value[destination]!;
    const selector = feedback & 3;
    if (selector === 0) current = (current + feedback) & 0xff;
    else if (selector === 1) current = (current - feedback) & 0xff;
    else if (selector === 2) current = current ^ feedback;
    value[destination] = current;
    feedback = ((feedback ^ current) + 0x1b) & 0xff;
  }
  for (let i = 0; i < 384; i++) value[i] = value[i]! ^ 0x46;
  return value;
}

function decodeAndroidFinalRoundKey(mixedState: Uint8Array): Uint8Array {
  if (mixedState.length !== 384) throw new Error("expected a 384-byte mixed state");
  const key = Uint8Array.from(androidProfileKeyOffsets);
  const stride = androidProfileKeySources.length / 16;
  for (let index = 0; index < 16; index++) {
    const sources = androidProfileKeySources.slice(stride * index, stride * index + 3);
    key[index] =
      key[index]! ^
      mixedState[sources[0]!]! ^
      linear(androidProfileKeyMap, mixedState[sources[1]!]! ^ mixedState[sources[2]!]!);
  }
  return key;
}

export function decodeWindowsDeviceKey(opaqueState: Uint8Array): Uint8Array {
  if (opaqueState.length !== 208) throw new Error("expected a 208-byte windows secondary state");
  const decoded = decodeSecondaryGeneric(opaqueState, fromParams(stateParameters().secondaryCipher));
  const mixed = mixWindowsKeyState(decoded);
  return recoverAES128Key(decodeWindowsFinalRoundKey(mixed));
}

function mixWindowsKeyState(state: Uint8Array): Uint8Array {
  if (state.length !== 208) throw new Error("expected a 208-byte windows state");
  const value = new Uint8Array(208);
  for (let i = 0; i < 208; i++) value[i] = state[i]! ^ 5;
  let feedback = (value[207]! + value[147]! + value[8]! + value[123]!) & 0xff;
  value[31] = (value[31]! - feedback) & 0xff;
  for (const destination of WINDOWS_GSA_MIX_POSITIONS) {
    let current = value[destination]!;
    const selector = feedback & 7;
    if (selector === 3) current = (current - feedback) & 0xff;
    else if (selector === 5) current = (current + feedback) & 0xff;
    else if (selector === 6 || selector === 7) current = current ^ feedback;
    value[destination] = current;
    feedback = ((feedback ^ current) + 0x6e) & 0xff;
  }
  const out = new Uint8Array(208);
  for (let i = 0; i < 208; i++) out[i] = value[i]! ^ 5;
  return out;
}

function decodeWindowsFinalRoundKey(mixedState: Uint8Array): Uint8Array {
  if (mixedState.length !== 208) throw new Error("expected a 208-byte mixed windows state");
  const mk = stateParameters().mixedKey;
  const roundKey = new Uint8Array(16);
  for (let index = 0; index < 16; index++) {
    const sources = mk.sources[index]!;
    if (sources[0]! >= 208 || sources[1]! >= 208 || sources[2]! >= 208) {
      throw new Error("windows key source exceeds the 208-byte state");
    }
    const mapped = mixedState[sources[1]!]! ^ mixedState[sources[2]!]!;
    roundKey[index] = mk.offsets[index]! ^ mixedState[sources[0]!]! ^ linear(mk.mappedSources.basis, mapped);
  }
  return roundKey;
}

export function decodeMacDeviceKey(opaqueState: Uint8Array): Uint8Array {
  if (opaqueState.length !== 400) throw new Error("expected a 400-byte mac opaque state");
  const decoded = decodeSecondaryGeneric(opaqueState, macSecondaryParameters());
  const mixed = mixMacKeyState(decoded);
  return recoverAES128Key(decodeMacFinalRoundKey(mixed));
}

function mixMacKeyState(state: Uint8Array): Uint8Array {
  if (state.length !== 400) throw new Error("expected a 400-byte mac opaque state");
  const value = new Uint8Array(400);
  for (let i = 0; i < 400; i++) value[i] = state[i]! ^ 0x4d;
  let feedback = (value[14]! + value[292]! + value[290]! + value[319]!) & 0xff;
  value[108] = (value[108]! - feedback) & 0xff;
  for (const destination of macProfileMixingPositions) {
    let current = value[destination]!;
    const action = feedback & 7;
    if (action === 0) current = (current - feedback) & 0xff;
    else if (action === 1) current = (current + feedback) & 0xff;
    else if (action === 2 || action === 3) current = current ^ feedback;
    value[destination] = current;
    feedback = ((feedback ^ current) + 0x12) & 0xff;
  }
  const out = new Uint8Array(400);
  for (let i = 0; i < 400; i++) out[i] = value[i]! ^ 0x4d;
  return out;
}

function decodeMacFinalRoundKey(mixedState: Uint8Array): Uint8Array {
  if (mixedState.length !== 400) throw new Error("expected a 400-byte mixed state");
  const key = Uint8Array.from(macProfileKeyOffsets);
  for (let index = 0; index < 16; index++) {
    const base = index * 4;
    const sources = macProfileKeySources.slice(base, base + 4);
    const encoded = mixedState[sources[1]!]! ^ mixedState[sources[2]!]! ^ mixedState[sources[3]!]!;
    key[index] = key[index]! ^ mixedState[sources[0]!]! ^ linear(macProfileKeyMap, encoded);
  }
  return key;
}

export function recoverAES128Key(round10: Uint8Array): Uint8Array {
  if (round10.length !== 16) throw new Error("round key must be 16 bytes");
  const rcon = [1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
  let cur = Array.from(round10);
  for (let r = 10; r > 0; r--) {
    const prev = new Array<number>(16);
    for (let i = 4; i < 16; i++) prev[i] = cur[i]! ^ cur[i - 4]!;
    const trans = [
      SBOX[prev[13]!]! ^ rcon[r - 1]!,
      SBOX[prev[14]!]!,
      SBOX[prev[15]!]!,
      SBOX[prev[12]!]!,
    ];
    for (let i = 0; i < 4; i++) prev[i] = cur[i]! ^ trans[i]!;
    cur = prev;
  }
  return Uint8Array.from(cur);
}

// ---------------- Windows GSA hash ----------------

function windowsGsaHashRound(state: readonly number[], message: number, constant: number): number[] {
  const [a, b, c, d, e, f, g, h] = state as unknown as [number, number, number, number, number, number, number, number];
  const sigmaA = (rotr32(a, 2) + rotr32(a, 13) - rotr32(a, 22)) >>> 0;
  const mixedAbc = (((a ^ b) - (a ^ c) - b - c) >>> 0);
  const sigmaE = ((((rotr32(e, 6) - rotr32(e, 11)) >>> 0) ^ rotr32(e, 25)) >>> 0);
  const mixedEfg = (((((f + e) >>> 0) ^ e ^ g) >>> 0) + g) >>> 0;
  const first = ((((h + sigmaE - mixedEfg + constant) >>> 0) ^ (message >>> 0)) >>> 0);
  const second = (sigmaA ^ mixedAbc) >>> 0;
  return [(first + second) >>> 0, a, b, c, (d + first) >>> 0, e, f, g];
}

function windowsGsaHashScheduleWord(oldest: number, fifteen: number, seven: number, two: number): number {
  const first = (rotr32(fifteen, 7) - rotr32(fifteen, 18) - (fifteen >>> 3)) >>> 0;
  const second = ((((rotr32(two, 17) ^ rotr32(two, 19)) >>> 0) + (two >>> 10)) >>> 0);
  return ((((first - second - seven) >>> 0) ^ (oldest >>> 0)) >>> 0);
}

function windowsGsaHashCompress(initial: readonly number[], block: Uint8Array): number[] {
  if (block.length !== 64) throw new Error("windows GSA hash block must be 64 bytes");
  const words = new Uint32Array(64);
  for (let i = 0; i < 16; i++) {
    const o = i * 4;
    words[i] = ((block[o]! << 24) | (block[o + 1]! << 16) | (block[o + 2]! << 8) | block[o + 3]!) >>> 0;
  }
  for (let i = 16; i < 64; i++) {
    words[i] = windowsGsaHashScheduleWord(words[i - 16]!, words[i - 15]!, words[i - 7]!, words[i - 2]!);
  }
  let state: number[] = [...initial];
  for (let i = 0; i < 64; i++) state = windowsGsaHashRound(state, words[i]!, WINDOWS_GSA_HASH_ROUND_CONSTANTS[i]!);
  return [
    (state[0]! - initial[0]!) >>> 0,
    (state[1]! + initial[1]!) >>> 0,
    (state[2]! ^ initial[2]!) >>> 0,
    (state[3]! ^ initial[3]!) >>> 0,
    (state[4]! - initial[4]!) >>> 0,
    (state[5]! - initial[5]!) >>> 0,
    (state[6]! - initial[6]!) >>> 0,
    (state[7]! + initial[7]!) >>> 0,
  ];
}

export function windowsGsaHash(message: Uint8Array): Uint8Array {
  let state: number[] = Array.from(WINDOWS_GSA_HASH_INITIAL_STATE);
  const complete = message.length - (message.length % 64);
  for (let off = 0; off < complete; off += 64) state = windowsGsaHashCompress(state, message.subarray(off, off + 64));
  const remaining = message.length - complete;
  const padded = remaining < 56 ? 64 : 128;
  const tail = new Uint8Array(padded);
  tail.set(message.subarray(complete, complete + remaining), 0);
  tail[remaining] = 0x80;
  let bitLen = BigInt(message.length) * 8n;
  for (let b = 0; b < 8; b++) {
    tail[padded - 1 - b] = Number(bitLen & 0xffn);
    bitLen >>= 8n;
  }
  for (let off = 0; off < padded; off += 64) state = windowsGsaHashCompress(state, tail.subarray(off, off + 64));
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    out[i * 4] = (state[i]! >>> 24) & 0xff;
    out[i * 4 + 1] = (state[i]! >>> 16) & 0xff;
    out[i * 4 + 2] = (state[i]! >>> 8) & 0xff;
    out[i * 4 + 3] = state[i]! & 0xff;
  }
  return out;
}

export function deriveWindowsHashMaterial(seed: Uint8Array, counter: number): [Uint8Array, Uint8Array, Uint8Array] {
  const seedHash = windowsGsaHash(seed);
  return [seedHash, windowsGsaHash(expandArithmeticDigest(seedHash)), windowsGsaHash(storeCounterMessage(seed, counter))];
}

export function generateWindowsOtp(seed: Uint8Array, counter: number, deviceKey: Uint8Array): Uint8Array {
  return computeOtpMac(deriveWindowsHashMaterial(seed, counter), deviceKey);
}

export function windowsMachineGuid(seed?: Uint8Array | null, rand: RandomSource = cryptoRandom): string {
  const raw = seed ? sha256(seed).subarray(0, 28) : rand(28);
  const segments: string[] = [];
  for (let off = 0; off < 28; off += 4) {
    let s = "";
    for (let i = 0; i < 4; i++) s += (raw[off + i]! & 0xff).toString(16).padStart(2, "0").toUpperCase();
    segments.push(s);
  }
  return segments.join(".");
}

// ---------------- macOS hash ----------------

function macHashRound(state: readonly number[], message: number, constant: number): number[] {
  const [a, b, c, d, e, f, g, h] = state as unknown as [number, number, number, number, number, number, number, number];
  const sigmaE = (rotr32(e, 6) - rotr32(e, 11) + rotr32(e, 25)) >>> 0;
  const first = (((((sigmaE ^ h) >>> 0) + 2 * g - e - (f ^ e) + constant - message) & MASK32) >>> 0);
  const mixedAbc = (((a ^ b) - (a ^ c) + c - b) >>> 0);
  const second = (((rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0) ^ mixedAbc) >>> 0;
  return [(first + second) >>> 0, a, b, c, (d + first) >>> 0, e, f, g];
}

function macHashScheduleWord(oldest: number, fifteen: number, seven: number, two: number): number {
  const first = (((rotr32(fifteen, 7) ^ rotr32(fifteen, 18)) >>> 0) - (fifteen >>> 3)) >>> 0;
  const second = ((((rotr32(two, 17) ^ rotr32(two, 19)) >>> 0) ^ (two >>> 10)) >>> 0);
  return (oldest + ((first ^ seven ^ second) >>> 0)) >>> 0;
}

function macHashCompress(initial: readonly number[], block: Uint8Array): number[] {
  const words = new Uint32Array(64);
  for (let i = 0; i < 16; i++) {
    const o = i * 4;
    words[i] = ((block[o]! << 24) | (block[o + 1]! << 16) | (block[o + 2]! << 8) | block[o + 3]!) >>> 0;
  }
  for (let i = 16; i < 64; i++) {
    words[i] = macHashScheduleWord(words[i - 16]!, words[i - 15]!, words[i - 7]!, words[i - 2]!);
  }
  let state: number[] = [...initial];
  for (let i = 0; i < 64; i++) state = macHashRound(state, words[i]!, macHashRoundConstants[i]!);
  return [
    (state[0]! - initial[0]!) >>> 0,
    (state[1]! ^ initial[1]!) >>> 0,
    (state[2]! - initial[2]!) >>> 0,
    (state[3]! ^ initial[3]!) >>> 0,
    (state[4]! + initial[4]!) >>> 0,
    (state[5]! ^ initial[5]!) >>> 0,
    (state[6]! - initial[6]!) >>> 0,
    (state[7]! - initial[7]!) >>> 0,
  ];
}

export function macHash(message: Uint8Array): Uint8Array {
  let state: number[] = Array.from(macHashInitial);
  const complete = message.length - (message.length % 64);
  for (let off = 0; off < complete; off += 64) state = macHashCompress(state, message.subarray(off, off + 64));
  const remaining = message.length - complete;
  const padded = remaining < 56 ? 64 : 128;
  const tail = new Uint8Array(128);
  tail.set(message.subarray(complete, complete + remaining), 0);
  tail[remaining] = 0x80;
  let bitLen = BigInt(message.length) * 8n;
  for (let b = 0; b < 8; b++) {
    tail[padded - 1 - b] = Number(bitLen & 0xffn);
    bitLen >>= 8n;
  }
  for (let off = 0; off < padded; off += 64) state = macHashCompress(state, tail.subarray(off, off + 64));
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    out[i * 4] = (state[i]! >>> 24) & 0xff;
    out[i * 4 + 1] = (state[i]! >>> 16) & 0xff;
    out[i * 4 + 2] = (state[i]! >>> 8) & 0xff;
    out[i * 4 + 3] = state[i]! & 0xff;
  }
  return out;
}

export function deriveMacHashMaterial(seed: Uint8Array, counter: number): [Uint8Array, Uint8Array, Uint8Array] {
  const seedHash = macHash(seed);
  return [seedHash, macHash(expandArithmeticDigest(seedHash)), macHash(storeCounterMessage(seed, counter))];
}

export function generateMacOtp(seed: Uint8Array, counter: number, deviceKey: Uint8Array): Uint8Array {
  return computeOtpMac(deriveMacHashMaterial(seed, counter), deviceKey);
}

export const adiProfiles = {
  androidHash,
  xorshiftDecode,
  expandArithmeticDigest,
  storeCounterMessage,
  computeOtpMac,
  otpEnvelope,
  otpHeader,
  machineIdHeader,
  timeCounter,
  deriveAndroidHashMaterial,
  generateAndroidOtp,
  decodeGsaSecondary,
  decodeAndroidDeviceKey,
  decodeWindowsDeviceKey,
  decodeMacDeviceKey,
  recoverAES128Key,
  windowsGsaHash,
  deriveWindowsHashMaterial,
  generateWindowsOtp,
  windowsMachineGuid,
  macHash,
  deriveMacHashMaterial,
  generateMacOtp,
};
