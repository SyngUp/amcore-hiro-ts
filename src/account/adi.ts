// Pure-TS port of amcore-hiro-go/account ADI device-key and Store OTP logic.
import { aesEcbDecrypt, aesEcbEncrypt, SBOX } from "../crypto/aes.js";
import { fromHex, putU32be, putU64be, toB64, u32be } from "../util/bytes.js";
import type { AdiStateJSON } from "../store/types.js";
import { clientEnvironment } from "./profile.js";
import {
  arithInitial, arithRoundConsts, seedCipher, secondaryCipher, matrixCodecs,
  storeKeyOutputMaps, counterModuli, storeWordMask, encodedKeyOffsets, decodedKeyOffsets,
} from "./adi-tables.generated.js";
import {
  decodeAndroidDeviceKey,
  decodeMacDeviceKey,
  decodeWindowsDeviceKey,
  generateAndroidOtp,
  generateMacOtp,
  generateWindowsOtp,
  otpHeader,
  timeCounter,
} from "./adi-profiles.js";

export type { AdiStateJSON };
export interface DeviceProfileJSON {
  android_id?: string;
  device_id?: string;
  store_guid?: string;
  guid?: string;
  storefront?: string;
  local_user_hash?: string;
  routing_info?: string;
  platform_name?: string;
  state: AdiStateJSON;
}

const rotr = (v: number, n: number): number => ((v >>> n) | (v << (32 - n))) >>> 0;
const applyLinear = (basis: Uint8Array, value: number): number => {
  let res = 0;
  for (let bit = 0; bit < 8; bit++) if (((value >>> bit) & 1) !== 0) res ^= basis[bit]!;
  return res & 0xff;
};
const aesDecBlock = (key: Uint8Array, block: Uint8Array): Uint8Array => aesEcbDecrypt(key, block);
const aesEncBlock = (key: Uint8Array, block: Uint8Array): Uint8Array => aesEcbEncrypt(key, block);

export function decodeStateSeed(encryptedSeed: Uint8Array): Uint8Array {
  if (encryptedSeed.length !== 32) throw new Error(`encrypted seed must be 32 bytes, got ${encryptedSeed.length}`);
  const out = new Uint8Array(32);
  let prev = seedCipher.iv;
  for (let off = 0; off < 32; off += 16) {
    const blk = encryptedSeed.slice(off, off + 16);
    const pt = aesDecBlock(seedCipher.key, blk);
    for (let i = 0; i < 16; i++) out[off + i] = pt[i]! ^ prev[i]!;
    prev = blk;
  }
  return out;
}

function round(st: Uint32Array, msg: number, constant: number): Uint32Array {
  const [a, b, c, d, e, f, g, h] = st as unknown as number[];
  const first = (h! + rotr(e!, 25) + (rotr(e!, 6) ^ rotr(e!, 11)) + 2 * g! + e! + (f! ^ e!) + msg + constant) >>> 0;
  const second = (c! - a! - (a! ^ c!) + 2 * b! + rotr(a!, 2) - rotr(a!, 13) - rotr(a!, 22)) >>> 0;
  return Uint32Array.from([(first + second) >>> 0, a!, b!, c!, (d! + first) >>> 0, e!, f!, g!]);
}
function compress(init: Uint32Array, block: Uint8Array): Uint32Array {
  const words = new Uint32Array(64);
  for (let i = 0; i < 16; i++) words[i] = u32be(block, i * 4);
  for (let i = 16; i < 64; i++) {
    const x = words[i - 15]!, y = words[i - 2]!;
    const first = (rotr(x, 7) + rotr(x, 18) - (x >>> 3)) >>> 0;
    const second = (rotr(y, 17) - rotr(y, 19) - (y >>> 10)) >>> 0;
    words[i] = (words[i - 7]! - words[i - 16]! + (first ^ second)) >>> 0;
  }
  let st: Uint32Array = Uint32Array.from(init) as Uint32Array;
  for (let i = 0; i < 64; i++) st = round(st, words[i]!, arithRoundConsts[i]!) as Uint32Array;
  return Uint32Array.from([
    (st[0]! - init[0]!) >>> 0, (st[1]! - init[1]!) >>> 0, (st[2]! - init[2]!) >>> 0,
    (st[3]! + init[3]!) >>> 0, (st[4]! - init[4]!) >>> 0, (st[5]! + init[5]!) >>> 0,
    (st[6]! ^ init[6]!) >>> 0, (st[7]! ^ init[7]!) >>> 0,
  ]);
}
export function arithmeticHash(message: Uint8Array): Uint8Array {
  let st: Uint32Array = Uint32Array.from(arithInitial) as Uint32Array;
  const complete = message.length - (message.length % 64);
  for (let off = 0; off < complete; off += 64) st = compress(st, message.subarray(off, off + 64));
  const rem = message.length - complete;
  const paddedLen = rem >= 56 ? 128 : 64;
  const tail = new Uint8Array(paddedLen);
  tail.set(message.subarray(complete), 0);
  tail[rem] = 0x80;
  putU64be(tail, paddedLen - 8, BigInt(message.length) * 8n);
  for (let off = 0; off < paddedLen; off += 64) st = compress(st, tail.subarray(off, off + 64));
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) putU32be(out, i * 4, st[i]!);
  return out;
}

export function decodeStoreSecondary(ciphertext: Uint8Array): Uint8Array {
  if (!ciphertext.length || ciphertext.length % 16) throw new Error("store secondary must be complete AES blocks");
  const out = new Uint8Array(ciphertext.length);
  let prev = secondaryCipher.iv;
  for (let off = 0; off < ciphertext.length; off += 16) {
    const blk = ciphertext.slice(off, off + 16);
    const pt = aesDecBlock(secondaryCipher.key, blk);
    for (let i = 0; i < 16; i++) {
      const val = pt[i]! ^ prev[i]! ^ secondaryCipher.whitening[i]!;
      out[off + (i ^ 3)] = applyLinear(secondaryCipher.outputMaps[i % 4]!, val);
    }
    prev = blk;
  }
  return out;
}

function recoverAES128Key(round10: Uint8Array): Uint8Array {
  if (round10.length !== 16) throw new Error("round key must be 16 bytes");
  const rcon = [1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
  let cur = Array.from(round10);
  for (let r = 10; r > 0; r--) {
    const prev = new Array<number>(16);
    for (let i = 4; i < 16; i++) prev[i] = cur[i]! ^ cur[i - 4]!;
    const trans = [SBOX[prev[13]!]! ^ rcon[r - 1]!, SBOX[prev[14]!]!, SBOX[prev[15]!]!, SBOX[prev[12]!]!];
    for (let i = 0; i < 4; i++) prev[i] = cur[i]! ^ trans[i]!;
    cur = prev;
  }
  return Uint8Array.from(cur);
}

export function decodeStoreDeviceKey(decodedSecondary: Uint8Array): Uint8Array {
  if (decodedSecondary.length !== 272) throw new Error(`expected 272-byte store secondary, got ${decodedSecondary.length}`);
  const params = decodedSecondary.subarray(208, 272);
  const bases: Uint8Array[] = [];
  for (const mc of matrixCodecs) {
    const basis = Uint8Array.from(mc.basisOffset);
    for (const col of mc.columns) {
      const img = applyLinear(col.columnMap, params[col.sourceByte]!);
      for (let bit = 0; bit < 8; bit++) if (((col.rowMask >>> bit) & 1) !== 0) basis[bit]! ^= img;
    }
    bases.push(basis);
  }
  const finalRK = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    const pos = 160 + i;
    const encoded = decodedSecondary[pos]! ^ decodedSecondary[176 + (pos % 32)]! ^ storeWordMask[i % 4]! ^ encodedKeyOffsets[i]!;
    const inter = applyLinear(bases[i % 4]!, encoded);
    const outMap = storeKeyOutputMaps.subarray(8 * (i % 4), 8 * (i % 4) + 8);
    finalRK[i ^ 3] = applyLinear(outMap, inter) ^ decodedKeyOffsets[i]!;
  }
  return recoverAES128Key(finalRK);
}

function expandDigest(digest: Uint8Array): Uint8Array {
  const out = new Uint8Array(64);
  for (let i = 0; i < 64; i++) out[i] = digest[(5 * i + 7) % digest.length]! ^ ((digest[(5 * i * i + 9) % digest.length]! + 42) & 0xff);
  return out;
}
function counterMessage(seed: Uint8Array, counter: number): Uint8Array {
  const msg = new Uint8Array(55);
  counterModuli.forEach((mod, i) => {
    const rem = counter % mod;
    msg[i * 2] = rem >>> 8;
    msg[i * 2 + 1] = rem;
  });
  let rolling = 0x6b532d89;
  for (let i = 0; i < seed.length * 3; i++) {
    const dst = (i + 7) % 55;
    const mixed = (((rolling ^ 0x1a) & 0xff) + seed[(i * 2 + 1) % seed.length]!) & 0xff;
    msg[dst]! ^= mixed;
    rolling = (rolling ^ ((msg[dst]! * 0x5d809044) >>> 0)) >>> 0;
  }
  return msg;
}
export function generateStoreOTP(seed: Uint8Array, counter: number, deviceKey: Uint8Array): Uint8Array {
  const seedHash = arithmeticHash(seed);
  const exp = expandDigest(seedHash);
  const cnt = counterMessage(seed, counter >>> 0);
  const hashes = [seedHash, arithmeticHash(exp), arithmeticHash(cnt)];
  let state: Uint8Array = new Uint8Array(16);
  for (const digest of hashes) {
    for (let off = 0; off < 32; off += 16) {
      for (let i = 0; i < 16; i++) state[i]! ^= digest[off + i]!;
      state = aesEncBlock(deviceKey, state) as Uint8Array;
    }
  }
  return state;
}
function profileBigInt(profile: number | string): bigint | null {
  try {
    let v: bigint;
    if (typeof profile === "string") v = BigInt(profile.trim());
    else if (typeof profile === "number" && Number.isFinite(profile)) v = BigInt(Math.trunc(profile));
    else return null;
    return v < 0n ? BigInt.asUintN(64, v) : v;
  } catch {
    return null;
  }
}

export function deviceKeyFromState(state: AdiStateJSON): Uint8Array {
  const profile = profileBigInt(state.profile);
  const secondary = fromHex(state.secondary);
  const isStore =
    profile === 0xffffffffffffffffn || (profile !== 0xfffffffffffffffen && secondary.length === 272);
  if (isStore) {
    return decodeStoreDeviceKey(decodeStoreSecondary(secondary));
  }
  if (secondary.length === 400) return decodeMacDeviceKey(secondary);
  if (secondary.length === 208) return decodeWindowsDeviceKey(secondary);
  return decodeAndroidDeviceKey(secondary);
}

export function otpHeaderFromState(state: AdiStateJSON, unixSeconds: number): string {
  const seed = decodeStateSeed(fromHex(state.encrypted_seed));
  const profile = profileBigInt(state.profile);
  const secondary = fromHex(state.secondary);
  const isStore =
    profile === 0xffffffffffffffffn || (profile !== 0xfffffffffffffffen && secondary.length === 272);
  const counter = timeCounter(unixSeconds);
  if (isStore) {
    const decoded = decodeStoreSecondary(secondary);
    const deviceKey = decodeStoreDeviceKey(decoded);
    const payload = generateStoreOTP(seed, counter, deviceKey);
    return otpHeader(payload, { grandslam: false, platform: 1 });
  }
  if (secondary.length === 400) {
    const payload = generateMacOtp(seed, counter, decodeMacDeviceKey(secondary));
    return otpHeader(payload, { grandslam: true, platform: 1 });
  }
  if (secondary.length === 208) {
    const payload = generateWindowsOtp(seed, counter, decodeWindowsDeviceKey(secondary));
    return otpHeader(payload, { grandslam: true, platform: 2 });
  }
  const payload = generateAndroidOtp(seed, counter, decodeAndroidDeviceKey(secondary));
  return otpHeader(payload, {
    grandslam: profile !== 0xffffffffffffffffn,
    platform: secondary.length === 384 ? 4 : 1,
  });
}
export function machineIDHeaderFromState(state: AdiStateJSON): string {
  return toB64(fromHex(state.profile_data));
}

/** Build GrandSlam anisette headers (`X-Apple-I-MD*`) for a GrandSlam ADI device profile (Hiro DeviceProfile.anisette_headers). */
export function anisetteHeadersFromProfile(
  profile: DeviceProfileJSON,
  unixSeconds = Math.floor(Date.now() / 1000),
): Record<string, string> {
  const prof = profileBigInt(profile.state.profile);
  const secondaryLen = fromHex(profile.state.secondary).length;
  const isGrandSlam =
    prof === 0xfffffffffffffffen ||
    (prof !== 0xffffffffffffffffn && [208, 384, 400].includes(secondaryLen));
  if (!isGrandSlam) {
    throw new Error("auth: anisetteHeadersFromProfile requires a GrandSlam ADI profile");
  }
  const inferredPlatform =
    profile.platform_name ||
    (secondaryLen === 208 ? "windows" : secondaryLen === 384 ? "android" : "mac");
  const env = clientEnvironment(inferredPlatform);
  const headers: Record<string, string> = {
    "X-Apple-I-MD": otpHeaderFromState(profile.state, unixSeconds),
    "X-Apple-I-MD-M": machineIDHeaderFromState(profile.state),
    "X-Apple-I-Client-Time": new Date(Math.floor(unixSeconds) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    "X-Apple-I-TimeZone": "UTC",
    "X-Apple-Locale": "en_US",
    "X-MMe-Client-Info": env.clientInfo,
    "X-Apple-Client-App-Name": env.appName,
    "User-Agent": env.userAgent,
  };
  if (profile.routing_info) headers["X-Apple-I-MD-RINFO"] = profile.routing_info;
  if (profile.device_id) headers["X-Mme-Device-Id"] = profile.device_id;
  if (profile.local_user_hash) headers["X-Apple-I-MD-LU"] = profile.local_user_hash;
  return headers;
}
