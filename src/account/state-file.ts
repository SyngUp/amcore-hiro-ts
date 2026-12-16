// Pure-TS port of Hiro@e3e24da hiro/auth/state_file.py (bound ADI state envelope/body).
import { aesEcbEncrypt, md5, sha1 } from "../crypto/index.js";
import { concat, equal } from "../util/bytes.js";
import { STATE_BODY_OUTPUT_MASK, STATE_TAG_KEY_BASE_MESSAGE } from "./adi-profile-tables.generated.js";
import { aesBlockDecrypt, aesBlockEncrypt } from "./provisioning.js";
import { stateParameters, type StateParameters } from "./adi-parameters.js";

export interface StateFileView {
  version: number;
  prefix: Uint8Array;
  iv: Uint8Array;
  ciphertext: Uint8Array;
  authenticationTag: Uint8Array;
}

export interface DecodedStateBody {
  profile: bigint;
  profileData: Uint8Array;
  secondary: Uint8Array;
  encryptedSeed: Uint8Array;
  extraData: Uint8Array;
  option: bigint | null;
}

export function parseStateFile(data: Uint8Array): StateFileView {
  const minimum = 8 + 16 + 16 + 20;
  if (data.length < minimum) throw new Error("truncated ADI state file");
  const version = Number(
    (BigInt(data[0]!) << 24n) | (BigInt(data[1]!) << 16n) | (BigInt(data[2]!) << 8n) | BigInt(data[3]!),
  );
  if (version !== 1 && version !== 3) throw new Error("unsupported ADI state file version");
  const prefixSize = ((data[4]! << 24) | (data[5]! << 16) | (data[6]! << 8) | data[7]!) >>> 0;
  if (prefixSize > data.length - minimum) throw new Error("ADI state prefix exceeds the file boundary");
  const ivOffset = 8 + prefixSize;
  const cipherOffset = ivOffset + 16;
  const tagOffset = data.length - 20;
  const cipherSize = tagOffset - cipherOffset;
  if (cipherSize <= 0 || cipherSize % 16 !== 0) {
    throw new Error("ADI ciphertext is not a complete sequence of blocks");
  }
  return {
    version,
    prefix: data.slice(8, 8 + prefixSize),
    iv: data.slice(ivOffset, cipherOffset),
    ciphertext: data.slice(cipherOffset, tagOffset),
    authenticationTag: data.slice(tagOffset),
  };
}

export function parseStateBody(encoded: Uint8Array, parameters?: StateParameters): DecodedStateBody {
  const p = parameters ?? stateParameters();
  if (encoded.length < 16 || encoded.length % 16 !== 0) {
    throw new Error("invalid ADI body alignment");
  }
  const data = new Uint8Array(encoded.length);
  for (let i = 0; i < encoded.length; i++) {
    data[i] = encoded[i]! ^ p.schema.fieldMask[i % 16]!;
  }
  const u32 = (off: number) => ((data[off]! << 24) | (data[off + 1]! << 16) | (data[off + 2]! << 8) | data[off + 3]!) >>> 0;
  if (u32(0) !== 1 || u32(4) !== p.schema.outerTag) throw new Error("unsupported ADI body header");
  const areaSize = u32(8);
  if (areaSize > data.length - 12 || data.length - 12 - areaSize > 15) {
    throw new Error("invalid ADI body record area");
  }
  const end = 12 + areaSize;
  let cursor = 12;
  const tags = p.schema.recordTags;
  let profile: bigint | null = null;
  const fields = new Map<number, Uint8Array>();
  while (cursor + 8 <= end) {
    const tag = u32(cursor);
    const size = u32(cursor + 4);
    cursor += 8;
    if (cursor + size > end) throw new Error("ADI record exceeds the body area");
    const value = data.slice(cursor, cursor + size);
    cursor += size;
    if (tag === tags[0] && size === 8) {
      let pv = 0n;
      for (let i = 0; i < 8; i++) pv = (pv << 8n) | BigInt(value[i]!);
      profile = pv;
    } else {
      fields.set(tag, value);
    }
  }
  if (profile === null) throw new Error("missing or unsupported ADI body record");
  const profileData = fields.get(tags[1]);
  const secondary = fields.get(tags[2]);
  const encryptedSeed = fields.get(tags[3]);
  const extraData = fields.get(tags[5]);
  let option: bigint | null = null;
  const opt = fields.get(tags[4]);
  if (opt) {
    let ov = 0n;
    for (let i = 0; i < opt.length; i++) ov = (ov << 8n) | BigInt(opt[i]!);
    option = ov;
  }
  if (!profileData || !secondary || !encryptedSeed || !extraData) {
    throw new Error("missing or unsupported ADI body record");
  }
  return {
    profile,
    profileData,
    secondary,
    encryptedSeed,
    extraData,
    option,
  };
}

export const PROFILE_STORE = 0xffffffffffffffffn;
export const PROFILE_GRANDSLAM = 0xfffffffffffffffen;

export function validateStateBody(body: DecodedStateBody): void {
  if (body.profile === PROFILE_STORE) {
    if (body.secondary.length !== 272) throw new Error("store profiles carry a 272-byte secondary block");
  } else if (body.profile === PROFILE_GRANDSLAM) {
    if (![208, 384, 400].includes(body.secondary.length)) {
      throw new Error("grandslam profiles carry 208, 384 or 400 bytes");
    }
  } else {
    throw new Error("unsupported ADI profile identifier");
  }
  if (body.profileData.length !== 60) throw new Error("profile data must be 60 bytes");
  if (body.encryptedSeed.length !== 32) throw new Error("encrypted seed must be 32 bytes");
  if (body.extraData.length !== 8) throw new Error("extra data must be 8 bytes");
}

export function decodeStateFileBody(ciphertext: Uint8Array, key: Uint8Array, iv: Uint8Array): Uint8Array {
  if (!ciphertext.length || ciphertext.length % 16 !== 0) {
    throw new Error("state-file body must contain complete AES blocks");
  }
  let previous = iv;
  const out = new Uint8Array(ciphertext.length);
  for (let off = 0; off < ciphertext.length; off += 16) {
    const block = ciphertext.slice(off, off + 16);
    const plain = aesBlockDecrypt(key, block);
    for (let i = 0; i < 16; i++) {
      out[off + i] = plain[i]! ^ previous[i]! ^ STATE_BODY_OUTPUT_MASK[i]!;
    }
    previous = block;
  }
  return out;
}

export function computeStateFileTag(data: Uint8Array, key: Uint8Array): Uint8Array {
  const digest = sha1(data.subarray(4, data.length - 20));
  const enc = aesBlockEncrypt(key, digest.subarray(0, 16));
  return concat(enc, digest.subarray(16, 20));
}

export function verifyStateFileTag(data: Uint8Array, key: Uint8Array): boolean {
  const view = parseStateFile(data);
  const expected = computeStateFileTag(data, key);
  return equal(expected, view.authenticationTag);
}

export function deriveStateFileTagKey(digest: Uint8Array): Uint8Array {
  if (digest.length !== 16) throw new Error("first-stage digest must be 16 bytes");
  const message = Uint8Array.from(STATE_TAG_KEY_BASE_MESSAGE);
  for (let i = 0; i < 16; i++) message[16 + i] = message[16 + i]! ^ digest[i]!;
  return md5(message);
}

export function deriveStateFileBodyKey(digest: Uint8Array, parameters?: StateParameters): Uint8Array {
  const p = parameters ?? stateParameters();
  if (digest.length !== 16) throw new Error("first-stage digest must be 16 bytes");
  const block = new Uint8Array(16);
  for (let i = 0; i < 16; i++) block[i] = digest[i]! ^ p.bodyKey.inputWhitening[i]!;
  const key = aesBlockEncrypt(p.bodyKey.programKey, block);
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = key[i]! ^ p.bodyKey.outputWhitening[i]!;
  return out;
}

export function decodeBoundStateFile(digest: Uint8Array, data: Uint8Array, parameters?: StateParameters): Uint8Array {
  const p = parameters ?? stateParameters();
  const view = parseStateFile(data);
  if (!verifyStateFileTag(data, deriveStateFileTagKey(digest))) {
    throw new Error("ADI state-file authentication failed");
  }
  const bodyKey = deriveStateFileBodyKey(digest, p);
  return decodeStateFileBody(view.ciphertext, bodyKey, view.iv);
}

export function stateFileProfileHash(name: string): number | null {
  if (name === "adi.pb") return null;
  if (name.length !== 15 || !name.startsWith("adi-") || !name.endsWith(".pb")) {
    throw new Error("invalid ADI state-file name");
  }
  const hex = name.slice(4, 12);
  if (!/^[0-9a-fA-F]{8}$/.test(hex)) throw new Error("invalid ADI state-file name");
  return parseInt(hex, 16);
}

export const stateFile = {
  PROFILE_STORE,
  PROFILE_GRANDSLAM,
  parseStateFile,
  parseStateBody,
  validateStateBody,
  decodeStateFileBody,
  computeStateFileTag,
  verifyStateFileTag,
  deriveStateFileTagKey,
  deriveStateFileBodyKey,
  decodeBoundStateFile,
  stateFileProfileHash,
};
