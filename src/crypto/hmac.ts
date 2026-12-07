// Strictly zero-dependency pure-TypeScript RFC 2104 HMAC (SHA-1 / SHA-256).

import { concat } from "../util/bytes.js";
import { sha1 } from "./sha1.js";
import { sha256 } from "./sha256.js";

export type HashFn = (data: Uint8Array) => Uint8Array;

export function hmac(hashFn: HashFn, key: Uint8Array, data: Uint8Array, blockSize = 64): Uint8Array {
  const k = new Uint8Array(blockSize);
  if (key.byteLength > blockSize) {
    k.set(hashFn(key), 0);
  } else {
    k.set(key, 0);
  }
  const ipad = new Uint8Array(blockSize);
  const opad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i++) {
    ipad[i] = k[i]! ^ 0x36;
    opad[i] = k[i]! ^ 0x5c;
  }
  const inner = hashFn(concat(ipad, data));
  return hashFn(concat(opad, inner));
}

export function hmacSha1(key: Uint8Array, data: Uint8Array): Uint8Array {
  return hmac(sha1, key, data, 64);
}

export function hmacSha256(key: Uint8Array, data: Uint8Array): Uint8Array {
  return hmac(sha256, key, data, 64);
}
