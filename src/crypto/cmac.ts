// Strictly zero-dependency pure-TypeScript AES-128-CMAC (RFC 4493).
import { aesEcbEncrypt } from "./aes.js";

function leftShiftOne(x: Uint8Array): Uint8Array {
  const out = new Uint8Array(16);
  let carry = 0;
  for (let i = 15; i >= 0; i--) {
    const v = x[i]!;
    out[i] = ((v << 1) | carry) & 0xff;
    carry = (v >>> 7) & 1;
  }
  return out;
}

function xor(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = a[i]! ^ b[i]!;
  return out;
}

export function aesCmac(key: Uint8Array, data: Uint8Array): Uint8Array {
  if (key.length !== 16) throw new Error(`aes-cmac: key must be 16 bytes, got ${key.length}`);
  const zero = new Uint8Array(16);
  let l = aesEcbEncrypt(key, zero);
  const k1 = leftShiftOne(l);
  if ((l[0]! & 0x80) !== 0) k1[15] = k1[15]! ^ 0x87;
  const k2 = leftShiftOne(k1);
  if ((k1[0]! & 0x80) !== 0) k2[15] = k2[15]! ^ 0x87;

  const completeBlocks = data.length > 0 && data.length % 16 === 0 ? data.length / 16 : Math.floor(data.length / 16) + 1;
  const lastIncomplete = data.length === 0 || data.length % 16 !== 0;
  const last = new Uint8Array(16);
  if (lastIncomplete) {
    const start = (completeBlocks - 1) * 16;
    const rem = data.subarray(start);
    last.set(rem, 0);
    last[rem.length] = 0x80;
  } else {
    last.set(data.subarray((completeBlocks - 1) * 16));
  }
  const lastXored = xor(last, lastIncomplete ? k2 : k1);
  if (completeBlocks === 1) {
    return aesEcbEncrypt(key, lastXored);
  }
  let x: Uint8Array = new Uint8Array(16);
  for (let i = 0; i < completeBlocks - 1; i++) {
    x = aesEcbEncrypt(key, xor(x, data.subarray(i * 16, i * 16 + 16)));
  }
  return aesEcbEncrypt(key, xor(x, lastXored));
}

export const cmac = { aesCmac };
