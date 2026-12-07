import { createCipheriv, createHash, createHmac, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  Aes128CbcDecrypter,
  Sha1,
  Sha256,
  aesCbcDecrypt,
  aesCbcEncrypt,
  aesEcbDecrypt,
  aesEcbEncrypt,
  hmacSha1,
  hmacSha256,
  sha1,
  sha256,
} from "../../src/crypto/index.js";
import { fromHex, toHex, utf8 } from "../../src/util/bytes.js";

describe("zero-dep pure-TS crypto primitives", () => {
  it("matches FIPS-197 AES-128 / AES-192 / AES-256 ECB vectors", () => {
    const pt = fromHex("00112233445566778899aabbccddeeff");

    const k128 = fromHex("000102030405060708090a0b0c0d0e0f");
    const c128 = aesEcbEncrypt(k128, pt);
    expect(toHex(c128)).toBe("69c4e0d86a7b0430d8cdb78070b4c55a");
    expect(toHex(aesEcbDecrypt(k128, c128))).toBe(toHex(pt));

    const k192 = fromHex("000102030405060708090a0b0c0d0e0f1011121314151617");
    const c192 = aesEcbEncrypt(k192, pt);
    expect(toHex(c192)).toBe("dda97ca4864cdfe06eaf70a0ec0d7191");
    expect(toHex(aesEcbDecrypt(k192, c192))).toBe(toHex(pt));

    const k256 = fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const c256 = aesEcbEncrypt(k256, pt);
    expect(toHex(c256)).toBe("8ea2b7ca516745bfeafc49904b496089");
    expect(toHex(aesEcbDecrypt(k256, c256))).toBe(toHex(pt));
  });

  it("matches node:crypto AES-128-CBC (raw + pkcs7) and Aes128CbcDecrypter", () => {
    const key = new Uint8Array(randomBytes(16));
    const iv = new Uint8Array(randomBytes(16));
    const plain = new Uint8Array(randomBytes(16 * 17));

    const cipher = createCipheriv("aes-128-cbc", key, iv);
    cipher.setAutoPadding(false);
    const expected = new Uint8Array(Buffer.concat([cipher.update(plain), cipher.final()]));

    const ct = aesCbcEncrypt(key, iv, plain);
    expect(toHex(ct)).toBe(toHex(expected));
    expect(toHex(aesCbcDecrypt(key, iv, ct))).toBe(toHex(plain));

    // In-place fast inverse T-table decrypter.
    const inPlace = ct.slice();
    new Aes128CbcDecrypter(key).decryptBlocks(iv, inPlace, inPlace, inPlace.byteLength);
    expect(toHex(inPlace)).toBe(toHex(plain));

    // PKCS#7 round-trip across non-aligned lengths.
    const msg = utf8("Apple Music FairPlay PKCS7 test payload!");
    const paddedCt = aesCbcEncrypt(key, iv, msg, { padding: "pkcs7" });
    expect(toHex(aesCbcDecrypt(key, iv, paddedCt, { padding: "pkcs7" }))).toBe(toHex(msg));
  });

  it("matches FIPS 180-4 SHA-1 and SHA-256 vectors + streaming parity with node:crypto", () => {
    expect(toHex(sha1(new Uint8Array(0)))).toBe("da39a3ee5e6b4b0d3255bfef95601890afd80709");
    expect(toHex(sha1(utf8("abc")))).toBe("a9993e364706816aba3e25717850c26c9cd0d89d");
    expect(toHex(sha1(utf8("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")))).toBe(
      "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
    );

    expect(toHex(sha256(new Uint8Array(0)))).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    expect(toHex(sha256(utf8("abc")))).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );

    for (const len of [0, 1, 55, 56, 63, 64, 65, 128, 1000]) {
      const data = new Uint8Array(randomBytes(len));
      expect(toHex(sha1(data))).toBe(createHash("sha1").update(data).digest("hex"));
      expect(toHex(sha256(data))).toBe(createHash("sha256").update(data).digest("hex"));

      // Chunked streaming update parity.
      const h1 = new Sha1();
      const h256 = new Sha256();
      for (let off = 0; off < data.length; off += 13) {
        const slice = data.subarray(off, Math.min(data.length, off + 13));
        h1.update(slice);
        h256.update(slice);
      }
      expect(toHex(h1.digest())).toBe(createHash("sha1").update(data).digest("hex"));
      expect(toHex(h256.digest())).toBe(createHash("sha256").update(data).digest("hex"));
    }
  });

  it("matches RFC 2104 HMAC-SHA1 and HMAC-SHA256 (short and >64B keys)", () => {
    const keyShort = utf8("Jefe");
    const data = utf8("what do ya want for nothing?");
    expect(toHex(hmacSha1(keyShort, data))).toBe("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    expect(toHex(hmacSha256(keyShort, data))).toBe(
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    );

    const keyLong = new Uint8Array(randomBytes(96));
    const msg = new Uint8Array(randomBytes(211));
    expect(toHex(hmacSha1(keyLong, msg))).toBe(createHmac("sha1", keyLong).update(msg).digest("hex"));
    expect(toHex(hmacSha256(keyLong, msg))).toBe(createHmac("sha256", keyLong).update(msg).digest("hex"));
  });
});
