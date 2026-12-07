import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  decodeStateSeed,
  decodeStoreDeviceKey,
  decodeStoreSecondary,
  otpHeaderFromState,
} from "../../src/account/adi.js";
import {
  SYNC_TYPE_LEASE,
  SYNC_TYPE_TRACK,
  buildSessionKeyR1,
  dFunc,
  generateSBSync,
} from "../../src/fairplay/primitives.js";
import { fromHex, toHex, utf8 } from "../../src/util/bytes.js";
import { PlistReal, plistDecode, plistEncode } from "../../src/util/plist.js";
import { goldenStream } from "../../src/util/rng.js";

const OUT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "../../goldens/out");

function readGolden<T>(name: string): T | null {
  const path = resolve(OUT_DIR, name);
  if (!existsSync(path)) return null;
  return JSON.parse(readFileSync(path, "utf8")) as T;
}

describe("amcore-hiro-go golden vector parity", () => {
  it("matches Go XML plist encoder byte-for-byte", () => {
    const g = readGolden<{ xml: string }>("plist.json");
    if (!g) return;
    const doc = {
      guid: "ABC<&>\"'\t\n",
      attempt: "1",
      n: -42,
      u: 18446744073709551615n,
      f: new PlistReal(1.5),
      b: true,
      c: false,
      data: utf8("0123456789012345678901234567890123456789012345678901234567890123456789"),
      arr: ["x", 1, {}],
      empty: [],
      nested: { z: "1", a: "2" },
      date: new Date("2026-12-07T10:00:00Z"),
    };
    expect(plistEncode(doc)).toBe(g.xml);
    const roundtrip = plistDecode(g.xml) as Record<string, unknown>;
    expect(roundtrip.guid).toBe("ABC<&>\"'\t\n");
    expect(roundtrip.u).toBe(18446744073709551615n);
  });

  it("matches Go ADI seed decode, device key derivation, and OTP header byte-for-byte", () => {
    const g = readGolden<{
      vector: {
        encryptedSeed: string;
        seed: string;
        secondary: string;
        deviceKey: string;
        time: string;
        otp: string;
      };
    }>("adi.json");
    if (!g) return;
    const v = g.vector;
    const seed = decodeStateSeed(fromHex(v.encryptedSeed));
    expect(toHex(seed)).toBe(v.seed);
    const dk = decodeStoreDeviceKey(decodeStoreSecondary(fromHex(v.secondary)));
    expect(toHex(dk)).toBe(v.deviceKey);
    const otp = otpHeaderFromState(
      {
        profile: "0xffffffffffffffff",
        profile_data: "00".repeat(60),
        encrypted_seed: v.encryptedSeed,
        secondary: v.secondary,
        extra_data: "",
      },
      Number(v.time),
    );
    expect(otp).toBe(v.otp);
  });

  it("matches Go FairPlay D(R2), SessionKeyR1, and 708B sbsync (track 302 + lease 308) byte-for-byte", () => {
    const g = readGolden<{
      r2: string;
      dask: string;
      skrSeed: number;
      sessionKeyR1: string;
      sk: string;
      r1: string;
      integrity: string;
      in60: string;
      mid18: string;
      sbsTrack: string;
      sbsLease: string;
    }>("fairplay.json");
    if (!g) return;

    const r2 = fromHex(g.r2);
    expect(toHex(dFunc(r2))).toBe(g.dask);

    const skr = buildSessionKeyR1(r2, goldenStream(g.skrSeed));
    expect(toHex(skr.sessionKeyR1)).toBe(g.sessionKeyR1);
    expect(toHex(skr.sk)).toBe(g.sk);
    expect(toHex(skr.r1)).toBe(g.r1);
    expect(toHex(skr.integrity)).toBe(g.integrity);

    const sbsTrack = generateSBSync(
      123456789012n,
      SYNC_TYPE_TRACK,
      fromHex(g.in60),
      fromHex(g.mid18),
      goldenStream(7),
      1700000000,
    );
    expect(toHex(sbsTrack)).toBe(g.sbsTrack);

    const sbsLease = generateSBSync(
      123456789012n,
      SYNC_TYPE_LEASE,
      fromHex(g.in60),
      fromHex(g.mid18),
      goldenStream(9),
      1700000000,
    );
    expect(toHex(sbsLease)).toBe(g.sbsLease);
  });
});
