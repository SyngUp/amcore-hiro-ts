import { describe, expect, it } from "vitest";
import { CookieJar } from "../../src/account/login.js";
import { makeProvisioningHardwareDigest } from "../../src/account/provisioning.js";
import { signSAPRequest } from "../../src/account/sap.js";
import { sha256 } from "../../src/crypto/sha256.js";
import { f1Digest20 } from "../../src/fairplay/guid-f1.generated.js";
import {
  DEFAULT_F2,
  androidClientInfo,
  androidDeviceModel,
  androidUserAgent,
  buildGUID,
  f2FromAndroidID,
  guidF2,
  hardwareHashFromAndroidID,
  identityFromUsername,
  verifyGUID,
} from "../../src/fairplay/identity.js";
import { toHex, utf8 } from "../../src/util/bytes.js";

describe("Hiro identity, GUID f1, provisioning, SAP, and CookieJar parity (zero-dep)", () => {
  it("matches Go f1Digest20 and BuildGUID vectors byte-for-byte", () => {
    const vectors = [
      {
        aid: "4b83c5e60a33f2d6",
        digest20: "2c3362d531abd4c8b7ad8024e64f1d0a63caf312",
        guid: "2c3362d531abd4c8b7ad8024e64f1d0a63ca.00000000000000.00000000000000.56630dc1f5028e.00000000000000.00000000000000",
      },
      {
        aid: "0000000000000000",
        digest20: "8b8b4e6a39ef24afd3bd1de82b7c0ccebfd0bc3f",
        guid: "8b8b4e6a39ef24afd3bd1de82b7c0ccebfd0.00000000000000.00000000000000.e6c2e29326a662.00000000000000.00000000000000",
      },
      {
        aid: "ffffffffffffffff",
        digest20: "d2acbf71a51822f7a3c82a5f91f1089d5ccd42aa",
        guid: "d2acbf71a51822f7a3c82a5f91f1089d5ccd.00000000000000.00000000000000.66b06ade021c3f.00000000000000.00000000000000",
      },
      {
        aid: "1234567890abcdef",
        digest20: "f7ac910086890f9e8e87bf596475f7555929ee19",
        guid: "f7ac910086890f9e8e87bf596475f7555929.00000000000000.00000000000000.368e44c8916e9c.00000000000000.00000000000000",
      },
      {
        aid: "deadbeefcafebabe",
        digest20: "1b3ab6cab41bc775742b2b664a973067b53062f9",
        guid: "1b3ab6cab41bc775742b2b664a973067b530.00000000000000.00000000000000.27116ee176270d.00000000000000.00000000000000",
      },
    ];
    for (const v of vectors) {
      expect(toHex(f1Digest20(v.aid))).toBe(v.digest20);
      expect(buildGUID(v.aid)).toBe(v.guid);
      expect(verifyGUID(v.guid, v.aid)).toBe(true);
    }
  });

  it("matches Go IdentityFromUsername vectors byte-for-byte with per-device F2 and legacy F2 preservation", () => {
    const vectors = [
      {
        user: "alice@example.com",
        aid: "0eb37c145f84e3a8",
        f1: "76263e599f02ef886032754b434efcafebfd",
        f4: "633f87b7520755",
        legacyGuid:
          "76263e599f02ef886032754b434efcafebfd.00000000000000.00000000000000.633f87b7520755.00000000000000.00000000000000",
        devID: "10bf36e7-bc51-3d0b-53f4-6dc45a6bfaa1",
        hwHash: "688c67e6d108e620ce9bb6575b733815b8c919fb",
      },
      {
        user: "test-user",
        aid: "a8191118ede3d7a1",
        f1: "cef574988d2d119376bae97c2e2bccf5367b",
        f4: "e6d7cc314d98a1",
        legacyGuid:
          "cef574988d2d119376bae97c2e2bccf5367b.00000000000000.00000000000000.e6d7cc314d98a1.00000000000000.00000000000000",
        devID: "4ce9a6cd-163e-e465-ad3b-0ad749342c00",
        hwHash: "b304eb5100c4e5d69a82bed523c3dca78290b15f",
      },
    ];
    const seenF2 = new Set<string>();
    for (const v of vectors) {
      const id = identityFromUsername(v.user);
      const wantF2 = f2FromAndroidID(v.aid);
      expect(wantF2).toHaveLength(14);
      expect(wantF2).not.toBe(DEFAULT_F2);
      seenF2.add(wantF2);
      const wantGuid = `${v.f1}.${wantF2}.00000000000000.${v.f4}.00000000000000.00000000000000`;
      expect(id.androidId).toBe(v.aid);
      expect(id.guid).toBe(wantGuid);
      expect(guidF2(id.guid)).toBe(wantF2);
      expect(id.deviceId).toBe(v.devID);
      expect(toHex(hardwareHashFromAndroidID(id.androidId))).toBe(v.hwHash);

      const legacy = identityFromUsername(v.user, DEFAULT_F2);
      expect(legacy.guid).toBe(v.legacyGuid);
    }
    expect(seenF2.size).toBe(vectors.length);

    const m = androidDeviceModel("4b83c5e60a33f2d6");
    expect(androidUserAgent("4b83c5e60a33f2d6")).toBe(
      `Music/6.0 Android/${m.osVersion} model/${m.model} build/${m.build} (dt:${m.dt})`,
    );
    expect(androidClientInfo("4b83c5e60a33f2d6")).toBe(
      `<${m.model}> <Android;${m.osVersion};${m.build}> <com.apple.AuthKit/1 (com.apple.android.music/6.0)>`,
    );
  });

  it("matches Go ProvisioningHardwareDigest vector", () => {
    const hw = Uint8Array.from({ length: 20 }, (_, i) => i);
    const dig = makeProvisioningHardwareDigest(hw);
    expect(toHex(dig)).toBe("449ecba50794c26b710a5a59f30e417159a2349e");
  });

  it("matches Go signSAPRequest vector", () => {
    const skey = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
    const snonce = Uint8Array.from({ length: 16 }, (_, i) => i + 17);
    const sblob = Uint8Array.from({ length: 448 }, (_, i) => (i * 7) & 0xff);
    const sig = signSAPRequest(skey, snonce, sblob, utf8("<plist>hello</plist>"));
    expect(toHex(sha256(sig))).toBe(
      "9d6006a26b66d9ee19eede664414c66f8c1d0448bd9f1846ad6336cabd9a41a9",
    );
  });

  it("matches Go CookieJar domain/path sorting behavior", () => {
    const jar = new CookieJar();
    const hdrs = new Map<string, string[]>([
      [
        "set-cookie",
        [
          "itspod=42; Domain=.apple.com; Path=/",
          "mz_at0-123=tokval; Domain=.itunes.apple.com; Path=/WebObjects",
        ],
      ],
    ]);
    jar.updateFromHeaders("https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps", hdrs);
    expect(jar.headerFor("https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps")).toBe(
      "mz_at0-123=tokval; itspod=42",
    );
  });
});
