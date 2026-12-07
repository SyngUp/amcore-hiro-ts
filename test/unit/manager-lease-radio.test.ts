import { describe, expect, it } from "vitest";
import {
  KeyStore,
  Manager,
  createFairPlayKey,
  encodeRadioPlayParams,
  extractRadioCertUrl,
  isLeaseExpired,
  isRadioKeyUri,
  leaseNeedsRenew,
  normalizeStationId,
  stopLease,
  validateLeaseDoc,
  type LeaseState,
} from "../../src/index.js";
import type { HttpClient } from "../../src/net/http.js";
import { MemoryStateStore } from "../../src/store/memory.js";
import type { DeviceProfileFile, StoreSessionFile } from "../../src/store/types.js";

const stubHttp: HttpClient = {
  async do(req) {
    throw new Error(`unexpected network call: ${req.url}`);
  },
};

function stubDevice(guid: string): DeviceProfileFile {
  return {
    android_id: "4b83c5e60a33f2d6",
    device_id: "10bf36e7-bc51-3d0b-53f4-6dc45a6bfaa1",
    store_guid: "00112233445566778899aabbccddeeff0011",
    guid,
    storefront: "143462-9,29",
    state: {
      profile: "0xffffffffffffffff",
      profile_data: "00".repeat(60),
      secondary: "00".repeat(272),
      encrypted_seed: "00".repeat(32),
      extra_data: "",
    },
  };
}

function stubSession(dsid: string): StoreSessionFile {
  return {
    dsid,
    passwordToken: "tok",
    storefront: "143462-9,29",
  };
}

describe("Layer 2 root engine: KeyStore, Lease, Radio, Manager", () => {
  it("deduplicates concurrent KeyStore loads via single-flight and supports eviction", async () => {
    const ks = new KeyStore();
    let loads = 0;
    const loader = async () => {
      loads++;
      await new Promise((r) => setTimeout(r, 15));
      return createFairPlayKey(new Uint8Array(16).fill(1), new Uint8Array(16).fill(2), "skd://k1");
    };
    const [a, b, c] = await Promise.all([
      ks.getOrFetch("acc1", "skd://k1", loader),
      ks.getOrFetch("acc1", "skd://k1", loader),
      ks.getOrFetch("acc1", "skd://k1", loader),
    ]);
    expect(loads).toBe(1);
    expect(a.key).toEqual(b.key);
    expect(b.iv).toEqual(c.iv);

    await ks.evict("acc1", "skd://k1");
    expect(await ks.get("acc1", "skd://k1")).toBeUndefined();
  });

  it("validates subscription leases, renewal buffers, local stop, and 3058 errors", () => {
    const ok = validateLeaseDoc(
      {
        "m-allowed": true,
        leaseDurationInSeconds: 300,
        offlineSlotAvailable: true,
        subKeyBag: "AQIDBA==",
      },
      "lease-start",
    );
    expect(ok.durationMs).toBe(300_000);
    expect(ok.offlineSlotAvailable).toBe(true);
    expect(ok.subKeyBag).toEqual(new Uint8Array([1, 2, 3, 4]));

    const now = 1_700_000_000_000;
    const lease: LeaseState = {
      guid: "g",
      active: true,
      startedAtMs: now,
      renewedAtMs: now,
      durationMs: 300_000,
      expiresAtMs: now + 300_000,
      renewCount: 0,
    };
    expect(isLeaseExpired(lease, now + 100_000)).toBe(false);
    expect(leaseNeedsRenew(lease, now + 200_000, 60_000)).toBe(false);
    expect(leaseNeedsRenew(lease, now + 245_000, 60_000)).toBe(true);
    stopLease(lease, now + 250_000);
    expect(isLeaseExpired(lease, now + 250_000)).toBe(true);
    expect(lease.stopMode).toBe("local");

    expect(() => validateLeaseDoc({ failureType: "3058" }, "lease-start")).toThrow(/3058/);
  });

  it("normalizes live radio station IDs, key URIs, playParams, and cert URLs", () => {
    expect(normalizeStationId("978194965")).toEqual({ stationId: "ra.978194965", storefront: "" });
    expect(normalizeStationId("ra.978194965")).toEqual({ stationId: "ra.978194965", storefront: "" });
    expect(normalizeStationId("https://music.apple.com/jp/station/apple-music-1/ra.978194965")).toEqual({
      stationId: "ra.978194965",
      storefront: "jp",
    });
    expect(isRadioKeyUri("skd://linear/abc")).toBe(true);
    expect(isRadioKeyUri("skd://itunes.apple.com/123")).toBe(false);
    expect(encodeRadioPlayParams({ id: "ra.1", isLive: true, kind: "radioStation" })).toBe(
      "id=ra.1&isLive=true&kind=radioStation&keyFormat=web",
    );
    expect(extractRadioCertUrl({ fairPlayKeyCertificateUrl: "https://s.mzstatic.com/cert.der" })).toBe(
      "https://s.mzstatic.com/cert.der",
    );
  });

  it("manages multi-account registry, selector routing, persistence, and export/import", async () => {
    const stateStore = new MemoryStateStore();
    const mgr = await Manager.open({ http: stubHttp, stateStore });

    const jp = await mgr.importAccount({
      device: stubDevice("111111111111111111111111111111111111.00000000000000.00000000000000.00000000000000.00000000000000.00000000000000"),
      session: stubSession("1001"),
      username: "jp@example.com",
      region: "jp",
    });
    const us = await mgr.importAccount({
      device: stubDevice("222222222222222222222222222222222222.00000000000000.00000000000000.00000000000000.00000000000000.00000000000000"),
      session: stubSession("2002"),
      username: "us@example.com",
      region: "us",
    });

    expect(mgr.listAccounts()).toHaveLength(2);
    expect(mgr.client().session.dsid).toBe("1001"); // default = first imported
    expect(mgr.client("us").session.dsid).toBe("2002");
    expect(mgr.client("us@example.com").session.dsid).toBe("2002");
    expect(mgr.client(us.id).session.dsid).toBe("2002");

    // Reload from StateStore persists accounts and default selection.
    await mgr.setDefaultAccount("us");
    const mgr2 = await Manager.open({ http: stubHttp, stateStore });
    expect(mgr2.client().session.dsid).toBe("2002");

    const exported = mgr2.exportAccount("jp");
    expect(exported.session.dsid).toBe("1001");

    await mgr2.removeAccount(jp.id);
    expect(mgr2.listAccounts()).toHaveLength(1);
  });
});
