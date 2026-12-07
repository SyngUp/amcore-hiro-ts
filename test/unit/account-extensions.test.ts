import { describe, expect, it } from "vitest";
import {
  buildSignedActionsPayload,
  classifySessionFailure,
  formatRemoveSlotUrl,
  isApiTokenFresh,
  isDeviceLimitDoc,
  parseDeviceSlotsResponse,
  parseJwtExp,
  resolveDeviceSlotUrls,
  resolveStorePod,
} from "../../src/account/index.js";
import { fromUtf8, toB64, utf8 } from "../../src/util/bytes.js";

function makeJwt(payload: Record<string, unknown>): string {
  const hdr = toB64(utf8(JSON.stringify({ alg: "ES256", typ: "JWT" }))).replace(/=+$/, "");
  const body = toB64(utf8(JSON.stringify(payload))).replace(/=+$/, "");
  return `${hdr}.${body}.sig`;
}

describe("account extensions: AMP token helpers, session classification, remote device slots", () => {
  it("parses JWT exp and checks freshness with skew", () => {
    const now = 1_800_000_000;
    const fresh = makeJwt({ exp: now + 600 });
    const stale = makeJwt({ exp: now + 100 });
    expect(parseJwtExp(fresh)).toBe(now + 600);
    expect(isApiTokenFresh(fresh, undefined, now, 300)).toBe(true);
    expect(isApiTokenFresh(stale, undefined, now, 300)).toBe(false);
    expect(isApiTokenFresh("", undefined, now, 300)).toBe(false);
  });

  it("builds signed-actions payload matching amcore-hiro-go bag spec order", () => {
    const payload = buildSignedActionsPayload(
      undefined,
      "https://sf-api-token-service.itunes.apple.com/apiToken?clientId=musicAndroid&version=1",
      {
        "X-Apple-Store-Front": " 143462-9,29 ",
        "X-Apple-AMD-M": "mid-val",
        "X-Dsid": "99887766",
      },
    );
    expect(fromUtf8(payload)).toBe("143462-9,29mid-val99887766musicAndroid");
  });

  it("classifies session expiry vs non-expired service codes (3058 / 3077)", () => {
    expect(isDeviceLimitDoc({ failureType: "3058" })).toBe(true);
    expect(classifySessionFailure(200, { failureType: "3058" })).toBeNull();
    expect(classifySessionFailure(200, { failureType: "2034" })?.expired).toBe(true);
    expect(classifySessionFailure(401)?.expired).toBe(true);
  });

  it("resolves pod-routed device slot URLs and parses/sorts slot responses", () => {
    const pod = resolveStorePod({
      dsid: "1",
      passwordToken: "t",
      cookies: [{ name: "itspod", value: "42" }],
    });
    expect(pod).toBe("42");

    const { listUrl, removeTemplate } = resolveDeviceSlotUrls(pod);
    expect(listUrl).toBe("https://p42-buy.itunes.apple.com/account/v1/devices/manageDevicesSlotInfo");
    expect(formatRemoveSlotUrl(removeTemplate, "abc.def")).toBe(
      "https://p42-buy.itunes.apple.com/account/v1/devices/removeDeviceSlot/abc.def",
    );
    expect(() => formatRemoveSlotUrl(removeTemplate, "bad/guid")).toThrow(/invalid URL/);

    const respBody = utf8(
      JSON.stringify({
        devicesSlotInfo: [
          { guid: "g-old", deviceName: "Old", registerDate: "2024-01-01", isUnlinkDisabled: false },
          { guid: "g-cur", deviceName: "Pixel 8", registerDate: "2026-12-01", isUnlinkDisabled: true, daysRemaining: 85 },
        ],
      }),
    );
    const slots = parseDeviceSlotsResponse(200, respBody, new Set(["g-cur"]));
    expect(slots).toHaveLength(2);
    expect(slots[0]!.guid).toBe("g-cur");
    expect(slots[0]!.isCurrentDevice).toBe(true);
    expect(slots[0]!.removable).toBe(false);
    expect(slots[1]!.guid).toBe("g-old");
    expect(slots[1]!.removable).toBe(true);

    expect(() =>
      parseDeviceSlotsResponse(200, utf8(JSON.stringify({ failureType: "5008" })), new Set()),
    ).toThrow(/fresh authentication/);
  });
});
