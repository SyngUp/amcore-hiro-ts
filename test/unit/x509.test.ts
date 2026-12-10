import { describe, expect, it } from "vitest";
import { sha256 } from "../../src/crypto/index.js";
import { selectNodeHttpsAgent } from "../../src/net/node-http.js";
import {
  APPLE_ROOT_CAS_PEM,
  APPLE_ROOT_CA_G2_PEM,
  APPLE_ROOT_CA_G3_PEM,
  APPLE_ROOT_CA_PEM,
  PUBLIC_ROOT_CAS_PEM,
  annotateGsaTlsError,
  assertGsaRedirectTarget,
  isAppleGsaHost,
  isAppleHost,
} from "../../src/net/root-cas.js";
import { matchHostname, parseCertificate, pemToDer, type ParsedCert } from "../../src/net/x509.js";
import { toHex } from "../../src/util/bytes.js";

function stubCert(sanDnsNames: string[], commonNames: string[] = []): ParsedCert {
  return {
    der: new Uint8Array(),
    tbsBytes: new Uint8Array(),
    sigAlgOid: "",
    sigAlgNode: {} as never,
    sigBytes: new Uint8Array(),
    issuerBytes: new Uint8Array(),
    subjectBytes: new Uint8Array(),
    notBeforeMs: 0,
    notAfterMs: Number.MAX_SAFE_INTEGER,
    spkiBytes: new Uint8Array(),
    keyAlgOid: "",
    sanDnsNames,
    commonNames,
    isCA: false,
  };
}

describe("x509 root bundle and hostname matching", () => {
  it("parses all embedded DigiCert + Apple Root CAs (G1/G2/G3) cleanly", () => {
    expect(APPLE_ROOT_CAS_PEM).toEqual([APPLE_ROOT_CA_PEM, APPLE_ROOT_CA_G2_PEM, APPLE_ROOT_CA_G3_PEM]);

    const expectedAppleFingerprints = [
      "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024",
      "c2b9b042dd57830e7d117dac55ac8ae19407d38e41d88f3215bc3a890444a050",
      "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179",
    ];
    for (let i = 0; i < APPLE_ROOT_CAS_PEM.length; i++) {
      const der = pemToDer(APPLE_ROOT_CAS_PEM[i]!);
      expect(toHex(sha256(der))).toBe(expectedAppleFingerprints[i]);
      const cert = parseCertificate(der);
      expect(cert.isCA).toBe(true);
      expect(cert.issuerBytes).toEqual(cert.subjectBytes);
      expect(cert.notAfterMs).toBeGreaterThan(Date.now());
      expect(cert.commonNames[0]).toMatch(/^Apple Root CA/);
    }

    const all = [...PUBLIC_ROOT_CAS_PEM, ...APPLE_ROOT_CAS_PEM];
    expect(all.length).toBeGreaterThanOrEqual(7);
    for (const pem of all) {
      const cert = parseCertificate(pemToDer(pem));
      expect(cert.spkiBytes.byteLength).toBeGreaterThan(60);
      expect(cert.isCA).toBe(true);
      expect(cert.notAfterMs).toBeGreaterThan(Date.now());
      expect(cert.commonNames.length).toBeGreaterThan(0);
    }
  });

  it("scopes Apple GSA/GSD hosts, redirects, TLS error annotations, and Node HTTPS agents", () => {
    expect(isAppleGsaHost("gsa.apple.com")).toBe(true);
    expect(isAppleGsaHost("GSA.APPLE.COM.")).toBe(true);
    expect(isAppleGsaHost("gsas.apple.com")).toBe(true);
    expect(isAppleGsaHost("gsd.apple.com")).toBe(true);
    expect(isAppleGsaHost("GSD.APPLE.COM.")).toBe(true);
    expect(isAppleGsaHost("sub.gsa.apple.com")).toBe(true);
    expect(isAppleGsaHost("p01.gsd.apple.com")).toBe(true);
    expect(isAppleGsaHost("notgsa.apple.com")).toBe(false);
    expect(isAppleGsaHost("notgsd.apple.com")).toBe(false);
    expect(isAppleGsaHost("gsa.apple.com.evil.com")).toBe(false);
    expect(isAppleGsaHost("gsd.apple.com.evil.com")).toBe(false);
    expect(isAppleGsaHost("init.itunes.apple.com")).toBe(false);

    expect(isAppleHost("apple.com")).toBe(true);
    expect(isAppleHost("play.itunes.apple.com.")).toBe(true);
    expect(isAppleHost("evilapple.com")).toBe(false);

    expect(assertGsaRedirectTarget("https://gsas.apple.com/grandslam/GsService2").hostname).toBe("gsas.apple.com");
    expect(assertGsaRedirectTarget("https://gsd.apple.com/grandslam/MidService/startMachineProvisioning").hostname).toBe("gsd.apple.com");
    expect(() => assertGsaRedirectTarget("http://gsa.apple.com/grandslam/GsService2")).toThrow(/refusing GSA redirect/);
    expect(() => assertGsaRedirectTarget("http://gsd.apple.com/grandslam/MidService/startMachineProvisioning")).toThrow(/refusing GSA redirect/);
    expect(() => assertGsaRedirectTarget("https://play.itunes.apple.com/x")).toThrow(/refusing GSA redirect/);
    expect(() => assertGsaRedirectTarget("https://evil.example.com/x")).toThrow(/refusing GSA redirect/);

    const tlsErr = Object.assign(new Error("unable to verify the first certificate"), {
      code: "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
    });
    expect(annotateGsaTlsError(tlsErr).message).toContain("Apple GSA private root CA verification failed");
    const otherErr = new Error("connection reset");
    expect(annotateGsaTlsError(otherErr)).toBe(otherErr);

    const gsaAgent = selectNodeHttpsAgent("gsa.apple.com");
    const gsdAgent = selectNodeHttpsAgent("gsd.apple.com");
    const publicAgent = selectNodeHttpsAgent("play.itunes.apple.com");
    expect(gsaAgent).toBe(gsdAgent);
    expect(gsaAgent).not.toBe(publicAgent);
    expect(Array.isArray(gsaAgent.options.ca)).toBe(true);
    expect(gsaAgent.options.ca).toContain(APPLE_ROOT_CA_PEM);
    expect(gsaAgent.options.ca).toContain(APPLE_ROOT_CA_G2_PEM);
    expect(gsaAgent.options.ca).toContain(APPLE_ROOT_CA_G3_PEM);
    expect(publicAgent.options.ca).toBeUndefined();
  });

  it("matches exact and single-label wildcard DNS SANs per RFC 6125", () => {
    const cert = stubCert(["*.itunes.apple.com", "gsa.apple.com"]);
    expect(matchHostname("play.itunes.apple.com", cert)).toBe(true);
    expect(matchHostname("PLAY.ITUNES.APPLE.COM", cert)).toBe(true);
    expect(matchHostname("gsa.apple.com", cert)).toBe(true);
    expect(matchHostname("itunes.apple.com", cert)).toBe(false);
    expect(matchHostname("a.b.itunes.apple.com", cert)).toBe(false);
    expect(matchHostname("evil.example.com", cert)).toBe(false);
  });
});
