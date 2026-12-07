import { describe, expect, it } from "vitest";
import { APPLE_ROOT_CA_PEM, PUBLIC_ROOT_CAS_PEM } from "../../src/net/root-cas.js";
import { matchHostname, parseCertificate, pemToDer, type ParsedCert } from "../../src/net/x509.js";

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
  it("parses all embedded DigiCert + Apple Root CAs cleanly", () => {
    const all = [...PUBLIC_ROOT_CAS_PEM, APPLE_ROOT_CA_PEM];
    expect(all.length).toBeGreaterThanOrEqual(5);
    for (const pem of all) {
      const cert = parseCertificate(pemToDer(pem));
      expect(cert.spkiBytes.byteLength).toBeGreaterThan(60);
      expect(cert.isCA).toBe(true);
      expect(cert.notAfterMs).toBeGreaterThan(Date.now());
      expect(cert.commonNames.length).toBeGreaterThan(0);
    }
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
