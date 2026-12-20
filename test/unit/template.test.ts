import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  TemplateError,
  formatCompactAesCbc,
  parseTemplate,
} from "../../src/fairplay/index.js";
import { fromHex, toB64, toHex } from "../../src/util/bytes.js";

const fixturesDir = join(dirname(fileURLToPath(import.meta.url)), "..", "fixtures");

describe("fairplay remote wrapper template extraction", () => {
  it("extracts golden x86 white-box template identically to amcore-hiro-go and decrypts golden sample", () => {
    const raw = readFileSync(join(fixturesDir, "track_1720704575_s1.json"), "utf8");
    const ct = new Uint8Array(readFileSync(join(fixturesDir, "track_1720704575_s1.ct")));
    const pt = new Uint8Array(readFileSync(join(fixturesDir, "track_1720704575_s1.pt")));

    const parsed = parseTemplate(raw);
    expect(toHex(parsed.key)).toBe("17cf7782f909c3c6d548f86913f571d3");
    expect(toHex(parsed.iv)).toBe("71d720fa09de4494726493168c7dc392");

    const sample = new Uint8Array(ct);
    parsed.decryptSample(sample);
    expect(sample).toEqual(pt);

    const compact = parsed.toCompactPayload();
    expect(compact.arch).toBe("aes128cbc");
    expect(compact.key).not.toContain("=");
    expect(compact.iv).not.toContain("=");
    const roundtripped = parseTemplate(JSON.stringify(compact));
    expect(roundtripped.key).toEqual(parsed.key);
    expect(roundtripped.iv).toEqual(parsed.iv);

    // Additive Rinha metadata fields must be ignored.
    const enriched = JSON.parse(raw) as Record<string, unknown>;
    enriched.device_id = "0123456789abcdef";
    enriched.contentKey = toB64(new Uint8Array(468));
    const parsedEnriched = parseTemplate(enriched);
    expect(parsedEnriched.key).toEqual(parsed.key);
    expect(parsedEnriched.iv).toEqual(parsed.iv);
  });

  it("parses compact aes128cbc and additive aesKey/aesIv payloads", () => {
    const key = fromHex("000102030405060708090a0b0c0d0e0f");
    const iv = fromHex("101112131415161718191a1b1c1d1e1f");

    const canonical = formatCompactAesCbc(key, iv);
    const k1 = parseTemplate(JSON.stringify(canonical));
    expect(k1.key).toEqual(key);
    expect(k1.iv).toEqual(iv);

    const additive = JSON.stringify({
      adamId: "1",
      aesKey: toB64(key),
      aesIv: toB64(iv),
      device_id: "abc",
    });
    const k2 = parseTemplate(additive);
    expect(k2.key).toEqual(key);
    expect(k2.iv).toEqual(iv);
  });

  it("fails closed on corrupted white-box templates", () => {
    const bad = JSON.stringify({
      ctx: toB64(new Uint8Array(0x8000)),
      state: toB64(new Uint8Array(0x2000)),
      rcx: "0x1",
    });
    expect(() => parseTemplate(bad)).toThrowError(TemplateError);
    try {
      parseTemplate(bad);
    } catch (err) {
      expect(err).toBeInstanceOf(TemplateError);
      expect((err as TemplateError).code).toBe("extract_failed");
    }
  });
});
