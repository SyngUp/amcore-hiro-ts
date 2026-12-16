import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  classicKeybag,
  classicSeed,
  classicSeedExpand,
  classicSids,
} from "../../src/account/index.js";
import { adjustHardwareMixer, adjustHardwareSeed } from "../../src/account/provisioning-adjust.generated.js";
import * as authTables from "../../src/account/auth-tables.generated.js";
import * as adiTables from "../../src/account/adi-tables.generated.js";
import { f1Digest20 } from "../../src/fairplay/guid-f1.generated.js";
import {
  decodeAudioRk88,
  decodeTextRk88,
  d98ToK0,
  ivFromSinf2,
  parseSinf2DerMetadata,
  runAudioVm,
  runTextVm,
  runVideoVm,
  sinf2KeyId,
  sinf2TrackType,
} from "../../src/fairplay/classic.js";
import {
  decryptSBSync,
  generateSBSync,
} from "../../src/fairplay/primitives.js";
import { decryptClassicMp4, listClassicTrackHandlers } from "../../src/mp4/classic.js";
import { sha256 } from "../../src/crypto/sha256.js";
import { equal, fromHex, toHex, utf8 } from "../../src/util/bytes.js";

const vectorsPath = resolve(dirname(fileURLToPath(import.meta.url)), "../../goldens/py/vectors.json");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const V: any = JSON.parse(readFileSync(vectorsPath, "utf8"));

function streamBytes(label: string, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let off = 0;
  let ctr = 0;
  while (off < length) {
    const digest = sha256(utf8(`${label}#${ctr}`));
    const take = Math.min(digest.length, length - off);
    out.set(digest.subarray(0, take), off);
    off += take;
    ctr++;
  }
  return out;
}

describe("Python authoritative golden parity (Hiro@e3e24da + Kotone@daa2d1a)", () => {
  it("matches Kotone GUID F1 digest20 across fixed and random Android IDs", () => {
    for (const c of V.guid_f1) {
      expect(toHex(f1Digest20(c.aid))).toBe(c.digest20);
    }
    const batch = new Uint8Array(V.guid_f1_batch.count * 20);
    for (let i = 0; i < V.guid_f1_batch.count; i++) {
      const aid = toHex(streamBytes(`guid-batch-${i}`, 8));
      batch.set(f1Digest20(aid), i * 20);
    }
    expect(toHex(sha256(batch))).toBe(V.guid_f1_batch.digestSha256);
  });

  it("matches Hiro provisioning seed/mixer adjustment byte-for-byte", () => {
    for (const c of V.provisioning_adjust) {
      const state = fromHex(c.state);
      const output = fromHex(c.output);
      const params = fromHex(c.parameters);
      if (c.kind === "seed") adjustHardwareSeed(state, output, params);
      else adjustHardwareMixer(state, output, params);
      expect(toHex(state)).toBe(c.expectedState);
      expect(toHex(output)).toBe(c.expectedOutput);
    }
    const batch = V.provisioning_adjust_batch;
    const seedParts: Uint8Array[] = [];
    const mixParts: Uint8Array[] = [];
    for (let i = 0; i < batch.count; i++) {
      const state = streamBytes(`prov-seed-state-${i}`, 384);
      const params = streamBytes(`prov-seed-params-${i}`, 256);
      const output = streamBytes(`prov-seed-out-${i}`, 80 + (i * 17) % 177);
      adjustHardwareSeed(state, output, params);
      seedParts.push(state, output);
      const state2 = streamBytes(`prov-mix-state-${i}`, 384);
      const params2 = streamBytes(`prov-mix-params-${i}`, 256);
      const output2 = streamBytes(`prov-mix-out-${i}`, 80 + (i * 23) % 177);
      adjustHardwareMixer(state2, output2, params2);
      mixParts.push(state2, output2);
    }
    const cat = (parts: Uint8Array[]): Uint8Array => {
      const total = parts.reduce((n, p) => n + p.length, 0);
      const out = new Uint8Array(total);
      let off = 0;
      for (const p of parts) { out.set(p, off); off += p.length; }
      return out;
    };
    expect(toHex(sha256(cat(seedParts)))).toBe(batch.seedSha256);
    expect(toHex(sha256(cat(mixParts)))).toBe(batch.mixerSha256);
  });

  it("matches all folded static auth/ADI tables byte-for-byte", () => {
    const t = V.tables;
    expect(toHex(authTables.sapDecoderConstants)).toBe(t.sapDecoderConstants);
    expect(toHex(authTables.adiParamRequestData)).toBe(t.adiParamRequestData);
    expect(toHex(authTables.adiParamEndData)).toBe(t.adiParamEndData);
    expect(toHex(authTables.sapAESSBox)).toBe(t.sapAESSBox);
    expect(toHex(authTables.sapAESInvSBox)).toBe(t.sapAESInvSBox);
    expect(toHex(authTables.sapKeyMaterialMask)).toBe(t.sapKeyMaterialMask);
    expect(Array.from(authTables.sapInitialKeyStream)).toEqual(t.sapInitialKeyStream);
    expect(Array.from(authTables.sapKeyStreamCoeffs)).toEqual(t.sapKeyStreamCoeffs);
    expect(Array.from(authTables.sapMacOffsets)).toEqual(t.sapMacOffsets);
    expect(Array.from(authTables.sapMacRawSources)).toEqual(t.sapMacRawSources);
    expect(Array.from(authTables.sapPairSources)).toEqual(t.sapPairSources);
    expect(Array.from(authTables.sapPairOutputs)).toEqual(t.sapPairOutputs);
    expect(toHex(authTables.sapMacPairs)).toBe(t.sapMacPairs);
    expect(toHex(authTables.sapMacRows)).toBe(t.sapMacRows);
    expect(toHex(authTables.sapMacRcon)).toBe(t.sapMacRcon);
    expect(toHex(authTables.sapMacDivisors)).toBe(t.sapMacDivisors);
    expect(toHex(authTables.sapMacWidths)).toBe(t.sapMacWidths);
    expect(toHex(authTables.sapPairPermutation)).toBe(t.sapPairPermutation);
    expect(toHex(authTables.sapPayloadPadding)).toBe(t.sapPayloadPadding);
    expect(toHex(authTables.sapProfilePattern)).toBe(t.sapProfilePattern);
    expect(toHex(authTables.adiProvSeedWorkingBase)).toBe(t.adiProvSeedWorkingBase);
    expect(toHex(authTables.adiProvMixerWorkingBase)).toBe(t.adiProvMixerWorkingBase);
    expect(Array.from(adiTables.arithInitial)).toEqual(t.arithInitial);
    expect(Array.from(adiTables.arithRoundConsts)).toEqual(t.arithRoundConsts);
    expect(toHex(adiTables.seedCipher.key)).toBe(t.seedCipherKey);
    expect(toHex(adiTables.seedCipher.iv)).toBe(t.seedCipherIV);
    const store = fromHex(t.storeData);
    expect(toHex(adiTables.secondaryCipher.key)).toBe(toHex(store.subarray(0, 16)));
    expect(toHex(adiTables.secondaryCipher.iv)).toBe(toHex(store.subarray(16, 32)));
    expect(toHex(adiTables.secondaryCipher.whitening)).toBe(toHex(store.subarray(32, 48)));
    for (let i = 0; i < 4; i++) {
      expect(toHex(adiTables.secondaryCipher.outputMaps[i]!)).toBe(toHex(store.subarray(48 + i * 8, 56 + i * 8)));
    }
  });

  it("matches Classic SIDS device source, HMAC KDF, decrypt, and record decoding", () => {
    const c = V.classic_sids;
    const aid = c.androidId;
    expect(toHex(classicSids.encode(new Uint8Array(16)))).toBe(toHex(classicSids.encode(new Uint8Array(16))));
    const single = fromHex(c.snapshots.single);
    const fields = classicSids.deriveAccountFields(single, aid);
    expect(toHex(fields[0])).toBe(c.expected.singleX16);
    expect(toHex(fields[1])).toBe(c.expected.singleFields[0][1]);
    expect(toHex(classicSids.deriveX16(single, new Uint8Array(0), aid))).toBe(c.expected.singleX16);
    const full = fromHex(c.snapshots.full);
    const records = classicSids.deriveAccountRecords(full, aid).map((r) => r.map((f) => [toHex(f[0]), toHex(f[1])]));
    expect(records).toEqual(c.expected.fullRecords);
    const r2 = classicSids.deriveH3AccountFields(full, aid)!;
    expect([toHex(r2[0]), toHex(r2[1])]).toEqual(c.expected.fullRecord2);
    expect(classicSids.deriveH3AccountFields(fromHex(c.snapshots.partial), aid)).toBeNull();
    const dup = classicSids.deriveAccountRecords(fromHex(c.snapshots.dup), aid)
      .map((r) => r.map((f) => [toHex(f[0]), toHex(f[1])]));
    expect(dup).toEqual(c.expected.dupRecords);
    expect(() => classicSids.deriveAccountRecords(single, "ffffffffffffffff")).toThrow(/authentication failed/);
  });

  it("matches Classic media seed expander byte-for-byte", () => {
    for (const c of V.classic_seed_expand) {
      const got = classicSeedExpand.deriveSeed(
        fromHex(c.x16),
        fromHex(c.context),
        fromHex(c.key60),
        BigInt(c.meta10),
        BigInt(c.meta18),
      );
      expect(toHex(got)).toBe(c.expected);
    }
  });

  it("matches Classic VM #1/#2/#3, algebraic decoders, metadata, and MP4 decryption", () => {
    const vm = V.classic_vms;
    for (const c of vm.video) {
      expect(toHex(runVideoVm(fromHex(c.iv), fromHex(c.body), fromHex(c.seed)).data)).toBe(c.out);
    }
    for (const c of vm.audio) {
      expect(runAudioVm(fromHex(c.iv), fromHex(c.body), fromHex(c.seed)).rk88).toEqual(c.out);
    }
    for (const c of vm.text) {
      expect(runTextVm(fromHex(c.iv), fromHex(c.body), fromHex(c.seed)).rk88).toEqual(c.out);
    }
    expect(toHex(d98ToK0(fromHex(vm.d98_to_k0.d98)))).toBe(vm.d98_to_k0.key);
    expect(toHex(decodeAudioRk88(vm.decode_audio.rk88))).toBe(vm.decode_audio.out);
    expect(toHex(decodeTextRk88(vm.decode_text.rk88))).toBe(vm.decode_text.out);

    const syntheticFieldsX16 = new Uint8Array(Array.from({ length: 16 }, (_, i) => i));
    const syntheticContext = new Uint8Array(Array.from({ length: 384 }, (_, i) => (i * 7 + 3) & 0xff));
    const syntheticMid = new Uint8Array(Array.from({ length: 60 }, (_, i) => i));
    for (const [label, c] of Object.entries(vm.sinf2_metadata) as Array<[string, any]>) {
      const blob = fromHex(c.blob);
      expect(toHex(sinf2KeyId(blob) ?? new Uint8Array())).toBe(c.keyId);
      expect(sinf2TrackType(blob)).toBe(c.trackType);
      if (c.iv) expect(toHex(ivFromSinf2(blob))).toBe(c.iv);
      const meta = parseSinf2DerMetadata(blob);
      expect(meta.isPkcs7).toBe(label.startsWith("pkcs7"));
      const [m10, m18] = classicSeed.parseSinf2Metadata(blob);
      expect(m10.toString()).toBe(c.meta10);
      expect(m18.toString()).toBe(c.meta18);
      const seed = classicSeed.deriveSeedForAccountFields(syntheticFieldsX16, syntheticContext, syntheticMid, blob);
      expect(toHex(seed)).toBe(c.seed);
      void label;
    }

    const mp4 = vm.mp4_classic;
    const keys: Record<string, [Uint8Array, Uint8Array]> = {};
    for (const [k, [key, iv]] of Object.entries(mp4.keys) as Array<[string, [string, string]]>) {
      keys[k] = [fromHex(key), fromHex(iv)];
    }
    const res = decryptClassicMp4(fromHex(mp4.enc), keys);
    expect(toHex(res.data)).toBe(mp4.pt);
    expect(res.stats.tracks_decrypted).toEqual(mp4.stats.tracks_decrypted);
    expect(res.stats.boxes_patched).toEqual(mp4.stats.boxes_patched);
    expect(listClassicTrackHandlers(fromHex(mp4.enc))).toEqual(mp4.handlers);
    const resP = decryptClassicMp4(fromHex(mp4.p608.enc), { audio: keys.audio! });
    expect(toHex(resP.data)).toBe(mp4.p608.pt);
    expect(resP.stats.tracks_decrypted).toEqual(mp4.p608.stats.tracks_decrypted);
    expect(resP.stats.boxes_patched).toEqual(mp4.p608.stats.boxes_patched);
  });

  it("matches Classic keybag x16/run439/decrypt408 and full subKeyBag round-trip", () => {
    const c = V.classic_keybag;
    for (const [inp, out] of c.x16Vectors) expect(toHex(classicKeybag.x16FromTraw(fromHex(inp)))).toBe(out);
    for (const [inp, out] of c.run439Vectors) expect(toHex(classicKeybag.run439(fromHex(inp)))).toBe(out);
    const keySeq = fromHex("000102030405060708090a0b0c0d0e0f");
    for (const [ct, out] of c.decrypt408Vectors) {
      expect(toHex(classicKeybag.decrypt408(fromHex(ct), keySeq))).toBe(out);
    }
    const plain = fromHex(c.plain);
    const mid18 = fromHex(c.mid18);
    const traw = classicKeybag.trawFromSbsync(plain, mid18);
    expect(toHex(traw)).toBe(c.traw);
    expect(toHex(classicKeybag.x16FromTraw(traw))).toBe(c.xraw);
    const result = classicKeybag.decryptSubkeyBag(fromHex(c.bag), plain, BigInt(c.dsid), mid18);
    expect(toHex(result.h2)).toBe(c.h2);
    expect(toHex(result.h3)).toBe(c.h3);
    expect(toHex(result.inr)).toBe(c.inr);
    expect(toHex(result.Y)).toBe(c.Y);
    expect(toHex(result.Xraw)).toBe(c.xraw);
    const fields = classicKeybag.deriveH3AccountFields(result.h3, "0123456789abcdef")!;
    expect([toHex(fields[0]), toHex(fields[1])]).toEqual(c.h3Fields);
  });

  it("matches 628B bootstrap and 708B sbsync generation/decryption", () => {
    const c = V.sbsync;
    const dsid = BigInt(c.dsid);
    const in60 = fromHex(c.in60);
    const mid18 = fromHex(c.mid18);
    const ctx = fromHex(c.context);
    const tlv8 = new Uint8Array(Array.from({ length: 48 }, (_, i) => i));
    const pads628 = [12, 8, 12, 12, 12, 8, 4, 12, 16, 16, 15, 8, 16, 12]
      .map((len, i) => new Uint8Array(len).fill(i + 1));
    const pads708 = [12, 8, 12, 12, 12, 8, 4, 12, 16, 16, 9, 8, 16, 4]
      .map((len, i) => new Uint8Array(len).fill(i + 1));
    const p628 = generateSBSync(dsid, 302, in60, mid18, undefined, 1796534400, {
      context: ctx,
      timestamp: 1796534400,
      nonce4: fromHex("01020304"),
      tlv8,
      tlvPads: pads628,
      bootstrap: true,
    });
    expect(toHex(p628)).toBe(c.p628);
    const tlv9 = new Uint8Array(16);
    const tlv10 = new Uint8Array(Array.from({ length: 103 }, (_, i) => i));
    const p708 = generateSBSync(dsid, 302, in60, mid18, undefined, 1796534400, {
      context: ctx,
      timestamp: 1796534400,
      nonce4: fromHex("01020304"),
      tlv8,
      tlv9,
      tlv10,
      tlv11: fromHex("000000006b3c4334"),
      tlvPads: pads708,
      bootstrap: false,
    });
    expect(toHex(p708)).toBe(c.p708);
    const d628 = decryptSBSync(fromHex(c.p628), dsid, mid18);
    expect(d628.macOk).toBe(true);
    expect(d628.headerOk).toBe(true);
    expect(toHex(d628.plaintext)).toBe(c.plain628);
    const d708 = decryptSBSync(fromHex(c.p708), dsid, mid18);
    expect(d708.macOk).toBe(true);
    expect(toHex(d708.plaintext)).toBe(c.plain708);
    expect(equal(d628.plaintext, fromHex(c.plain628))).toBe(true);
  });
});
