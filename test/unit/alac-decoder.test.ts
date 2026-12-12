import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { decodeAlacPacketPrefix } from "../../src/mp4/alac-conceal.js";
import {
  extractAlacParamsFromInit,
  inspectAlacPacket,
  isAlacCleanTerminator,
  repairAlacSampleInPlace,
} from "../../src/mp4/alacfix.js";
import { findChild } from "../../src/mp4/box.js";
import { PureTsAlacDecoder } from "../../src/player/alac-decoder.js";
import { u32be } from "../../src/util/bytes.js";

const tmpDir = mkdtempSync(join(tmpdir(), "amcore-alac-test-"));
afterAll(() => {
  rmSync(tmpDir, { recursive: true, force: true });
});

function hasFfmpeg(): boolean {
  try {
    execFileSync("ffmpeg", ["-version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

/** Parses sample table from a standard progressive M4A to extract every raw ALAC packet. */
function extractM4aSamples(m4a: Uint8Array): Uint8Array[] {
  const moov = findChild(m4a, 0, m4a.length, "moov")!;
  const trak = findChild(m4a, moov.dataStart, moov.end, "trak")!;
  const mdia = findChild(m4a, trak.dataStart, trak.end, "mdia")!;
  const minf = findChild(m4a, mdia.dataStart, mdia.end, "minf")!;
  const stbl = findChild(m4a, minf.dataStart, minf.end, "stbl")!;
  const stsz = findChild(m4a, stbl.dataStart, stbl.end, "stsz")!;
  const stsc = findChild(m4a, stbl.dataStart, stbl.end, "stsc")!;
  const stco = findChild(m4a, stbl.dataStart, stbl.end, "stco")!;

  const uniformSize = u32be(m4a, stsz.dataStart + 4);
  const sampleCount = u32be(m4a, stsz.dataStart + 8);
  const sizes: number[] = [];
  for (let i = 0; i < sampleCount; i++) {
    sizes.push(uniformSize || u32be(m4a, stsz.dataStart + 12 + i * 4));
  }

  const chunkCount = u32be(m4a, stco.dataStart + 4);
  const chunkOffsets: number[] = [];
  for (let i = 0; i < chunkCount; i++) {
    chunkOffsets.push(u32be(m4a, stco.dataStart + 8 + i * 4));
  }

  const stscCount = u32be(m4a, stsc.dataStart + 4);
  const stscEntries: Array<{ firstChunk: number; spc: number }> = [];
  for (let i = 0; i < stscCount; i++) {
    stscEntries.push({
      firstChunk: u32be(m4a, stsc.dataStart + 8 + i * 12),
      spc: u32be(m4a, stsc.dataStart + 12 + i * 12),
    });
  }

  const samples: Uint8Array[] = [];
  let sIdx = 0;
  for (let c = 0; c < chunkCount && sIdx < sampleCount; c++) {
    let spc = 1;
    for (let e = stscEntries.length - 1; e >= 0; e--) {
      if (c + 1 >= stscEntries[e]!.firstChunk) {
        spc = stscEntries[e]!.spc;
        break;
      }
    }
    let off = chunkOffsets[c]!;
    for (let k = 0; k < spc && sIdx < sampleCount; k++) {
      const sz = sizes[sIdx++]!;
      samples.push(m4a.subarray(off, off + sz));
      off += sz;
    }
  }
  return samples;
}

/**
 * Generates deterministic multi-regime PCM (sine sweep + multi-tone + pure silence for zero-run +
 * high-amplitude uncorrelated noise for escape frames) and writes a PCM WAV file.
 */
function writeTestWav(path: string, sampleRate: number, channels: number, bitDepth: 16 | 24, totalFrames: number): Int32Array[] {
  const planes = Array.from({ length: channels }, () => new Int32Array(totalFrames));
  const maxAmp = bitDepth === 24 ? 0x700000 : 0x7000;
  let prng = 0x12345678;
  const nextRand = () => {
    prng = (Math.imul(prng, 1664525) + 1013904223) >>> 0;
    return (prng / 0xffffffff) * 2 - 1;
  };

  for (let i = 0; i < totalFrames; i++) {
    const t = i / sampleRate;
    for (let ch = 0; ch < channels; ch++) {
      let v = 0;
      if (i >= 4096 && i < 6144) {
        // Pure silence block (exercises adaptive Golomb-Rice zero-run compression)
        v = 0;
      } else if (i >= 8192 && i < 12288) {
        // Full-scale broadband noise (exercises high-residual / uncompressed escape frames)
        v = Math.round(nextRand() * maxAmp);
      } else {
        // Harmonic + chirp + stereo difference (exercises LPC orders + mid-side decorrelation)
        const f1 = ch === 0 ? 440 : 554.37;
        const f2 = 1320 + 600 * Math.sin(2 * Math.PI * 1.5 * t);
        const s = 0.45 * Math.sin(2 * Math.PI * f1 * t) + 0.35 * Math.sin(2 * Math.PI * f2 * t);
        v = Math.round(s * maxAmp);
      }
      planes[ch]![i] = v;
    }
  }

  const bytesPerSample = bitDepth / 8;
  const dataBytes = totalFrames * channels * bytesPerSample;
  const wav = new Uint8Array(44 + dataBytes);
  const dv = new DataView(wav.buffer);
  wav.set([0x52, 0x49, 0x46, 0x46], 0); // RIFF
  dv.setUint32(4, 36 + dataBytes, true);
  wav.set([0x57, 0x41, 0x56, 0x45], 8); // WAVE
  wav.set([0x66, 0x6d, 0x74, 0x20], 12); // fmt 
  dv.setUint32(16, 16, true);
  dv.setUint16(20, 1, true); // PCM
  dv.setUint16(22, channels, true);
  dv.setUint32(24, sampleRate, true);
  dv.setUint32(28, sampleRate * channels * bytesPerSample, true);
  dv.setUint16(32, channels * bytesPerSample, true);
  dv.setUint16(34, bitDepth, true);
  wav.set([0x64, 0x61, 0x74, 0x61], 36); // data
  dv.setUint32(40, dataBytes, true);

  let pos = 44;
  for (let i = 0; i < totalFrames; i++) {
    for (let ch = 0; ch < channels; ch++) {
      const s = planes[ch]![i]!;
      if (bitDepth === 16) {
        dv.setInt16(pos, s, true);
        pos += 2;
      } else {
        wav[pos++] = s & 0xff;
        wav[pos++] = (s >> 8) & 0xff;
        wav[pos++] = (s >> 16) & 0xff;
      }
    }
  }
  writeFileSync(path, wav);
  return planes;
}

it.each(["apple", "ffmpeg"])("decodes %s coded 0xffff after a zero run without repair", (encoder) => {
  // Raw packets from Apple's alacconvert (c38887c5) and FFmpeg 9.0.2.
  const packet = readFileSync(new URL(`../fixtures/${encoder}-rice-ffff.alac`, import.meta.url));
  const params = {
    maxSamplesPerFrame: 4096, sampleSize: 16, channels: 2, sampleRate: 44100,
    riceHistoryMult: 40, riceInitialHistory: 10, riceLimit: 14,
  };
  const left = Int32Array.from({ length: 4096 }, (_, i) => encoder === "apple" ? i : (i % 2) * 100);
  const right = left.slice();
  left[1] = 16384;
  right[1] = -16384;

  expect(isAlacCleanTerminator(inspectAlacPacket(packet, params))).toBe(true);
  expect(isAlacCleanTerminator(inspectAlacPacket(packet.subarray(0, -1), params))).toBe(false);
  if (encoder === "ffmpeg") {
    const dirty = Uint8Array.from(packet);
    dirty[dirty.length - 1] = dirty[dirty.length - 1]! | 1;
    expect(isAlacCleanTerminator(inspectAlacPacket(dirty, params))).toBe(false);
  }
  expect(repairAlacSampleInPlace(packet, params)).toBe(false);
  const prefix = decodeAlacPacketPrefix(packet, params, 32);
  expect(prefix?.left).toEqual(left.subarray(0, 32));
  expect(prefix?.right).toEqual(right.subarray(0, 32));
  expect(new PureTsAlacDecoder(params).decodeToInt32(packet).channels).toEqual([left, right]);
});

describe.skipIf(!hasFfmpeg())("PureTsAlacDecoder bit-exact parity against real ffmpeg ALAC", () => {
  const cases: Array<{ name: string; sampleRate: number; channels: number; bitDepth: 16 | 24; frames: number }> = [
    { name: "16-bit / 44.1 kHz stereo", sampleRate: 44100, channels: 2, bitDepth: 16, frames: 18000 },
    { name: "16-bit / 44.1 kHz mono", sampleRate: 44100, channels: 1, bitDepth: 16, frames: 16000 },
    { name: "24-bit / 96 kHz stereo", sampleRate: 96000, channels: 2, bitDepth: 24, frames: 18000 },
    { name: "24-bit / 192 kHz stereo", sampleRate: 192000, channels: 2, bitDepth: 24, frames: 18000 },
  ];

  for (const tc of cases) {
    it(`decodes ${tc.name} 100% bit-exact (Int32 + Float32)`, () => {
      const tag = `${tc.bitDepth}b_${tc.sampleRate}_${tc.channels}ch`;
      const wavPath = join(tmpDir, `${tag}.wav`);
      const m4aPath = join(tmpDir, `${tag}.m4a`);

      const expectedPlanes = writeTestWav(wavPath, tc.sampleRate, tc.channels, tc.bitDepth, tc.frames);
      const sampleFmt = tc.bitDepth === 24 ? "s32p" : "s16p";
      execFileSync(
        "ffmpeg",
        ["-y", "-v", "error", "-i", wavPath, "-c:a", "alac", "-sample_fmt", sampleFmt, m4aPath],
        { stdio: "pipe" },
      );

      const m4a = new Uint8Array(readFileSync(m4aPath));
      const params = extractAlacParamsFromInit(m4a);
      expect(params).not.toBeNull();
      expect(params!.sampleSize).toBe(tc.bitDepth);
      expect(params!.sampleRate).toBe(tc.sampleRate);
      expect(params!.channels).toBe(tc.channels);

      const packets = extractM4aSamples(m4a);
      expect(packets.length).toBeGreaterThan(2);

      const decoder = new PureTsAlacDecoder(params!);
      const decodedInt = Array.from({ length: tc.channels }, () => new Int32Array(tc.frames));
      const decodedFloat = Array.from({ length: tc.channels }, () => new Float32Array(tc.frames));
      let cursor = 0;

      for (const pkt of packets) {
        const resI = decoder.decodeToInt32(pkt);
        const resF = decoder.decodeToFloat32(pkt);
        expect(resI.samples).toBe(resF.samples);
        expect(resI.channels.length).toBe(tc.channels);
        for (let ch = 0; ch < tc.channels; ch++) {
          decodedInt[ch]!.set(resI.channels[ch]!, cursor);
          decodedFloat[ch]!.set(resF.channels[ch]!, cursor);
        }
        cursor += resI.samples;
      }

      expect(cursor).toBe(tc.frames);

      const scale = Math.pow(2, tc.bitDepth - 1);
      for (let ch = 0; ch < tc.channels; ch++) {
        for (let i = 0; i < tc.frames; i++) {
          if (decodedInt[ch]![i] !== expectedPlanes[ch]![i]) {
            throw new Error(
              `PCM mismatch at ${tc.name} ch=${ch} sample=${i}: got ${decodedInt[ch]![i]}, expected ${expectedPlanes[ch]![i]}`,
            );
          }
          // Verify Float32 preserves every single 24-bit integer level bit-exact!
          expect(Math.round(decodedFloat[ch]![i]! * scale)).toBe(expectedPlanes[ch]![i]);
        }
      }
    });
  }

  it("detects and repairs a corrupted ALAC TYPE_END terminator in-place", () => {
    const wavPath = join(tmpDir, "repair.wav");
    const m4aPath = join(tmpDir, "repair.m4a");
    writeTestWav(wavPath, 44100, 2, 16, 8192);
    execFileSync("ffmpeg", ["-y", "-v", "error", "-i", wavPath, "-c:a", "alac", m4aPath], { stdio: "pipe" });

    const m4a = new Uint8Array(readFileSync(m4aPath));
    const params = extractAlacParamsFromInit(m4a)!;
    const pkt = extractM4aSamples(m4a)[0]!.slice();

    const clean = inspectAlacPacket(pkt, params);
    expect(clean.bodyEndBit).toBeGreaterThan(0);
    expect(clean.hasEndTag).toBe(true);

    // Corrupt the 3-bit TYPE_END at bodyEndBit by flipping it to 0b000
    for (let i = 0; i < 3; i++) {
      const bitPos = clean.bodyEndBit + i;
      pkt[bitPos >>> 3] = pkt[bitPos >>> 3]! & ~(1 << (7 - (bitPos & 7)));
    }
    const damaged = inspectAlacPacket(pkt, params);
    expect(damaged.hasEndTag).toBe(false);

    const repaired = repairAlacSampleInPlace(pkt, params);
    expect(repaired).toBe(true);

    const after = inspectAlacPacket(pkt, params);
    expect(after.hasEndTag).toBe(true);
    expect(after.cleanPadding).toBe(true);
  });
});
