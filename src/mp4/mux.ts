// Pure-TS dual-track (video + audio) fragmented MP4 muxer (ported from Hiro hiro/mux.py).
// Interleaves already-decrypted video and audio fMP4 fragments in decode-time order with
// renumbered track IDs (video=1, audio=2), optional tfdt rebasing to 0, and optional iTunes tags.

import { concat, putU32be, putU64be, u32be, u64be, utf8 } from "../util/bytes.js";
import { eachBox, findChild, writeBox, type Box } from "./box.js";
import { buildUdtaMetaBox, type MP4TrackTags } from "./tags.js";

function trakTrackId(trak: Uint8Array): number {
  const tkhd = findChild(trak, 8, trak.byteLength, "tkhd");
  if (!tkhd) return 1;
  const version = trak[tkhd.dataStart]!;
  return u32be(trak, tkhd.dataStart + (version === 1 ? 20 : 12));
}

function trakTimescale(trak: Uint8Array): number {
  const mdia = findChild(trak, 8, trak.byteLength, "mdia");
  if (!mdia) return 1000;
  const mdhd = findChild(trak, mdia.dataStart, mdia.end, "mdhd");
  if (!mdhd) return 1000;
  const version = trak[mdhd.dataStart]!;
  return u32be(trak, mdhd.dataStart + (version === 1 ? 20 : 12)) || 1000;
}

function patchTkhdTrackId(trak: Uint8Array, newId: number): Uint8Array {
  const out = trak.slice();
  const tkhd = findChild(out, 8, out.byteLength, "tkhd");
  if (!tkhd) return out;
  const version = out[tkhd.dataStart]!;
  putU32be(out, tkhd.dataStart + (version === 1 ? 20 : 12), newId);
  return out;
}

function patchTrexTrackId(trex: Uint8Array, oldId: number, newId: number): Uint8Array {
  const out = trex.slice();
  if (out.byteLength >= 16 && u32be(out, 12) === oldId) {
    putU32be(out, 12, newId);
  }
  return out;
}

function patchMvhdNextTrackId(mvhd: Uint8Array, nextTrackId: number): Uint8Array {
  const out = mvhd.slice();
  if (out.byteLength >= 12) {
    putU32be(out, out.byteLength - 4, nextTrackId);
  }
  return out;
}

function patchMoofTrackId(fragment: Uint8Array, oldId: number, newId: number): Uint8Array {
  const out = fragment.slice();
  eachBox(out, 0, out.byteLength, (b) => {
    if (b.type !== "moof") return;
    eachBox(out, b.dataStart, b.end, (child) => {
      if (child.type !== "traf") return;
      const tfhd = findChild(out, child.dataStart, child.end, "tfhd");
      if (!tfhd || tfhd.end - tfhd.dataStart < 8) return;
      if (u32be(out, tfhd.dataStart + 4) === oldId) {
        putU32be(out, tfhd.dataStart + 4, newId);
      }
    });
  });
  return out;
}

export function extractFragmentTfdt(fragment: Uint8Array): bigint | null {
  const moof = findChild(fragment, 0, fragment.byteLength, "moof");
  if (!moof) return null;
  const traf = findChild(fragment, moof.dataStart, moof.end, "traf");
  if (!traf) return null;
  const tfdt = findChild(fragment, traf.dataStart, traf.end, "tfdt");
  if (!tfdt) return null;
  const version = fragment[tfdt.dataStart]!;
  if (version === 1 && tfdt.end - tfdt.dataStart >= 12) {
    return u64be(fragment, tfdt.dataStart + 4);
  }
  if (tfdt.end - tfdt.dataStart >= 8) {
    return BigInt(u32be(fragment, tfdt.dataStart + 4));
  }
  return null;
}

/** Subtracts `baseTfdt` from every `tfdt` box inside a fragment (clamped to >= 0). */
export function rebaseFragmentTimestampsByDelta(fragment: Uint8Array, baseTfdt: bigint): Uint8Array {
  if (baseTfdt <= 0n) return fragment;
  const out = fragment.slice();
  eachBox(out, 0, out.byteLength, (b) => {
    if (b.type !== "moof") return;
    eachBox(out, b.dataStart, b.end, (child) => {
      if (child.type !== "traf") return;
      const tfdt = findChild(out, child.dataStart, child.end, "tfdt");
      if (!tfdt) return;
      const version = out[tfdt.dataStart]!;
      if (version === 1 && tfdt.end - tfdt.dataStart >= 12) {
        const cur = u64be(out, tfdt.dataStart + 4);
        putU64be(out, tfdt.dataStart + 4, cur >= baseTfdt ? cur - baseTfdt : 0n);
      } else if (version === 0 && tfdt.end - tfdt.dataStart >= 8) {
        const cur = BigInt(u32be(out, tfdt.dataStart + 4));
        const next = cur >= baseTfdt ? cur - baseTfdt : 0n;
        putU32be(out, tfdt.dataStart + 4, Number(next & 0xffffffffn));
      }
    });
  });
  return out;
}

/** Splits a concatenated fMP4 byte buffer into its init segment (up through moov) and moof+mdat fragments. */
export function splitInitAndFragments(data: Uint8Array): { init: Uint8Array; fragments: Uint8Array[] } {
  const boxes: Box[] = [];
  eachBox(data, 0, data.byteLength, (b) => boxes.push(b));
  let moovEnd = -1;
  for (const b of boxes) {
    if (b.type === "moov") {
      moovEnd = b.end;
      break;
    }
  }
  if (moovEnd < 0) throw new Error("mp4 mux: fragmented input has no moov box");
  const init = data.slice(0, moovEnd);
  const fragments: Uint8Array[] = [];
  for (let i = 0; i < boxes.length; i++) {
    const b = boxes[i]!;
    if (b.type !== "moof") continue;
    let end = b.end;
    if (i + 1 < boxes.length && boxes[i + 1]!.type === "mdat") {
      end = boxes[i + 1]!.end;
      i++;
    }
    fragments.push(data.slice(b.start, end));
  }
  if (fragments.length === 0) throw new Error("mp4 mux: fragmented input has no moof/mdat fragments");
  return { init, fragments };
}

function buildDefaultMp4Ftyp(): Uint8Array {
  const payload = new Uint8Array(24);
  payload.set(utf8("isom"), 0);
  putU32be(payload, 4, 0x200);
  payload.set(utf8("isom"), 8);
  payload.set(utf8("iso6"), 12);
  payload.set(utf8("mp41"), 16);
  payload.set(utf8("cmfc"), 20);
  return writeBox("ftyp", payload);
}

export interface MergedMoovResult {
  ftyp: Uint8Array;
  moov: Uint8Array;
  videoOldTrackId: number;
  audioOldTrackId: number;
  videoTimescale: number;
  audioTimescale: number;
}

/**
 * Merges a decrypted video init segment and decrypted audio init segment into a single
 * dual-track fMP4 `ftyp` + `moov` with renumbered track IDs (`video=1`, `audio=2`).
 */
export function buildMergedMoov(
  videoInit: Uint8Array,
  audioInit: Uint8Array,
  opts: { videoTrackId?: number; audioTrackId?: number; tags?: MP4TrackTags } = {},
): MergedMoovResult {
  const videoTrackId = opts.videoTrackId ?? 1;
  const audioTrackId = opts.audioTrackId ?? 2;

  const vMoov = findChild(videoInit, 0, videoInit.byteLength, "moov");
  const aMoov = findChild(audioInit, 0, audioInit.byteLength, "moov");
  if (!vMoov || !aMoov) throw new Error("mp4 mux: init segments must contain moov boxes");

  const vFtyp = findChild(videoInit, 0, videoInit.byteLength, "ftyp");
  const ftyp = vFtyp ? videoInit.slice(vFtyp.start, vFtyp.end) : buildDefaultMp4Ftyp();

  let mvhdRaw: Uint8Array | null = null;
  let vTrak: Uint8Array | null = null;
  let aTrak: Uint8Array | null = null;
  const vTrexList: Uint8Array[] = [];
  const aTrexList: Uint8Array[] = [];
  const otherChildren: Uint8Array[] = [];

  eachBox(videoInit, vMoov.dataStart, vMoov.end, (b) => {
    const raw = videoInit.slice(b.start, b.end);
    if (b.type === "mvhd") mvhdRaw = raw;
    else if (b.type === "trak" && !vTrak) vTrak = raw;
    else if (b.type === "mvex") {
      eachBox(videoInit, b.dataStart, b.end, (c) => {
        if (c.type === "trex") vTrexList.push(videoInit.slice(c.start, c.end));
      });
    } else if (b.type !== "udta") {
      otherChildren.push(raw);
    }
  });

  eachBox(audioInit, aMoov.dataStart, aMoov.end, (b) => {
    const raw = audioInit.slice(b.start, b.end);
    if (b.type === "trak" && !aTrak) aTrak = raw;
    else if (b.type === "mvex") {
      eachBox(audioInit, b.dataStart, b.end, (c) => {
        if (c.type === "trex") aTrexList.push(audioInit.slice(c.start, c.end));
      });
    }
  });

  if (!mvhdRaw || !vTrak || !aTrak) {
    throw new Error("mp4 mux: video/audio init segments missing mvhd or trak");
  }

  const videoOldTrackId = trakTrackId(vTrak);
  const audioOldTrackId = trakTrackId(aTrak);
  const videoTimescale = trakTimescale(vTrak);
  const audioTimescale = trakTimescale(aTrak);

  const patchedMvhd = patchMvhdNextTrackId(mvhdRaw, Math.max(videoTrackId, audioTrackId) + 1);
  const patchedVTrak = patchTkhdTrackId(vTrak, videoTrackId);
  const patchedATrak = patchTkhdTrackId(aTrak, audioTrackId);

  const mvexChildren: Uint8Array[] = [
    ...vTrexList.map((t) => patchTrexTrackId(t, videoOldTrackId, videoTrackId)),
    ...aTrexList.map((t) => patchTrexTrackId(t, audioOldTrackId, audioTrackId)),
  ];
  const mvex = mvexChildren.length > 0 ? writeBox("mvex", concat(...mvexChildren)) : null;
  const udta = opts.tags ? buildUdtaMetaBox(opts.tags) : null;

  const moov = writeBox(
    "moov",
    concat(
      patchedMvhd,
      patchedVTrak,
      patchedATrak,
      ...(mvex ? [mvex] : []),
      ...otherChildren,
      ...(udta ? [udta] : []),
    ),
  );

  return {
    ftyp,
    moov,
    videoOldTrackId,
    audioOldTrackId,
    videoTimescale,
    audioTimescale,
  };
}

export interface DualTrackMuxOptions {
  videoTrackId?: number;
  audioTrackId?: number;
  /** Rebase both streams' tfdt to start at 0 before interleaving. Default true. */
  rebaseTimestamps?: boolean;
  /** Optional iTunes metadata tags to embed into moov.udta.meta.ilst. */
  tags?: MP4TrackTags;
}

export interface DualTrackMuxResult {
  data: Uint8Array;
  videoFragments: number;
  audioFragments: number;
}

/**
 * Pure-TS dual-track (video + audio) fragmented MP4 muxer (zero ffmpeg, zero re-encode).
 */
export function muxDualTrackFmp4(
  videoInit: Uint8Array,
  audioInit: Uint8Array,
  videoFragments: Uint8Array[],
  audioFragments: Uint8Array[],
  opts: DualTrackMuxOptions = {},
): DualTrackMuxResult {
  const videoTrackId = opts.videoTrackId ?? 1;
  const audioTrackId = opts.audioTrackId ?? 2;
  const rebase = opts.rebaseTimestamps ?? true;

  const merged = buildMergedMoov(videoInit, audioInit, {
    videoTrackId,
    audioTrackId,
    tags: opts.tags,
  });

  let minVTfdt: bigint | null = null;
  let minATfdt: bigint | null = null;
  if (rebase) {
    for (const f of videoFragments) {
      const t = extractFragmentTfdt(f);
      if (t !== null && (minVTfdt === null || t < minVTfdt)) minVTfdt = t;
    }
    for (const f of audioFragments) {
      const t = extractFragmentTfdt(f);
      if (t !== null && (minATfdt === null || t < minATfdt)) minATfdt = t;
    }
  }

  const entries: Array<{ timeSec: number; kind: 0 | 1; seq: number; bytes: Uint8Array }> = [];
  videoFragments.forEach((frag, seq) => {
    let f = patchMoofTrackId(frag, merged.videoOldTrackId, videoTrackId);
    if (rebase && minVTfdt && minVTfdt > 0n) {
      f = rebaseFragmentTimestampsByDelta(f, minVTfdt);
    }
    const tfdt = extractFragmentTfdt(f) ?? 0n;
    entries.push({
      timeSec: Number(tfdt) / merged.videoTimescale,
      kind: 0,
      seq,
      bytes: f,
    });
  });

  audioFragments.forEach((frag, seq) => {
    let f = patchMoofTrackId(frag, merged.audioOldTrackId, audioTrackId);
    if (rebase && minATfdt && minATfdt > 0n) {
      f = rebaseFragmentTimestampsByDelta(f, minATfdt);
    }
    const tfdt = extractFragmentTfdt(f) ?? 0n;
    entries.push({
      timeSec: Number(tfdt) / merged.audioTimescale,
      kind: 1,
      seq,
      bytes: f,
    });
  });

  entries.sort((a, b) => a.timeSec - b.timeSec || a.kind - b.kind || a.seq - b.seq);

  return {
    data: concat(merged.ftyp, merged.moov, ...entries.map((e) => e.bytes)),
    videoFragments: videoFragments.length,
    audioFragments: audioFragments.length,
  };
}
