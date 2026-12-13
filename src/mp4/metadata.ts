import { putU32be, utf8 } from "../util/bytes.js";
import { boxType, eachBox, findChild, readBox, writeBox, writeBoxParts, type Box } from "./box.js";

function itunesHandler(): Uint8Array {
  const payload = new Uint8Array(25);
  payload.set(utf8("mdir"), 8);
  payload.set(utf8("appl"), 12);
  return writeBox("hdlr", payload);
}

export function metaChildStart(data: Uint8Array, meta: Box): number {
  // A QuickTime meta atom starts directly with hdlr instead of FullBox flags.
  const start = meta.dataStart;
  if (start + 8 <= meta.end && boxType(data, start) === "hdlr") return start;
  if (start + 4 > meta.end) throw new Error("mp4: truncated meta flags");
  return start + 4;
}

// Reclaim only direct meta padding. Keep version/flags, the original handler,
// opaque siblings and other metadata trees in their original positions.
export function compactUdta(existing: Uint8Array | undefined, ilst: Uint8Array): Uint8Array;
export function compactUdta(existing: Uint8Array | undefined): Uint8Array | undefined;
export function compactUdta(existing?: Uint8Array, ilst?: Uint8Array): Uint8Array | undefined {
  const udta = existing && readBox(existing, 0);
  if (udta && udta.type !== "udta") throw new Error("mp4: expected udta");
  const meta = existing && udta && findChild(existing, udta.dataStart, udta.end, "meta");
  const children: Uint8Array[] = [];
  let flags = new Uint8Array(4);
  let hasHandler = false;
  let hasIlst = false;
  if (existing && meta) {
    const start = metaChildStart(existing, meta);
    flags = existing.slice(meta.dataStart, start);
    eachBox(existing, start, meta.end, (b) => {
      if (b.type === "free" || b.type === "skip") return;
      const raw = existing.subarray(b.start, b.end);
      if (b.type === "ilst") {
        if (!hasIlst || !ilst) children.push(ilst ?? raw);
        hasIlst = true;
      } else {
        if (b.type === "hdlr") hasHandler = true;
        children.push(raw);
      }
    });
  }
  if (!ilst && !hasIlst) return existing;
  if (ilst && !hasHandler) children.unshift(itunesHandler());
  if (ilst && !hasIlst) children.push(ilst);
  const updated = writeBoxParts("meta", [flags, ...children]);
  if (!existing || !udta) return writeBox("udta", updated);
  return writeBoxParts("udta", [
    existing.subarray(udta.dataStart, meta?.start ?? udta.end),
    updated,
    existing.subarray(meta?.end ?? udta.end, udta.end),
  ]);
}

// Patch only a newly built, owned moov. Return views so even a large cover
// need not be copied again between offset convergence and final assembly.
export function paddedMoovParts(moov: Uint8Array, size: number): Uint8Array[] {
  if (size === 0) return [moov];
  if (!Number.isInteger(size) || size < 8 || size + moov.length > 0xffffffff) {
    throw new Error(`mp4: invalid freePaddingBytes ${size} for 32-bit moov`);
  }
  const parents: Box[] = [readBox(moov, 0)];
  let parent = parents[0]!;
  for (const type of ["udta", "meta", "ilst"]) {
    const start = parent.type === "meta" ? metaChildStart(moov, parent) : parent.dataStart;
    const child = findChild(moov, start, parent.end, type);
    if (!child) {
      // No metadata tree: keep the old top-level slot.
      return [moov, freeBox(size)];
    }
    if (type !== "ilst") parents.push(child);
    parent = child;
  }
  for (const box of parents) putU32be(moov, box.start, box.size + size);
  if (parent.header === 8) putU32be(moov, parent.start, parent.size); // make size-to-end ilst explicit
  return [moov.subarray(0, parent.end), freeBox(size), moov.subarray(parent.end)];
}

function freeBox(size: number): Uint8Array {
  const out = new Uint8Array(size);
  putU32be(out, 0, size);
  out.set(utf8("free"), 4);
  return out;
}
