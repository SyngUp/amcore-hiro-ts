// Incremental ISO-BMFF (MP4/fMP4) top-level box parser and resume-offset helper
// (ported from Hiro hiro/mp4stream.py).

import { u32be, u64be } from "../util/bytes.js";

const BOX_HEADER_SIZE = 8;
const LARGESIZE_HEADER_SIZE = 16;
const UUID_USER_TYPE_SIZE = 16;
const latin1 = new TextDecoder("latin1");

export class Mp4StreamError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "Mp4StreamError";
  }
}

export interface BoxEvent {
  type: string;
  offset: number;
  size: number;
  headerSize: number;
  usertype?: Uint8Array;
  /** Payload bytes after header when retainPayload=true; empty Uint8Array otherwise. */
  payload: Uint8Array;
  readonly payloadOffset: number;
  readonly endOffset: number;
}

interface PendingBox {
  type: string;
  /** null means size=0 (extends to EOF). */
  size: number | null;
  headerSize: number;
  usertype?: Uint8Array;
  startAbs: number;
}

function readBoxHeader(buf: Uint8Array, available: number): {
  type: string;
  size: number | null;
  headerSize: number;
  usertype?: Uint8Array;
} | null {
  if (available < BOX_HEADER_SIZE) return null;
  const size32 = u32be(buf, 0);
  const type = latin1.decode(buf.subarray(4, 8));
  let headerSize = BOX_HEADER_SIZE;
  let size: number | null;
  if (size32 === 1) {
    if (available < LARGESIZE_HEADER_SIZE) return null;
    const big = u64be(buf, 8);
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Mp4StreamError(`box "${type}" largesize exceeds safe integer range`);
    }
    size = Number(big);
    headerSize = LARGESIZE_HEADER_SIZE;
  } else if (size32 === 0) {
    size = null;
  } else {
    size = size32;
  }
  let usertype: Uint8Array | undefined;
  if (type === "uuid") {
    const need = headerSize + UUID_USER_TYPE_SIZE;
    if (available < need) return null;
    usertype = buf.slice(headerSize, need);
    headerSize = need;
  }
  return { type, size, headerSize, usertype };
}

/**
 * Transport-agnostic incremental ISO-BMFF box parser.
 * Chunked feeding yields the exact same BoxEvent sequence as single-buffer parsing.
 * `nextBoxOffset` always points at the first byte of the next not-yet-complete box
 * (safe HTTP Range resume point).
 */
export class StreamingMp4Parser {
  private readonly retainPayload: boolean;
  private buf: Uint8Array = new Uint8Array(0);
  private absOffset = 0;
  private cur: PendingBox | null = null;
  private finished = false;
  private _complete = false;

  constructor(opts?: { retainPayload?: boolean }) {
    this.retainPayload = opts?.retainPayload ?? true;
  }

  /** Absolute byte offset of the next incomplete box (safe Range resume point). */
  get nextBoxOffset(): number {
    return this.cur ? this.cur.startAbs : this.absOffset;
  }

  /** True when the stream ended cleanly on a box boundary with no trailing partial bytes. */
  get complete(): boolean {
    return this._complete;
  }

  feed(chunk: Uint8Array): BoxEvent[] {
    if (this.finished) throw new Mp4StreamError("feed() called after finish()");
    if (chunk.byteLength > 0) {
      if (this.buf.byteLength === 0) {
        this.buf = chunk.slice();
      } else {
        const merged = new Uint8Array(this.buf.byteLength + chunk.byteLength);
        merged.set(this.buf, 0);
        merged.set(chunk, this.buf.byteLength);
        this.buf = merged;
      }
    }
    return this.process(false);
  }

  finish(): BoxEvent[] {
    if (this.finished) return [];
    this.finished = true;
    const events = this.process(true);
    this._complete = this.cur === null && this.buf.byteLength === 0;
    return events;
  }

  private process(final: boolean): BoxEvent[] {
    const events: BoxEvent[] = [];
    for (;;) {
      let cur = this.cur;
      if (!cur) {
        const parsed = readBoxHeader(this.buf, this.buf.byteLength);
        if (!parsed) break;
        if (parsed.size !== null && parsed.size < parsed.headerSize) {
          throw new Mp4StreamError(
            `box "${parsed.type}" size ${parsed.size} smaller than header ${parsed.headerSize}`,
          );
        }
        cur = {
          type: parsed.type,
          size: parsed.size,
          headerSize: parsed.headerSize,
          usertype: parsed.usertype,
          startAbs: this.absOffset,
        };
        this.cur = cur;
      }

      let size = cur.size;
      if (size === null) {
        if (!final) break;
        size = this.buf.byteLength;
        cur.size = size;
      }
      if (this.buf.byteLength < size) break;

      const payload = this.retainPayload ? this.buf.slice(cur.headerSize, size) : new Uint8Array(0);
      events.push({
        type: cur.type,
        offset: cur.startAbs,
        size,
        headerSize: cur.headerSize,
        usertype: cur.usertype,
        payload,
        payloadOffset: cur.startAbs + cur.headerSize,
        endOffset: cur.startAbs + size,
      });
      this.buf = this.buf.subarray(size);
      this.absOffset += size;
      this.cur = null;
    }
    return events;
  }
}

export function parseTopLevelBoxes(data: Uint8Array, retainPayload = true): BoxEvent[] {
  const parser = new StreamingMp4Parser({ retainPayload });
  const events = parser.feed(data);
  events.push(...parser.finish());
  return events;
}

/**
 * Returns the byte length of complete top-level ISO-BMFF boxes at the start of `data`.
 * Trailing partial boxes are excluded so the returned offset is a safe HTTP Range resume point.
 */
export function computeResumeOffset(data: Uint8Array): number {
  const parser = new StreamingMp4Parser({ retainPayload: false });
  parser.feed(data);
  return parser.nextBoxOffset;
}
