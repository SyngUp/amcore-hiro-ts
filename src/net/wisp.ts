// Pure-TypeScript Wisp v1 multiplexed TCP client over WebSocket.
import { utf8 } from "../util/bytes.js";

export interface ByteStream {
  read(): Promise<Uint8Array | null>;
  write(chunk: Uint8Array): Promise<void>;
  close(): void;
}

const PACKET_CONNECT = 0x01;
const PACKET_DATA = 0x02;
const PACKET_CONTINUE = 0x03;
const PACKET_CLOSE = 0x04;
const STREAM_TYPE_TCP = 0x01;
const CLOSE_VOLUNTARY = 0x02;

function encodePacket(type: number, streamId: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(5 + payload.byteLength);
  const dv = new DataView(out.buffer);
  dv.setUint8(0, type);
  dv.setUint32(1, streamId >>> 0, true);
  out.set(payload, 5);
  return out;
}

function encodeConnect(streamId: number, host: string, port: number): Uint8Array {
  const hostBytes = utf8(host);
  const payload = new Uint8Array(3 + hostBytes.byteLength);
  payload[0] = STREAM_TYPE_TCP;
  new DataView(payload.buffer).setUint16(1, port & 0xffff, true);
  payload.set(hostBytes, 3);
  return encodePacket(PACKET_CONNECT, streamId, payload);
}

class WispStream implements ByteStream {
  private readonly chunks: Uint8Array[] = [];
  private readonly readWaiters: Array<{
    resolve: (chunk: Uint8Array | null) => void;
    reject: (err: Error) => void;
  }> = [];
  private readonly creditWaiters: Array<{ resolve: () => void; reject: (err: Error) => void }> = [];
  private closed = false;
  private error: Error | null = null;
  private credits: number;

  readonly id: number;
  private readonly sendRaw: (frame: Uint8Array) => void;
  private readonly onLocalClose: (id: number) => void;

  constructor(
    id: number,
    initialCredits: number,
    sendRaw: (frame: Uint8Array) => void,
    onLocalClose: (id: number) => void,
  ) {
    this.id = id;
    this.credits = Math.max(1, initialCredits);
    this.sendRaw = sendRaw;
    this.onLocalClose = onLocalClose;
  }

  pushData(data: Uint8Array): void {
    if (this.closed || data.byteLength === 0) return;
    const waiter = this.readWaiters.shift();
    if (waiter) {
      waiter.resolve(data);
    } else {
      this.chunks.push(data);
    }
  }

  setCredits(credits: number): void {
    this.credits = credits;
    while (this.credits > 0 && this.creditWaiters.length > 0) {
      this.creditWaiters.shift()!.resolve();
    }
  }

  remoteClose(reason?: number): void {
    if (this.closed) return;
    this.closed = true;
    const err =
      reason !== undefined && reason !== CLOSE_VOLUNTARY && reason !== 0x01
        ? new Error(`Wisp stream #${this.id} closed (reason=0x${reason.toString(16)})`)
        : null;
    if (err && this.chunks.length === 0) {
      this.error = err;
    }
    while (this.readWaiters.length > 0) {
      const w = this.readWaiters.shift()!;
      if (this.error) w.reject(this.error);
      else w.resolve(null);
    }
    while (this.creditWaiters.length > 0) {
      this.creditWaiters.shift()!.reject(this.error ?? new Error("Wisp stream closed"));
    }
  }

  fail(err: Error): void {
    if (this.closed) return;
    this.closed = true;
    this.error = err;
    while (this.readWaiters.length > 0) {
      this.readWaiters.shift()!.reject(err);
    }
    while (this.creditWaiters.length > 0) {
      this.creditWaiters.shift()!.reject(err);
    }
  }

  async read(): Promise<Uint8Array | null> {
    if (this.chunks.length > 0) {
      return this.chunks.shift()!;
    }
    if (this.error) throw this.error;
    if (this.closed) return null;
    return new Promise<Uint8Array | null>((resolve, reject) => {
      this.readWaiters.push({ resolve, reject });
    });
  }

  async write(chunk: Uint8Array): Promise<void> {
    if (this.closed) {
      throw this.error ?? new Error(`Wisp stream #${this.id} is closed`);
    }
    // Split into <= 16 KiB Wisp DATA frames to respect credit granularity
    const MAX_FRAME = 16384;
    for (let off = 0; off < chunk.byteLength; off += MAX_FRAME) {
      while (this.credits <= 0) {
        if (this.closed) throw this.error ?? new Error(`Wisp stream #${this.id} closed`);
        await new Promise<void>((resolve, reject) => {
          this.creditWaiters.push({ resolve, reject });
        });
      }
      if (this.closed) throw this.error ?? new Error(`Wisp stream #${this.id} closed`);
      const slice = chunk.subarray(off, Math.min(chunk.byteLength, off + MAX_FRAME));
      this.credits -= 1;
      this.sendRaw(encodePacket(PACKET_DATA, this.id, slice));
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    try {
      this.sendRaw(encodePacket(PACKET_CLOSE, this.id, new Uint8Array([CLOSE_VOLUNTARY])));
    } catch {
      // ignore if socket already closed
    }
    this.onLocalClose(this.id);
    while (this.readWaiters.length > 0) {
      this.readWaiters.shift()!.resolve(null);
    }
    while (this.creditWaiters.length > 0) {
      this.creditWaiters.shift()!.reject(new Error("Wisp stream closed locally"));
    }
  }
}

export class WispClient {
  private ws: WebSocket | null = null;
  private connectPromise: Promise<void> | null = null;
  private initialCredits = 128;
  private nextStreamId = 1;
  private readonly streams = new Map<number, WispStream>();

  readonly url: string;

  constructor(url: string) {
    this.url = url;
  }

  private ensureConnected(): Promise<void> {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      return Promise.resolve();
    }
    if (this.connectPromise) {
      return this.connectPromise;
    }

    this.connectPromise = new Promise<void>((resolve, reject) => {
      let settled = false;
      const ws = new WebSocket(this.url);
      ws.binaryType = "arraybuffer";
      this.ws = ws;

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try {
            ws.close();
          } catch {
            // ignore
          }
          this.connectPromise = null;
          reject(new Error(`Wisp 连接超时: ${this.url}`));
        }
      }, 15_000);

      ws.onmessage = (ev: MessageEvent) => {
        const handleBytes = (bytes: Uint8Array) => {
          if (bytes.byteLength < 5) return;
          const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
          const type = dv.getUint8(0);
          const streamId = dv.getUint32(1, true);
          const payload = bytes.subarray(5);

          if (type === PACKET_CONTINUE && payload.byteLength >= 4) {
            const credits = new DataView(
              payload.buffer,
              payload.byteOffset,
              payload.byteLength,
            ).getUint32(0, true);
            if (streamId === 0) {
              this.initialCredits = Math.max(1, credits);
              if (!settled) {
                settled = true;
                clearTimeout(timer);
                resolve();
              }
            } else {
              this.streams.get(streamId)?.setCredits(credits);
            }
            return;
          }

          if (type === PACKET_DATA) {
            this.streams.get(streamId)?.pushData(payload.slice());
            return;
          }

          if (type === PACKET_CLOSE) {
            const reason = payload.byteLength > 0 ? payload[0] : undefined;
            const st = this.streams.get(streamId);
            if (st) {
              this.streams.delete(streamId);
              st.remoteClose(reason);
            }
          }
        };

        if (ev.data instanceof ArrayBuffer) {
          handleBytes(new Uint8Array(ev.data));
        } else if (ArrayBuffer.isView(ev.data)) {
          handleBytes(new Uint8Array(ev.data.buffer, ev.data.byteOffset, ev.data.byteLength));
        } else if (ev.data instanceof Blob) {
          void ev.data.arrayBuffer().then((ab) => handleBytes(new Uint8Array(ab)));
        }
      };

      ws.onerror = () => {
        const err = new Error(`Wisp WebSocket 连接失败: ${this.url}`);
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          this.connectPromise = null;
          reject(err);
        }
        this.failAll(err);
      };

      ws.onclose = (ev) => {
        const err = new Error(`Wisp WebSocket 已断开 (code=${ev.code})`);
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          this.connectPromise = null;
          reject(err);
        }
        this.ws = null;
        this.connectPromise = null;
        this.failAll(err);
      };
    });

    return this.connectPromise;
  }

  private failAll(err: Error): void {
    for (const st of this.streams.values()) {
      st.fail(err);
    }
    this.streams.clear();
  }

  async openTcp(host: string, port: number): Promise<ByteStream> {
    await this.ensureConnected();
    const ws = this.ws;
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      throw new Error("Wisp WebSocket 未处于 OPEN 状态");
    }
    const id = this.nextStreamId++;
    const stream = new WispStream(
      id,
      this.initialCredits,
      (frame) => {
        if (ws.readyState !== WebSocket.OPEN) {
          throw new Error("Wisp WebSocket 已断开");
        }
        ws.send(frame);
      },
      (sid) => {
        this.streams.delete(sid);
      },
    );
    this.streams.set(id, stream);
    ws.send(encodeConnect(id, host, port));
    return stream;
  }

  close(): void {
    const ws = this.ws;
    this.ws = null;
    this.connectPromise = null;
    this.failAll(new Error("WispClient closed"));
    try {
      ws?.close();
    } catch {
      // ignore
    }
  }
}
