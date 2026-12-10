// Pure-TypeScript HTTP/1.1 client over TLS 1.3 over Wisp v1 (strictly zero WASM, zero business logic in relay).
// Upgraded over POC with:
//   - Per-origin (host:port) HTTP/1.1 Keep-Alive + TLS 1.3 connection pooling (avoids repeated handshakes)
//   - StreamingHttpClient support (ReadableStream<Uint8Array>)
//   - Transparent 1x retry if a pooled keep-alive connection closed before response headers

import { concat, fromUtf8, utf8 } from "../util/bytes.js";
import type {
  HttpRequest,
  HttpResponse,
  StreamingHttpClient,
  StreamingHttpResponse,
} from "./http.js";
import { assertGsaRedirectTarget, isAppleGsaHost } from "./root-cas.js";
import { Tls13Stream } from "./tls13.js";
import { WispClient, type ByteStream } from "./wisp.js";

function indexOfCrlfCrlf(buf: Uint8Array): number {
  for (let i = 0; i + 3 < buf.byteLength; i++) {
    if (buf[i] === 13 && buf[i + 1] === 10 && buf[i + 2] === 13 && buf[i + 3] === 10) return i;
  }
  return -1;
}

function indexOfCrlf(buf: Uint8Array, start = 0): number {
  for (let i = start; i + 1 < buf.byteLength; i++) {
    if (buf[i] === 13 && buf[i + 1] === 10) return i;
  }
  return -1;
}

async function decompressBody(encoding: string, data: Uint8Array): Promise<Uint8Array> {
  const enc = encoding.trim().toLowerCase();
  if (!enc || enc === "identity" || data.byteLength === 0) return data;
  if (enc !== "gzip" && enc !== "deflate") return data;

  const ds = new DecompressionStream(enc);
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  const writePromise = (async () => {
    await writer.write(data as unknown as BufferSource);
    await writer.close();
  })();

  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value && value.byteLength > 0) {
      chunks.push(value);
      total += value.byteLength;
    }
  }
  await writePromise;

  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

/** Buffered wrapper around a ByteStream so unread bytes survive HTTP/1.1 Keep-Alive boundaries. */
class BufferedByteStream {
  private readonly inner: ByteStream;
  private buf: Uint8Array = new Uint8Array(0);
  closed = false;

  constructor(inner: ByteStream) {
    this.inner = inner;
  }

  write(data: Uint8Array): Promise<void> {
    return this.inner.write(data);
  }

  async readMore(): Promise<boolean> {
    const chunk = await this.inner.read();
    if (chunk === null) {
      this.closed = true;
      return false;
    }
    if (chunk.byteLength > 0) {
      this.buf = this.buf.byteLength > 0 ? concat(this.buf, chunk) : chunk;
    }
    return true;
  }

  peek(): Uint8Array {
    return this.buf;
  }

  consume(n: number): Uint8Array {
    const out = this.buf.subarray(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }

  close(): void {
    this.closed = true;
    this.inner.close();
  }
}

export interface Http11ExchangeResult {
  response: HttpResponse;
  keepAlive: boolean;
}

function buildHttp11Head(req: HttpRequest, keepAlive: boolean): { head: Uint8Array; body: Uint8Array } {
  const u = new URL(req.url);
  const path = `${u.pathname || "/"}${u.search}`;
  const bodyBytes =
    typeof req.body === "string" ? utf8(req.body) : req.body ? req.body : new Uint8Array(0);

  const headers: Record<string, string> = {};
  if (req.headers) {
    for (const [k, v] of Object.entries(req.headers)) headers[k] = v;
  }
  const hasHeader = (name: string) =>
    Object.keys(headers).some((k) => k.toLowerCase() === name.toLowerCase());

  if (!hasHeader("host")) {
    headers["Host"] = u.port && u.port !== "443" ? `${u.hostname}:${u.port}` : u.hostname;
  }
  if (!hasHeader("accept-encoding")) {
    headers["Accept-Encoding"] = "gzip";
  }
  if (!hasHeader("connection")) {
    headers["Connection"] = keepAlive ? "keep-alive" : "close";
  }
  if (bodyBytes.byteLength > 0 && !hasHeader("content-length")) {
    headers["Content-Length"] = String(bodyBytes.byteLength);
  }

  let headText = `${req.method.toUpperCase()} ${path} HTTP/1.1\r\n`;
  for (const [k, v] of Object.entries(headers)) {
    headText += `${k}: ${v}\r\n`;
  }
  headText += "\r\n";
  return { head: utf8(headText), body: bodyBytes };
}

function parseHeaders(rawHead: string, url: string): { status: number; headers: Map<string, string[]> } {
  const lines = rawHead.split("\r\n");
  const statusMatch = /^HTTP\/\d+\.\d+\s+(\d{3})/.exec(lines[0] ?? "");
  if (!statusMatch) throw new Error(`http11: malformed status line "${lines[0] ?? ""}" for ${url}`);
  const status = Number(statusMatch[1]);

  const respHeaders = new Map<string, string[]>();
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]!;
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const k = line.slice(0, colon).trim().toLowerCase();
    const v = line.slice(colon + 1).trim();
    const list = respHeaders.get(k);
    if (list) list.push(v);
    else respHeaders.set(k, [v]);
  }
  return { status, headers: respHeaders };
}

async function performBufferedHttp11(
  bs: BufferedByteStream,
  req: HttpRequest,
  requestKeepAlive: boolean,
): Promise<Http11ExchangeResult> {
  const { head, body } = buildHttp11Head(req, requestKeepAlive);
  await bs.write(body.byteLength > 0 ? concat(head, body) : head);

  let headerEnd = -1;
  while ((headerEnd = indexOfCrlfCrlf(bs.peek())) < 0) {
    if (!(await bs.readMore())) {
      throw new Error(`http11: EOF before response headers for ${req.url}`);
    }
  }

  const rawHead = fromUtf8(bs.consume(headerEnd));
  bs.consume(4); // CRLFCRLF

  const { status, headers: respHeaders } = parseHeaders(rawHead, req.url);
  const transferEncoding = (respHeaders.get("transfer-encoding") ?? []).join(",").toLowerCase();
  const contentLengthStr = respHeaders.get("content-length")?.[0];
  const contentLength = contentLengthStr !== undefined ? Number(contentLengthStr) : undefined;
  const isChunked = transferEncoding.includes("chunked");
  const connHdr = (respHeaders.get("connection") ?? []).join(",").toLowerCase();
  const serverAllowsKeepAlive = requestKeepAlive && !connHdr.includes("close");

  let rawBody: Uint8Array;
  let canKeepAlive = serverAllowsKeepAlive;

  if (req.method.toUpperCase() === "HEAD" || status === 204 || status === 304) {
    rawBody = new Uint8Array(0);
  } else if (isChunked) {
    const bodyChunks: Uint8Array[] = [];
    let loaded = 0;
    const ensure = async (minBytes: number) => {
      while (bs.peek().byteLength < minBytes) {
        if (!(await bs.readMore())) throw new Error("http11: unexpected EOF in chunked body");
      }
    };
    for (;;) {
      let crlf = indexOfCrlf(bs.peek());
      while (crlf < 0) {
        if (!(await bs.readMore())) throw new Error("http11: unexpected EOF reading chunk size");
        crlf = indexOfCrlf(bs.peek());
      }
      const sizeLine = fromUtf8(bs.consume(crlf)).split(";")[0]!.trim();
      bs.consume(2); // CRLF
      const size = parseInt(sizeLine, 16);
      if (!Number.isFinite(size) || size < 0) {
        throw new Error(`http11: invalid chunk size "${sizeLine}"`);
      }
      if (size === 0) {
        // Drain trailers through terminating CRLF.
        for (;;) {
          let tCrlf = indexOfCrlf(bs.peek());
          while (tCrlf < 0) {
            if (!(await bs.readMore())) {
              canKeepAlive = false;
              break;
            }
            tCrlf = indexOfCrlf(bs.peek());
          }
          if (tCrlf < 0) break;
          bs.consume(tCrlf + 2);
          if (tCrlf === 0) break;
        }
        break;
      }
      await ensure(size + 2);
      const part = bs.consume(size).slice();
      bs.consume(2); // trailing CRLF
      bodyChunks.push(part);
      loaded += part.byteLength;
      req.onProgress?.(loaded, undefined);
    }
    rawBody = concat(...bodyChunks);
  } else if (contentLength !== undefined && Number.isFinite(contentLength) && contentLength >= 0) {
    const bodyChunks: Uint8Array[] = [];
    let loaded = 0;
    while (loaded < contentLength) {
      if (bs.peek().byteLength === 0) {
        if (!(await bs.readMore())) break;
      }
      const avail = bs.peek().byteLength;
      if (avail === 0) continue;
      const takeLen = Math.min(avail, contentLength - loaded);
      const part = bs.consume(takeLen).slice();
      bodyChunks.push(part);
      loaded += part.byteLength;
      req.onProgress?.(loaded, contentLength);
    }
    if (loaded < contentLength) canKeepAlive = false;
    rawBody = concat(...bodyChunks);
  } else {
    // EOF-delimited body cannot be kept alive.
    canKeepAlive = false;
    const bodyChunks: Uint8Array[] = [];
    let loaded = 0;
    if (bs.peek().byteLength > 0) {
      const part = bs.consume(bs.peek().byteLength).slice();
      bodyChunks.push(part);
      loaded += part.byteLength;
      req.onProgress?.(loaded, undefined);
    }
    while (await bs.readMore()) {
      const avail = bs.peek().byteLength;
      if (avail > 0) {
        const part = bs.consume(avail).slice();
        bodyChunks.push(part);
        loaded += part.byteLength;
        req.onProgress?.(loaded, undefined);
      }
    }
    rawBody = concat(...bodyChunks);
  }

  const contentEncoding = respHeaders.get("content-encoding")?.[0] ?? "";
  const decoded = await decompressBody(contentEncoding, rawBody);

  return {
    response: {
      status,
      url: req.url,
      headers: respHeaders,
      body: decoded,
      via: "wisp",
    },
    keepAlive: canKeepAlive && !bs.closed,
  };
}

export async function performHttp11OverStream(
  stream: ByteStream,
  req: HttpRequest,
): Promise<HttpResponse> {
  const bs = new BufferedByteStream(stream);
  const { response } = await performBufferedHttp11(bs, req, false);
  return response;
}

interface PooledConn {
  bs: BufferedByteStream;
  idleSince: number;
}

export interface WispHttpClientOptions {
  /** Enable per-origin HTTP/1.1 Keep-Alive + TLS 1.3 connection pooling. Default true. */
  keepAlive?: boolean;
  /** Max idle pooled TLS connections per origin (host:port). Default 4. */
  maxIdlePerOrigin?: number;
  /** Idle connection TTL in ms. Default 45_000. */
  idleTimeoutMs?: number;
}

/**
 * Pure-TS HTTP/1.1 + TLS 1.3 client over any zero-logic Wisp v1 L4 TCP forwarder.
 * The relay never sees plaintext Apple credentials, cookies, tokens, SPC/CKC, or payloads.
 */
export class PureTsWispHttpClient implements StreamingHttpClient {
  private wisp: WispClient | null = null;
  private activeWispUrl = "";
  private includeAppleRootCA = true;
  private readonly keepAliveEnabled: boolean;
  private readonly maxIdlePerOrigin: number;
  private readonly idleTimeoutMs: number;
  private readonly pool = new Map<string, PooledConn[]>();

  constructor(opts?: WispHttpClientOptions) {
    this.keepAliveEnabled = opts?.keepAlive ?? true;
    this.maxIdlePerOrigin = Math.max(1, opts?.maxIdlePerOrigin ?? 4);
    this.idleTimeoutMs = Math.max(5_000, opts?.idleTimeoutMs ?? 45_000);
  }

  getEngineLabel(): string {
    return "Pure-TS TLS 1.3 (WebCrypto, Keep-Alive Pool)";
  }

  getWispUrl(): string {
    return this.activeWispUrl;
  }

  async connect(wispUrl: string, includeAppleRootCA = true): Promise<void> {
    const normalized = wispUrl.trim();
    if (!normalized) throw new Error("Wisp relay URL must not be empty");
    this.includeAppleRootCA = includeAppleRootCA;
    if (this.wisp && this.activeWispUrl === normalized) return;
    this.close();
    this.wisp = new WispClient(normalized);
    this.activeWispUrl = normalized;
  }

  close(): void {
    for (const list of this.pool.values()) {
      for (const conn of list) conn.bs.close();
    }
    this.pool.clear();
    if (this.wisp) {
      this.wisp.close();
      this.wisp = null;
    }
    this.activeWispUrl = "";
  }

  private takePooled(originKey: string): BufferedByteStream | null {
    if (!this.keepAliveEnabled) return null;
    const list = this.pool.get(originKey);
    if (!list || list.length === 0) return null;
    const now = Date.now();
    while (list.length > 0) {
      const conn = list.pop()!;
      if (!conn.bs.closed && now - conn.idleSince <= this.idleTimeoutMs) {
        return conn.bs;
      }
      conn.bs.close();
    }
    return null;
  }

  private returnPooled(originKey: string, bs: BufferedByteStream): void {
    if (!this.keepAliveEnabled || bs.closed) {
      bs.close();
      return;
    }
    let list = this.pool.get(originKey);
    if (!list) {
      list = [];
      this.pool.set(originKey, list);
    }
    while (list.length >= this.maxIdlePerOrigin) {
      const oldest = list.shift();
      oldest?.bs.close();
    }
    list.push({ bs, idleSince: Date.now() });
  }

  private async openTls(hostname: string, port: number): Promise<BufferedByteStream> {
    if (!this.wisp) {
      throw new Error("PureTsWispHttpClient not connected — call connect(wispUrl) first");
    }
    const tcp = await this.wisp.openTcp(hostname, port);
    try {
      const tls = await Tls13Stream.connect(tcp, hostname, {
        includeAppleRootCA: this.includeAppleRootCA && isAppleGsaHost(hostname),
      });
      return new BufferedByteStream(tls);
    } catch (err) {
      tcp.close();
      throw err;
    }
  }

  private async doSingleHop(req: HttpRequest): Promise<HttpResponse> {
    const u = new URL(req.url);
    const port = u.port ? Number(u.port) : 443;
    const originKey = `${u.hostname.toLowerCase()}:${port}`;

    // Attempt 0: try pooled connection if available. Attempt 1: fresh TLS 1.3 connection.
    for (let attempt = 0; attempt < 2; attempt++) {
      const pooled = attempt === 0 ? this.takePooled(originKey) : null;
      const bs = pooled ?? (await this.openTls(u.hostname, port));
      try {
        const { response, keepAlive } = await performBufferedHttp11(
          bs,
          req,
          this.keepAliveEnabled,
        );
        if (keepAlive) this.returnPooled(originKey, bs);
        else bs.close();
        return response;
      } catch (err) {
        bs.close();
        if (pooled && attempt === 0 && !req.signal?.aborted) {
          // Stale pooled keep-alive socket closed by server; transparently retry on a fresh socket.
          continue;
        }
        throw err;
      }
    }
    throw new Error(`http11: exhausted attempts for ${req.url}`);
  }

  async do(req: HttpRequest): Promise<HttpResponse> {
    if (!this.wisp) {
      throw new Error("PureTsWispHttpClient not connected — call connect(wispUrl) first");
    }

    let currentUrl = req.url;
    let currentReq = req;
    const startedOnGsa = isAppleGsaHost(new URL(req.url).hostname);
    for (let hop = 0; ; hop++) {
      const resp = await this.doSingleHop({ ...currentReq, url: currentUrl });
      const loc = resp.headers.get("location")?.[0];
      if (
        req.redirect !== "manual" &&
        loc &&
        [301, 302, 303, 307, 308].includes(resp.status)
      ) {
        if (hop >= 5) throw new Error(`http11: too many redirects for ${req.url}`);
        const nextUrl = new URL(loc, currentUrl).toString();
        if (startedOnGsa) assertGsaRedirectTarget(nextUrl);
        currentUrl = nextUrl;
        if (
          resp.status === 303 ||
          ((resp.status === 301 || resp.status === 302) &&
            currentReq.method.toUpperCase() === "POST")
        ) {
          currentReq = { ...currentReq, method: "GET", body: undefined };
        }
        continue;
      }
      return resp;
    }
  }

  async stream(req: HttpRequest): Promise<StreamingHttpResponse> {
    // Dedicated non-pooled TLS stream for long-lived streaming reads (segments / live radio fallback).
    let currentUrl = req.url;
    let currentReq = req;
    const startedOnGsa = isAppleGsaHost(new URL(req.url).hostname);
    for (let hop = 0; ; hop++) {
      const u = new URL(currentUrl);
      const port = u.port ? Number(u.port) : 443;
      const bs = await this.openTls(u.hostname, port);
      try {
        const { head, body } = buildHttp11Head({ ...currentReq, url: currentUrl }, false);
        await bs.write(body.byteLength > 0 ? concat(head, body) : head);

        let headerEnd = -1;
        while ((headerEnd = indexOfCrlfCrlf(bs.peek())) < 0) {
          if (!(await bs.readMore())) {
            throw new Error(`http11: EOF before response headers for ${currentUrl}`);
          }
        }
        const rawHead = fromUtf8(bs.consume(headerEnd));
        bs.consume(4);
        const { status, headers: respHeaders } = parseHeaders(rawHead, currentUrl);

        const loc = respHeaders.get("location")?.[0];
        if (
          req.redirect !== "manual" &&
          loc &&
          [301, 302, 303, 307, 308].includes(status)
        ) {
          bs.close();
          if (hop >= 5) throw new Error(`http11: too many redirects for ${req.url}`);
          const nextUrl = new URL(loc, currentUrl).toString();
          if (startedOnGsa) assertGsaRedirectTarget(nextUrl);
          currentUrl = nextUrl;
          continue;
        }

        const transferEncoding = (respHeaders.get("transfer-encoding") ?? []).join(",").toLowerCase();
        const contentLengthStr = respHeaders.get("content-length")?.[0];
        const contentLength = contentLengthStr !== undefined ? Number(contentLengthStr) : undefined;
        const isChunked = transferEncoding.includes("chunked");
        const contentEncoding = (respHeaders.get("content-encoding")?.[0] ?? "").trim().toLowerCase();

        let remaining = contentLength !== undefined && Number.isFinite(contentLength) ? contentLength : -1;
        const rawStream = new ReadableStream<Uint8Array>({
          async pull(controller) {
            try {
              if (isChunked) {
                let crlf = indexOfCrlf(bs.peek());
                while (crlf < 0) {
                  if (!(await bs.readMore())) {
                    bs.close();
                    controller.close();
                    return;
                  }
                  crlf = indexOfCrlf(bs.peek());
                }
                const sizeLine = fromUtf8(bs.consume(crlf)).split(";")[0]!.trim();
                bs.consume(2);
                const size = parseInt(sizeLine, 16);
                if (!Number.isFinite(size) || size <= 0) {
                  bs.close();
                  controller.close();
                  return;
                }
                while (bs.peek().byteLength < size + 2) {
                  if (!(await bs.readMore())) throw new Error("http11: truncated chunk");
                }
                const part = bs.consume(size).slice();
                bs.consume(2);
                controller.enqueue(part);
                return;
              }

              if (remaining === 0) {
                bs.close();
                controller.close();
                return;
              }
              if (bs.peek().byteLength === 0) {
                if (!(await bs.readMore())) {
                  bs.close();
                  controller.close();
                  return;
                }
              }
              const avail = bs.peek().byteLength;
              if (avail === 0) return;
              const take = remaining > 0 ? Math.min(avail, remaining) : avail;
              const part = bs.consume(take).slice();
              if (remaining > 0) remaining -= part.byteLength;
              controller.enqueue(part);
              if (remaining === 0) {
                bs.close();
                controller.close();
              }
            } catch (err) {
              bs.close();
              controller.error(err);
            }
          },
          cancel() {
            bs.close();
          },
        });

        const finalBody =
          contentEncoding === "gzip" || contentEncoding === "deflate"
            ? (rawStream as unknown as ReadableStream<BufferSource>).pipeThrough(
                new DecompressionStream(contentEncoding),
              )
            : rawStream;

        return {
          status,
          url: currentUrl,
          headers: respHeaders,
          body: finalBody,
          via: "wisp",
        };
      } catch (err) {
        bs.close();
        throw err;
      }
    }
  }
}
