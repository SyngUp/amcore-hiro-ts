// Transport-agnostic HTTP contracts, HTTPS credential pinning, and Direct-First / Wisp-Fallback routing.

export type TransportVia = "direct" | "wisp" | "node" | "custom";

export interface HttpRequest {
  method: string;
  url: string;
  /** Header names are sent verbatim on control-plane transports (Wisp/TLS 1.3, Node). */
  headers?: Record<string, string>;
  body?: Uint8Array | string;
  /** "manual" returns 3xx responses as-is (required by Store login). Default "follow". */
  redirect?: "follow" | "manual";
  signal?: AbortSignal;
  /** Optional download byte progress callback. */
  onProgress?: (loaded: number, total?: number) => void;
}

export interface HttpResponse {
  status: number;
  url: string;
  /** Lower-cased header name -> values (multi-valued, e.g., set-cookie). */
  headers: Map<string, string[]>;
  body: Uint8Array;
  via: TransportVia;
}

export interface StreamingHttpResponse {
  status: number;
  url: string;
  headers: Map<string, string[]>;
  body: ReadableStream<Uint8Array>;
  via: TransportVia;
}

export interface HttpClient {
  do(req: HttpRequest): Promise<HttpResponse>;
}

export interface StreamingHttpClient extends HttpClient {
  stream(req: HttpRequest): Promise<StreamingHttpResponse>;
}

export interface RouteTraceEntry {
  label: string;
  url: string;
  via: TransportVia;
  bytes: number;
  elapsedMs: number;
  reusedConnection?: boolean;
  fallbackReason?: string;
}

export function header(resp: { headers: Map<string, string[]> }, name: string): string {
  return resp.headers.get(name.toLowerCase())?.[0] ?? "";
}

export function headerValues(resp: { headers: Map<string, string[]> }, name: string): string[] {
  return resp.headers.get(name.toLowerCase()) ?? [];
}

export class HttpStatusError extends Error {
  readonly status: number;
  readonly url: string;

  constructor(status: number, url: string, what = "request") {
    super(`${what}: HTTP ${status} for ${url}`);
    this.name = "HttpStatusError";
    this.status = status;
    this.url = url;
  }
}

export class StreamIdleTimeoutError extends Error {
  readonly retryable = true;
  readonly idleTimeoutMs: number;

  constructor(idleTimeoutMs: number, message?: string) {
    super(message ?? `net: stream stalled with no data for ${idleTimeoutMs}ms`);
    this.name = "StreamIdleTimeoutError";
    this.idleTimeoutMs = idleTimeoutMs;
  }
}

export class StreamRangeError extends Error {
  readonly retryable = false;
  readonly startOffset: number;
  readonly status: number;

  constructor(startOffset: number, status: number, message?: string) {
    super(message ?? `net: server ignored Range request from offset ${startOffset} (HTTP ${status})`);
    this.name = "StreamRangeError";
    this.startOffset = startOffset;
    this.status = status;
  }
}

export const DEFAULT_STREAM_IDLE_TIMEOUT_MS = 30_000;

/**
 * Wraps a ReadableStream<Uint8Array> with an inactivity watchdog that aborts
 * and throws StreamIdleTimeoutError when no bytes arrive within idleTimeoutMs.
 */
export function streamWithIdleTimeout(
  source: ReadableStream<Uint8Array>,
  idleTimeoutMs = DEFAULT_STREAM_IDLE_TIMEOUT_MS,
  signal?: AbortSignal,
): ReadableStream<Uint8Array> {
  if (!(idleTimeoutMs > 0) || !Number.isFinite(idleTimeoutMs)) return source;
  const reader = source.getReader();
  let timer: ReturnType<typeof setTimeout> | null = null;
  const clear = () => {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  };

  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (signal?.aborted) {
        clear();
        await reader.cancel(signal.reason).catch(() => {});
        controller.error(signal.reason ?? new Error("net: aborted"));
        return;
      }
      let timeoutErr: StreamIdleTimeoutError | null = null;
      const timeoutPromise = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          timeoutErr = new StreamIdleTimeoutError(idleTimeoutMs);
          reject(timeoutErr);
          void reader.cancel(timeoutErr).catch(() => {});
        }, idleTimeoutMs);
      });
      try {
        const res = await Promise.race([reader.read(), timeoutPromise]);
        clear();
        if (timeoutErr) throw timeoutErr;
        if (res.done) {
          controller.close();
          return;
        }
        if (res.value && res.value.byteLength > 0) {
          controller.enqueue(res.value);
        }
      } catch (err) {
        clear();
        if (!timeoutErr) {
          await reader.cancel(err).catch(() => {});
        }
        controller.error(timeoutErr ?? err);
      }
    },
    async cancel(reason) {
      clear();
      await reader.cancel(reason).catch(() => {});
    },
  });
}

export interface StreamBytesOptions {
  client: StreamingHttpClient | HttpClient;
  url: string;
  start?: number;
  end?: number;
  headers?: Record<string, string>;
  idleTimeoutMs?: number;
  signal?: AbortSignal;
}

/**
 * Streams bytes from `url` starting at `start` (using HTTP `Range`) with an idle watchdog.
 * - HTTP 416 yields nothing (EOF already reached).
 * - Non-206 when `start > 0` throws StreamRangeError so resume never corrupts output.
 */
export async function* streamBytesFromOffset(opts: StreamBytesOptions): AsyncGenerator<Uint8Array> {
  const start = opts.start ?? 0;
  if (!Number.isInteger(start) || start < 0) {
    throw new Error(`net: invalid start offset ${start}`);
  }
  if (opts.end !== undefined && (!Number.isInteger(opts.end) || opts.end < start)) {
    throw new Error(`net: invalid end offset ${opts.end}`);
  }
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  const hasAcceptEncoding = Object.keys(headers).some((k) => k.toLowerCase() === "accept-encoding");
  if (!hasAcceptEncoding) headers["Accept-Encoding"] = "identity";
  if (start > 0 || opts.end !== undefined) {
    headers["Range"] = opts.end !== undefined ? `bytes=${start}-${opts.end}` : `bytes=${start}-`;
  }

  const idleMs = opts.idleTimeoutMs ?? DEFAULT_STREAM_IDLE_TIMEOUT_MS;
  if ("stream" in opts.client && typeof opts.client.stream === "function") {
    const resp = await opts.client.stream({
      method: "GET",
      url: opts.url,
      headers,
      signal: opts.signal,
    });
    if (resp.status === 416) {
      await resp.body.cancel().catch(() => {});
      return;
    }
    if (start > 0 && resp.status !== 206) {
      await resp.body.cancel().catch(() => {});
      throw new StreamRangeError(start, resp.status);
    }
    if (resp.status !== 200 && resp.status !== 206) {
      await resp.body.cancel().catch(() => {});
      throw new HttpStatusError(resp.status, opts.url, "stream");
    }
    const guarded = streamWithIdleTimeout(resp.body, idleMs, opts.signal);
    const reader = guarded.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) yield value;
      }
    } finally {
      reader.releaseLock();
    }
    return;
  }

  const resp = await opts.client.do({
    method: "GET",
    url: opts.url,
    headers,
    signal: opts.signal,
  });
  if (resp.status === 416) return;
  if (start > 0 && resp.status !== 206) {
    throw new StreamRangeError(start, resp.status);
  }
  if (resp.status !== 200 && resp.status !== 206) {
    throw new HttpStatusError(resp.status, opts.url, "stream");
  }
  if (resp.body.byteLength > 0) yield resp.body;
}

export interface RetryOptions {
  retries?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  signal?: AbortSignal;
  isRetryable?: (err: unknown) => boolean;
}

function defaultRetryableError(err: unknown): boolean {
  if (err instanceof StreamIdleTimeoutError) return true;
  if (err instanceof StreamRangeError) return false;
  if (err instanceof HttpStatusError) {
    return err.status === 408 || err.status === 429 || err.status >= 500;
  }
  return true;
}

/**
 * Runs an idempotent GET/fetch operation with bounded exponential backoff retries.
 */
export async function withConservativeRetry<T>(
  fn: (attempt: number) => Promise<T>,
  opts: RetryOptions = {},
): Promise<T> {
  const maxRetries = Math.max(0, Math.trunc(opts.retries ?? 2));
  const baseDelayMs = Math.max(10, opts.baseDelayMs ?? 250);
  const maxDelayMs = Math.max(baseDelayMs, opts.maxDelayMs ?? 4_000);
  const check = opts.isRetryable ?? defaultRetryableError;

  let lastErr: unknown;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    if (opts.signal?.aborted) throw opts.signal.reason ?? new Error("net: aborted");
    try {
      return await fn(attempt);
    } catch (err) {
      lastErr = err;
      if (opts.signal?.aborted || attempt >= maxRetries || !check(err)) throw err;
      const waitMs = Math.min(maxDelayMs, baseDelayMs * (1 << attempt));
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          opts.signal?.removeEventListener("abort", onAbort);
          resolve();
        }, waitMs);
        const onAbort = () => {
          clearTimeout(timer);
          reject(opts.signal?.reason ?? new Error("net: aborted"));
        };
        opts.signal?.addEventListener("abort", onAbort, { once: true });
      });
    }
  }
  throw lastErr;
}

export const DEFAULT_APPLE_CREDENTIAL_SUFFIXES = [".apple.com", ".itunes.apple.com", ".mzstatic.com"] as const;

/**
 * Ensures authenticated Apple requests only traverse HTTPS to allowlisted hosts,
 * preventing redirect credential leakage (Authorization / Media-User-Token / X-Token / Cookie).
 */
export function assertAllowedCredentialURL(
  rawUrl: string,
  allowedHostsOrSuffixes: readonly string[] = DEFAULT_APPLE_CREDENTIAL_SUFFIXES,
  allowInsecureHttp = false,
): URL {
  const u = new URL(rawUrl);
  if (u.protocol !== "https:" && !(allowInsecureHttp && u.protocol === "http:")) {
    throw new Error(`net: refused non-HTTPS credential request to ${u.origin}`);
  }
  const host = u.hostname.toLowerCase();
  const ok = allowedHostsOrSuffixes.some((entry) => {
    const e = entry.toLowerCase();
    return e.startsWith(".") ? host.endsWith(e) || host === e.slice(1) : host === e;
  });
  if (!ok) {
    throw new Error(`net: refused credential request to untrusted host "${host}"`);
  }
  return u;
}

export interface DirectFallbackOptions {
  label: string;
  url: string;
  directHttp?: HttpClient;
  fallbackHttp: HttpClient;
  fallbackHeaders?: Record<string, string>;
  signal?: AbortSignal;
  onProgress?: (loaded: number, total?: number) => void;
  onTrace?: (entry: RouteTraceEntry) => void;
}

/**
 * Direct-first, relay-fallback GET helper for public/CDN data plane:
 * 1. Tries `directHttp` with NO custom headers (CORS simple GET, zero preflight, zero relay traffic).
 * 2. Falls back to `fallbackHttp` (pure-forwarding Wisp+TLS1.3 with custom UA/Cookie) ONLY on failure.
 */
export async function fetchDirectWithFallback(opts: DirectFallbackOptions): Promise<HttpResponse> {
  const { label, url, directHttp, fallbackHttp, fallbackHeaders, signal, onProgress, onTrace } = opts;
  let directError = "";

  if (directHttp) {
    const t0 = performance.now();
    try {
      const resp = await directHttp.do({ method: "GET", url, signal, onProgress });
      if (resp.status === 200 || resp.status === 206) {
        onTrace?.({
          label,
          url,
          via: resp.via,
          bytes: resp.body.byteLength,
          elapsedMs: Math.round(performance.now() - t0),
        });
        return resp;
      }
      directError = `direct HTTP ${resp.status}`;
    } catch (err) {
      if (signal?.aborted) throw err;
      directError = err instanceof Error ? err.message : String(err);
    }
  }

  const t1 = performance.now();
  try {
    const resp = await fallbackHttp.do({
      method: "GET",
      url,
      headers: fallbackHeaders,
      signal,
      onProgress,
    });
    if (resp.status !== 200 && resp.status !== 206) {
      throw new HttpStatusError(resp.status, url, label);
    }
    onTrace?.({
      label,
      url,
      via: resp.via,
      bytes: resp.body.byteLength,
      elapsedMs: Math.round(performance.now() - t1),
      fallbackReason: directError || undefined,
    });
    return resp;
  } catch (fallbackErr) {
    if (directError) {
      const fbMsg = fallbackErr instanceof Error ? fallbackErr.message : String(fallbackErr);
      throw new Error(`${label} failed (direct: ${directError}; fallback: ${fbMsg})`);
    }
    throw fallbackErr;
  }
}
