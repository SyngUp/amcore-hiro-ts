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
