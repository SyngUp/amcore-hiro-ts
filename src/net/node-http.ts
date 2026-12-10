// Node implementation of HttpClient (tests / CLI only, never bundled into the
// browser build). Uses standard Node/WebPKI roots for normal endpoints and
// scopes Apple's private Root CAs (G1/G2/G3) strictly to Apple GSA hosts.

import https from "node:https";
import tls from "node:tls";
import zlib from "node:zlib";
import { Readable } from "node:stream";
import { APPLE_ROOT_CAS_PEM, assertGsaRedirectTarget, isAppleGsaHost } from "./root-cas.js";
import type { HttpRequest, HttpResponse, StreamingHttpClient, StreamingHttpResponse } from "./http.js";

const publicAgent = new https.Agent({
  keepAlive: true,
  maxSockets: 8,
});

const gsaAgent = new https.Agent({
  keepAlive: true,
  maxSockets: 8,
  ca: [...tls.rootCertificates, ...APPLE_ROOT_CAS_PEM],
});

/** Selects the TLS agent for `hostname` (Apple Root CAs scoped strictly to GSA hosts). */
export function selectNodeHttpsAgent(hostname: string): https.Agent {
  return isAppleGsaHost(hostname) ? gsaAgent : publicAgent;
}

function collectHeaders(raw: string[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const k = raw[i]!.toLowerCase();
    const list = out.get(k);
    if (list) list.push(raw[i + 1]!);
    else out.set(k, [raw[i + 1]!]);
  }
  return out;
}

function decompress(enc: string | undefined, buf: Buffer): Buffer {
  switch ((enc ?? "").toLowerCase()) {
    case "gzip":
      return zlib.gunzipSync(buf);
    case "deflate":
      return zlib.inflateSync(buf);
    case "br":
      return zlib.brotliDecompressSync(buf);
    default:
      return buf;
  }
}

export class NodeHttpClient implements StreamingHttpClient {
  private raw(req: HttpRequest, url: string): Promise<import("node:http").IncomingMessage> {
    return new Promise((resolve, reject) => {
      const u = new URL(url);
      const body = typeof req.body === "string" ? Buffer.from(req.body) : req.body ? Buffer.from(req.body) : undefined;
      const headers: Record<string, string> = { ...(req.headers ?? {}) };
      if (body && !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) {
        headers["Content-Length"] = String(body.length);
      }
      const agent = selectNodeHttpsAgent(u.hostname);
      const r = https.request(
        { method: req.method, hostname: u.hostname, port: u.port || 443, path: u.pathname + u.search, headers, agent, signal: req.signal },
        resolve,
      );
      r.on("error", reject);
      r.setTimeout(60_000, () => r.destroy(new Error(`timeout: ${url}`)));
      if (body) r.write(body);
      r.end();
    });
  }

  private async follow(req: HttpRequest): Promise<{ res: import("node:http").IncomingMessage; url: string }> {
    let url = req.url;
    let cur = req;
    const startedOnGsa = isAppleGsaHost(new URL(req.url).hostname);
    for (let hops = 0; ; hops++) {
      const res = await this.raw(cur, url);
      const loc = res.headers.location;
      if (req.redirect !== "manual" && loc && [301, 302, 303, 307, 308].includes(res.statusCode ?? 0)) {
        res.resume();
        if (hops >= 5) throw new Error(`too many redirects: ${req.url}`);
        const nextUrl = new URL(loc, url).toString();
        if (startedOnGsa) assertGsaRedirectTarget(nextUrl);
        url = nextUrl;
        if (res.statusCode === 303 || ((res.statusCode === 301 || res.statusCode === 302) && cur.method === "POST")) {
          cur = { ...cur, method: "GET", body: undefined };
        }
        continue;
      }
      return { res, url };
    }
  }

  async do(req: HttpRequest): Promise<HttpResponse> {
    const { res, url } = await this.follow(req);
    const chunks: Buffer[] = [];
    for await (const c of res) chunks.push(c as Buffer);
    const body = decompress(res.headers["content-encoding"] as string | undefined, Buffer.concat(chunks));
    return { status: res.statusCode ?? 0, url, headers: collectHeaders(res.rawHeaders), body: new Uint8Array(body), via: "node" };
  }

  async stream(req: HttpRequest): Promise<StreamingHttpResponse> {
    const { res, url } = await this.follow(req);
    return {
      status: res.statusCode ?? 0,
      url,
      headers: collectHeaders(res.rawHeaders),
      body: Readable.toWeb(res) as unknown as ReadableStream<Uint8Array>,
      via: "node",
    };
  }
}
