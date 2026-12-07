// Native browser fetch() client for direct Apple CDN traffic (zero relay bandwidth).
import type { HttpRequest, HttpResponse, StreamingHttpClient, StreamingHttpResponse } from "./http.js";

async function readResponseWithProgress(
  resp: Response,
  onProgress?: (loaded: number, total?: number) => void,
): Promise<Uint8Array> {
  const totalRaw = Number(resp.headers.get("content-length") ?? "0");
  const total = Number.isFinite(totalRaw) && totalRaw > 0 ? totalRaw : undefined;

  if (!resp.body || !onProgress) {
    const buf = new Uint8Array(await resp.arrayBuffer());
    onProgress?.(buf.byteLength, total ?? buf.byteLength);
    return buf;
  }

  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let loaded = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value && value.byteLength > 0) {
      chunks.push(value);
      loaded += value.byteLength;
      onProgress(loaded, total);
    }
  }

  const out = new Uint8Array(loaded);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export class DirectFetchHttpClient implements StreamingHttpClient {
  async do(req: HttpRequest): Promise<HttpResponse> {
    const init: RequestInit = {
      method: req.method,
      mode: "cors",
      credentials: "omit",
      redirect: req.redirect ?? "follow",
      signal: req.signal,
    };
    if (req.headers && Object.keys(req.headers).length > 0) {
      init.headers = req.headers;
    }
    if (req.body !== undefined) {
      init.body = typeof req.body === "string" ? req.body : (req.body as unknown as BodyInit);
    }

    const resp = await fetch(req.url, init);
    const body = await readResponseWithProgress(resp, req.onProgress);

    const headers = new Map<string, string[]>();
    resp.headers.forEach((value, key) => {
      const k = key.toLowerCase();
      const list = headers.get(k);
      if (list) list.push(value);
      else headers.set(k, [value]);
    });

    return {
      status: resp.status,
      url: resp.url || req.url,
      headers,
      body,
      via: "direct",
    };
  }

  async stream(req: HttpRequest): Promise<StreamingHttpResponse> {
    const init: RequestInit = {
      method: req.method,
      mode: "cors",
      credentials: "omit",
      redirect: req.redirect ?? "follow",
      signal: req.signal,
    };
    if (req.headers && Object.keys(req.headers).length > 0) {
      init.headers = req.headers;
    }
    if (req.body !== undefined) {
      init.body = typeof req.body === "string" ? req.body : (req.body as unknown as BodyInit);
    }
    const resp = await fetch(req.url, init);
    const headers = new Map<string, string[]>();
    resp.headers.forEach((value, key) => {
      const k = key.toLowerCase();
      const list = headers.get(k);
      if (list) list.push(value);
      else headers.set(k, [value]);
    });
    const body =
      resp.body ??
      new ReadableStream<Uint8Array>({
        start(c) {
          c.close();
        },
      });
    return {
      status: resp.status,
      url: resp.url || req.url,
      headers,
      body,
      via: "direct",
    };
  }
}
