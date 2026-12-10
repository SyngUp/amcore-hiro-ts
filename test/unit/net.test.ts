import { describe, expect, it } from "vitest";
import { provisionStore } from "../../src/account/provisioning.js";
import { identityFromUsername } from "../../src/fairplay/identity.js";
import {
  RequestGate,
  assertAllowedCredentialURL,
  fetchDirectWithFallback,
  performHttp11OverStream,
  type ByteStream,
  type HttpClient,
  type HttpRequest,
  type HttpResponse,
} from "../../src/net/index.js";
import { fromUtf8, utf8 } from "../../src/util/bytes.js";
import { plistEncode } from "../../src/util/plist.js";

function mockStream(chunks: Uint8Array[]): ByteStream & { written: Uint8Array[] } {
  let idx = 0;
  const written: Uint8Array[] = [];
  return {
    written,
    async write(data: Uint8Array) {
      written.push(data.slice());
    },
    async read() {
      if (idx >= chunks.length) return null;
      return chunks[idx++]!;
    },
    close() {
      idx = chunks.length;
    },
  };
}

describe("net layer: credential pinning, RequestGate, direct-first fallback, HTTP/1.1 framing", () => {
  it("enforces HTTPS credential pinning to Apple domains", () => {
    expect(assertAllowedCredentialURL("https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps").hostname).toBe(
      "play.itunes.apple.com",
    );
    expect(assertAllowedCredentialURL("https://s.mzstatic.com/skdtool_2021_certbundle.bin").hostname).toBe(
      "s.mzstatic.com",
    );
    expect(() => assertAllowedCredentialURL("http://play.itunes.apple.com/x")).toThrow(/non-HTTPS/);
    expect(() => assertAllowedCredentialURL("https://evil.example.com/steal")).toThrow(/untrusted host/);
  });

  it("orders queued tasks by priority (playback > manifest > data)", async () => {
    const gate = new RequestGate({ maxConcurrent: 1, requestsPerSecond: 1000, burst: 1000 });
    const order: string[] = [];
    let releaseFirst!: () => void;
    let markStarted!: () => void;
    const started = new Promise<void>((r) => {
      markStarted = r;
    });

    const p0 = gate.run(
      () =>
        new Promise<void>((res) => {
          order.push("first");
          releaseFirst = res;
          markStarted();
        }),
      { priority: "data" },
    );
    await started;
    const pData = gate.run(async () => {
      order.push("data");
    }, { priority: "data" });
    const pManifest = gate.run(async () => {
      order.push("manifest");
    }, { priority: "manifest" });
    const pPlayback = gate.run(async () => {
      order.push("playback");
    }, { priority: "playback" });

    releaseFirst();
    await Promise.all([p0, pData, pManifest, pPlayback]);
    expect(order).toEqual(["first", "playback", "manifest", "data"]);
  });

  it("uses direct fetch first and falls back to relay only on failure", async () => {
    const calls: string[] = [];
    const directOk: HttpClient = {
      async do(req: HttpRequest): Promise<HttpResponse> {
        calls.push(`direct:${req.url}`);
        return { status: 200, url: req.url, headers: new Map(), body: utf8("direct-ok"), via: "direct" };
      },
    };
    const directFail: HttpClient = {
      async do(req: HttpRequest): Promise<HttpResponse> {
        calls.push(`direct-fail:${req.url}`);
        throw new TypeError("Failed to fetch");
      },
    };
    const fallback: HttpClient = {
      async do(req: HttpRequest): Promise<HttpResponse> {
        calls.push(`wisp:${req.url}`);
        return { status: 200, url: req.url, headers: new Map(), body: utf8("relay-ok"), via: "wisp" };
      },
    };

    const r1 = await fetchDirectWithFallback({
      label: "cover",
      url: "https://is1-ssl.mzstatic.com/test.jpg",
      directHttp: directOk,
      fallbackHttp: fallback,
    });
    expect(r1.via).toBe("direct");
    expect(fromUtf8(r1.body)).toBe("direct-ok");

    const r2 = await fetchDirectWithFallback({
      label: "cover",
      url: "https://is1-ssl.mzstatic.com/test2.jpg",
      directHttp: directFail,
      fallbackHttp: fallback,
    });
    expect(r2.via).toBe("wisp");
    expect(fromUtf8(r2.body)).toBe("relay-ok");
    expect(calls).toEqual([
      "direct:https://is1-ssl.mzstatic.com/test.jpg",
      "direct-fail:https://is1-ssl.mzstatic.com/test2.jpg",
      "wisp:https://is1-ssl.mzstatic.com/test2.jpg",
    ]);
  });

  it("decodes chunked HTTP/1.1 response cleanly over ByteStream", async () => {
    const stream = mockStream([
      utf8("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Test: a\r\n\r\n5\r\nhello"),
      utf8("\r\n6\r\n world\r\n0\r\n\r\n"),
    ]);
    const resp = await performHttp11OverStream(stream, {
      method: "GET",
      url: "https://play.itunes.apple.com/test",
    });
    expect(resp.status).toBe(200);
    expect(fromUtf8(resp.body)).toBe("hello world");
    expect(resp.headers.get("x-test")).toEqual(["a"]);
  });

  it("rejects non-Apple or non-HTTPS midStartProvisioning URLs and annotates GSA TLS failures", async () => {
    const id = identityFromUsername("user@example.com");
    const bagBody = utf8(plistEncode({ "amd-finish-provisioning": "https://play.itunes.apple.com/finish" }));
    const badLookupBody = utf8(
      plistEncode({ urls: { midStartProvisioning: "https://evil.example.com/start" } }),
    );
    const badHostClient: HttpClient = {
      async do(req: HttpRequest): Promise<HttpResponse> {
        if (req.url.includes("bag.xml")) {
          return { status: 200, url: req.url, headers: new Map(), body: bagBody, via: "custom" };
        }
        return { status: 200, url: req.url, headers: new Map(), body: badLookupBody, via: "custom" };
      },
    };
    await expect(provisionStore(badHostClient, id)).rejects.toThrow(/unexpected midStartProvisioning URL/);

    const tlsFailClient: HttpClient = {
      async do(req: HttpRequest): Promise<HttpResponse> {
        if (req.url.includes("bag.xml")) {
          return { status: 200, url: req.url, headers: new Map(), body: bagBody, via: "custom" };
        }
        throw Object.assign(new Error("unable to verify the first certificate"), {
          code: "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
        });
      },
    };
    await expect(provisionStore(tlsFailClient, id)).rejects.toThrow(
      /Apple GSA private root CA verification failed/,
    );
  });
});
