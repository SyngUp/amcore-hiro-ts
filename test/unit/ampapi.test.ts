import { describe, expect, it } from "vitest";
import {
  AmpApiClient,
  PlaybackApiError,
  extractWebPlayerJwt,
  parseAppleMusicUrl,
} from "../../src/ampapi/index.js";
import { searchCatalog } from "../../src/ampapi/browse.js";
import { getLibrarySongs } from "../../src/ampapi/library.js";
import type { HttpClient, HttpRequest, HttpResponse } from "../../src/net/http.js";
import { toB64, utf8 } from "../../src/util/bytes.js";

function makeJwt(headerObj: Record<string, unknown>, payloadObj: Record<string, unknown>): string {
  const h = toB64(utf8(JSON.stringify(headerObj))).replace(/=+$/, "");
  const p = toB64(utf8(JSON.stringify(payloadObj))).replace(/=+$/, "");
  return `${h}.${p}.signature`;
}

describe("ampapi: URL parsing, JWT extraction, retries, lyrics fallback, upload asset, library/browse", () => {
  it("parses Apple Music URLs including album ?i= song vs album modes and classical rules", () => {
    const songFromAlbum = parseAppleMusicUrl("https://music.apple.com/jp/album/demo/1000?i=2000");
    expect(songFromAlbum).toMatchObject({ storefront: "jp", type: "song", id: "2000", trackId: "2000" });

    const albumMode = parseAppleMusicUrl("https://music.apple.com/jp/album/demo/1000?i=2000", "album");
    expect(albumMode).toMatchObject({ storefront: "jp", type: "album", id: "1000", trackId: "2000" });

    const station = parseAppleMusicUrl("https://music.apple.com/us/station/apple-music-1/ra.978194965");
    expect(station).toMatchObject({ storefront: "us", type: "station", id: "ra.978194965" });

    expect(() =>
      parseAppleMusicUrl("https://classical.music.apple.com/us/music-video/x/123"),
    ).toThrow(/Classical/);
  });

  it("extracts WebPlayKid JWT over unrelated JWTs in web bundle", () => {
    const other = makeJwt({ alg: "ES256", kid: "OtherKid" }, { exp: 9_999_999_999 });
    const webPlay = makeJwt({ typ: "JWT", alg: "ES256", kid: "WebPlayKid" }, { exp: 9_999_999_999 });
    expect(extractWebPlayerJwt(`const a="${other}";const b="${webPlay}";`)).toBe(webPlay);
  });

  it("handles 401 refresh retry, syllable->plain lyrics 404 fallback, upload asset, and layered library/browse", async () => {
    const seenUrls: string[] = [];
    let tokenVersion = 1;
    let songAttempts = 0;

    const http: HttpClient = {
      async do(req: HttpRequest): Promise<HttpResponse> {
        seenUrls.push(`${req.method} ${req.url}`);
        if (req.url.includes("/songs/42/syllable-lyrics")) {
          return { status: 404, url: req.url, headers: new Map(), body: new Uint8Array(), via: "custom" };
        }
        if (req.url.includes("/songs/42/lyrics")) {
          return {
            status: 200,
            url: req.url,
            headers: new Map(),
            body: utf8(JSON.stringify({ data: [{ attributes: { ttml: "<tt><body><p begin='1s'>Hi</p></body></tt>" } }] })),
            via: "custom",
          };
        }
        if (req.url.includes("/songs/42")) {
          songAttempts++;
          if (songAttempts === 1) {
            return { status: 401, url: req.url, headers: new Map(), body: new Uint8Array(), via: "custom" };
          }
          return {
            status: 200,
            url: req.url,
            headers: new Map(),
            body: utf8(
              JSON.stringify({
                data: [
                  {
                    id: "42",
                    attributes: {
                      name: "Test Song",
                      artistName: "Test Artist",
                      albumName: "Test Album",
                      audioTraits: ["lossless", "hi-res-lossless"],
                      hasLyrics: true,
                    },
                  },
                ],
              }),
            ),
            via: "custom",
          };
        }
        if (req.url.includes("webPlayback")) {
          const parsed = JSON.parse(new TextDecoder().decode(req.body as Uint8Array)) as { universalLibraryId?: string };
          if (parsed.universalLibraryId === "i.bad") {
            return {
              status: 200,
              url: req.url,
              headers: new Map(),
              body: utf8(JSON.stringify({ failureType: "3077", customerMessage: "Region blocked" })),
              via: "custom",
            };
          }
          return {
            status: 200,
            url: req.url,
            headers: new Map(),
            body: utf8(
              JSON.stringify({
                songList: [
                  {
                    assets: [
                      { URL: "https://a1.blobstore.apple.com/upload.m4a", metadata: { fileExtension: "m4a" } },
                    ],
                  },
                ],
              }),
            ),
            via: "custom",
          };
        }
        return {
          status: 200,
          url: req.url,
          headers: new Map(),
          body: utf8(JSON.stringify({ data: [{ id: "ok" }] })),
          via: "custom",
        };
      },
    };

    const client = new AmpApiClient({
      http,
      developerTokenProvider: async (force) => {
        if (force) tokenVersion++;
        return { token: makeJwt({ kid: "WebPlayKid" }, { exp: Math.floor(Date.now() / 1000) + 3600, v: tokenVersion }) };
      },
      onMediaUserTokenRejected: async () => "mut-refreshed",
    });

    const song = await client.getSong("us", "42", { mediaUserToken: "mut-old" });
    expect(song.name).toBe("Test Song");
    expect(song.hiResLossless).toBe(true);
    expect(tokenVersion).toBe(2);

    const ttml = await client.getSongLyrics("mut-refreshed", "us", "42");
    expect(ttml).toContain("<tt>");

    const uploadUrl = await client.getUploadAsset("mut-refreshed", "i.123");
    expect(uploadUrl).toBe("https://a1.blobstore.apple.com/upload.m4a");

    await expect(client.getUploadAsset("mut-refreshed", "i.bad")).rejects.toThrow(PlaybackApiError);

    const lib = await getLibrarySongs(client, "mut-refreshed", { limit: 10 });
    expect(lib.data).toHaveLength(1);
    const search = await searchCatalog(client, "us", "hello", { limit: 5 });
    expect(search).toHaveProperty("data");
    expect(seenUrls.some((u) => u.includes("/v1/me/library/songs"))).toBe(true);
    expect(seenUrls.some((u) => u.includes("/v1/catalog/us/search"))).toBe(true);
  });
});
