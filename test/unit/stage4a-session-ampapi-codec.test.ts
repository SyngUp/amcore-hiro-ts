import { describe, expect, it } from "vitest";
import {
  AmpApiClient,
  DEFAULT_EDGE_API_BASE,
  formatArtworkUrl,
  normalizeSong,
} from "../../src/ampapi/index.js";
import { getLibraryMusicVideos } from "../../src/ampapi/library.js";
import { EncryptedStateStore, MemoryStateStore, createAesGcmStorageCodec } from "../../src/store/index.js";
import type { HttpClient, HttpRequest } from "../../src/net/http.js";
import { utf8 } from "../../src/util/bytes.js";

describe("Stage 4A: AMP API Edge routing, 0x0ss artwork, artistCredits, and MV endpoints", () => {
  it("formats 0x0ss original artwork URLs and JPEG quality suffixes (Go #51)", () => {
    const tpl = "https://is1-ssl.mzstatic.com/image/thumb/Music/v4/aa/bb/cc/cover.jpg/{w}x{h}bb.{f}";
    expect(formatArtworkUrl(tpl, { size: "0x0ss" })).toBe(
      "https://is1-ssl.mzstatic.com/image/thumb/Music/v4/aa/bb/cc/cover.jpg/0x0ss.jpg",
    );
    expect(formatArtworkUrl(tpl, { size: 1000, quality: 85 })).toBe(
      "https://is1-ssl.mzstatic.com/image/thumb/Music/v4/aa/bb/cc/cover.jpg/1000x1000bb-85.jpg",
    );
    expect(formatArtworkUrl(tpl, { variant: "0x0ss", quality: 90 })).toBe(
      "https://is1-ssl.mzstatic.com/image/thumb/Music/v4/aa/bb/cc/cover.jpg/0x0ss-90.jpg",
    );
  });

  it("retains ordered artistCredits and previewUrl on normalized songs (Go #35/#42)", () => {
    const song = normalizeSong({
      id: "12345",
      type: "songs",
      attributes: {
        name: "Test Song",
        artistName: "A & B",
        albumName: "Album",
        genreNames: ["Pop"],
        previews: [{ url: "https://audio-ssl.itunes.apple.com/preview.m4a" }],
      },
      relationships: {
        artists: {
          data: [
            { id: "101", attributes: { name: "Artist A" } },
            { id: "202", attributes: { name: "Artist B" } },
          ],
        },
        albums: {
          data: [
            {
              id: "999",
              attributes: { name: "Album", artistName: "Artist A", isCompilation: false },
              relationships: {
                artists: { data: [{ id: "101", attributes: { name: "Artist A" } }] },
              },
            },
          ],
        },
      },
    })!;
    expect(song.artistCredits).toEqual([
      { id: "101", name: "Artist A" },
      { id: "202", name: "Artist B" },
    ]);
    expect(song.albumArtistCredits).toEqual([{ id: "101", name: "Artist A" }]);
    expect(song.previewUrl).toBe("https://audio-ssl.itunes.apple.com/preview.m4a");
  });

  it("routes GET via EdgeAPIBase with fallback to primary and fetches artist/library music videos (Go #43/#49/#63)", async () => {
    const seenUrls: string[] = [];
    const mockHttp: HttpClient = {
      async do(req: HttpRequest) {
        seenUrls.push(req.url);
        if (req.url.startsWith(DEFAULT_EDGE_API_BASE)) {
          // Simulate edge 503 on first call, 200 on second call
          if (seenUrls.length === 1) {
            return { status: 503, url: req.url, headers: new Map(), body: utf8("{}"), via: "direct" };
          }
          return {
            status: 200,
            url: req.url,
            headers: new Map(),
            body: utf8(JSON.stringify({ data: [{ id: "mv2", type: "library-music-videos", attributes: { name: "Lib MV" } }] })),
            via: "direct",
          };
        }
        return {
          status: 200,
          url: req.url,
          headers: new Map(),
          body: utf8(
            JSON.stringify({
              data: [{ id: "mv1", type: "music-videos", attributes: { name: "Artist MV", artistName: "A", genreNames: [] } }],
            }),
          ),
          via: "direct",
        };
      },
    };

    const api = new AmpApiClient({
      http: mockHttp,
      developerTokenProvider: async () => ({ token: "dev.jwt.token" }),
    });
    expect(api.edgeApiBase).toBe(DEFAULT_EDGE_API_BASE);

    const artistMvs = await api.getArtistMusicVideos("jp", "101");
    expect(artistMvs.videos).toHaveLength(1);
    expect(artistMvs.videos[0]!.id).toBe("mv1");
    expect(seenUrls[0]).toContain("amp-api-edge.music.apple.com");
    expect(seenUrls[1]).toContain("amp-api.music.apple.com");

    const libMvs = await getLibraryMusicVideos(api, "mut-token");
    expect(libMvs.data).toHaveLength(1);
    expect(seenUrls[2]).toContain("/v1/me/library/music-videos");
  });
});

describe("Stage 4A: EncryptedStateStore and AES-256-GCM StorageCodec (Go #66)", () => {
  it("seals entries at rest, opens transparently, and migrates legacy plaintext", async () => {
    const rawStore = new MemoryStateStore();
    await rawStore.set("accounts/legacy.json", JSON.stringify({ id: "legacy", secret: "pw" }));

    const key = new Uint8Array(32).map((_, i) => (i * 7 + 3) & 0xff);
    const codec = createAesGcmStorageCodec(key, { acceptLegacyPlaintext: true });
    const encStore = new EncryptedStateStore(rawStore, codec);

    // Reads legacy plaintext seamlessly
    expect(await encStore.get("accounts/legacy.json")).toBe(JSON.stringify({ id: "legacy", secret: "pw" }));

    // Writes new entry sealed with amcore-enc-v1 envelope
    await encStore.set("accounts/new.json", JSON.stringify({ id: "new", token: "abc" }));
    const rawNew = await rawStore.get("accounts/new.json");
    expect(rawNew?.startsWith("amcore-enc-v1:")).toBe(true);
    expect(rawNew).not.toContain("abc");
    expect(await encStore.get("accounts/new.json")).toBe(JSON.stringify({ id: "new", token: "abc" }));

    // Migrates all legacy plaintext entries in-place
    const migrated = await encStore.migrateAll("accounts/");
    expect(migrated).toBe(2);
    const rawLegacyAfter = await rawStore.get("accounts/legacy.json");
    expect(rawLegacyAfter?.startsWith("amcore-enc-v1:")).toBe(true);
    expect(await encStore.get("accounts/legacy.json")).toBe(JSON.stringify({ id: "legacy", secret: "pw" }));
  });
});
