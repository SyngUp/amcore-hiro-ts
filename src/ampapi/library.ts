// Optional layered subpath (`amcore-hiro-ts/ampapi/library`) for Browser Ringo & AMDL library operations.

import type { AmpApiClient } from "./client.js";

export interface PageOptions {
  limit?: number;
  offset?: number;
  signal?: AbortSignal;
}

export interface LibraryPage<T = Record<string, unknown>> {
  data: T[];
  next?: string;
  meta?: Record<string, unknown>;
}

export function getLibrarySongs(
  client: AmpApiClient,
  mediaUserToken: string,
  opts?: PageOptions,
): Promise<LibraryPage> {
  return client.requestJson<LibraryPage>({
    pathOrUrl: "/v1/me/library/songs",
    query: {
      l: client.language,
      limit: String(opts?.limit ?? 100),
      offset: opts?.offset ? String(opts.offset) : undefined,
      include: "catalog",
    },
    mediaUserToken,
    signal: opts?.signal,
  });
}

export function getLibraryAlbums(
  client: AmpApiClient,
  mediaUserToken: string,
  opts?: PageOptions,
): Promise<LibraryPage> {
  return client.requestJson<LibraryPage>({
    pathOrUrl: "/v1/me/library/albums",
    query: {
      l: client.language,
      limit: String(opts?.limit ?? 100),
      offset: opts?.offset ? String(opts.offset) : undefined,
      include: "catalog",
    },
    mediaUserToken,
    signal: opts?.signal,
  });
}

export function getLibraryAlbum(
  client: AmpApiClient,
  mediaUserToken: string,
  libraryAlbumId: string,
  signal?: AbortSignal,
): Promise<LibraryPage> {
  return client.requestJson<LibraryPage>({
    pathOrUrl: `/v1/me/library/albums/${encodeURIComponent(libraryAlbumId)}`,
    query: { l: client.language, include: "tracks,catalog" },
    mediaUserToken,
    signal,
  });
}

export function getLibraryPlaylists(
  client: AmpApiClient,
  mediaUserToken: string,
  opts?: PageOptions,
): Promise<LibraryPage> {
  return client.requestJson<LibraryPage>({
    pathOrUrl: "/v1/me/library/playlists",
    query: {
      l: client.language,
      limit: String(opts?.limit ?? 100),
      offset: opts?.offset ? String(opts.offset) : undefined,
    },
    mediaUserToken,
    signal: opts?.signal,
  });
}

/** Lists user library music videos (`/v1/me/library/music-videos`, Go #63). */
export function getLibraryMusicVideos(
  client: AmpApiClient,
  mediaUserToken: string,
  opts?: PageOptions,
): Promise<LibraryPage> {
  return client.requestJson<LibraryPage>({
    pathOrUrl: "/v1/me/library/music-videos",
    query: {
      l: client.language,
      limit: String(opts?.limit ?? 100),
      offset: opts?.offset ? String(opts.offset) : undefined,
      include: "catalog",
    },
    mediaUserToken,
    signal: opts?.signal,
  });
}

export function getLibraryPlaylist(
  client: AmpApiClient,
  mediaUserToken: string,
  libraryPlaylistId: string,
  signal?: AbortSignal,
): Promise<LibraryPage> {
  return client.requestJson<LibraryPage>({
    pathOrUrl: `/v1/me/library/playlists/${encodeURIComponent(libraryPlaylistId)}`,
    query: { l: client.language, include: "tracks,catalog" },
    mediaUserToken,
    signal,
  });
}

export function getRecentlyAdded(
  client: AmpApiClient,
  mediaUserToken: string,
  opts?: PageOptions,
): Promise<LibraryPage> {
  return client.requestJson<LibraryPage>({
    pathOrUrl: "/v1/me/library/recently-added",
    query: {
      l: client.language,
      limit: String(opts?.limit ?? 25),
      offset: opts?.offset ? String(opts.offset) : undefined,
    },
    mediaUserToken,
    signal: opts?.signal,
  });
}

export async function addToLibrary(
  client: AmpApiClient,
  mediaUserToken: string,
  ids: Partial<Record<"songs" | "albums" | "playlists" | "music-videos", string[]>>,
  signal?: AbortSignal,
): Promise<void> {
  const query: Record<string, string | undefined> = {};
  for (const [kind, list] of Object.entries(ids)) {
    if (list && list.length > 0) query[`ids[${kind}]`] = list.join(",");
  }
  await client.requestJson({
    method: "POST",
    pathOrUrl: "/v1/me/library",
    query,
    mediaUserToken,
    signal,
  });
}

export async function setRating(
  client: AmpApiClient,
  mediaUserToken: string,
  resourceType: "songs" | "albums" | "playlists" | "library-songs" | "library-albums",
  id: string,
  value: 1 | -1,
  signal?: AbortSignal,
): Promise<void> {
  await client.requestJson({
    method: "PUT",
    pathOrUrl: `/v1/me/ratings/${resourceType}/${encodeURIComponent(id)}`,
    mediaUserToken,
    body: { type: "rating", attributes: { value } },
    signal,
  });
}

export async function removeRating(
  client: AmpApiClient,
  mediaUserToken: string,
  resourceType: "songs" | "albums" | "playlists" | "library-songs" | "library-albums",
  id: string,
  signal?: AbortSignal,
): Promise<void> {
  await client.requestJson({
    method: "DELETE",
    pathOrUrl: `/v1/me/ratings/${resourceType}/${encodeURIComponent(id)}`,
    mediaUserToken,
    signal,
  });
}
