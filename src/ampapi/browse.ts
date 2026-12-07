// Optional layered subpath (`amcore-hiro-ts/ampapi/browse`) for Browser Ringo search/discovery/charts.

import type { AmpApiClient } from "./client.js";

export interface SearchOptions {
  types?: string[];
  limit?: number;
  offset?: number;
  mediaUserToken?: string;
  signal?: AbortSignal;
}

export function searchCatalog(
  client: AmpApiClient,
  storefront: string,
  term: string,
  opts?: SearchOptions,
): Promise<Record<string, unknown>> {
  return client.requestJson({
    pathOrUrl: `/v1/catalog/${encodeURIComponent(storefront)}/search`,
    query: {
      l: client.language,
      term,
      types: (opts?.types ?? ["songs", "albums", "artists", "playlists", "stations"]).join(","),
      limit: String(opts?.limit ?? 20),
      offset: opts?.offset ? String(opts.offset) : undefined,
    },
    mediaUserToken: opts?.mediaUserToken,
    signal: opts?.signal,
  });
}

export function getSearchSuggestions(
  client: AmpApiClient,
  storefront: string,
  term: string,
  opts?: { limit?: number; mediaUserToken?: string; signal?: AbortSignal },
): Promise<Record<string, unknown>> {
  return client.requestJson({
    pathOrUrl: `/v1/catalog/${encodeURIComponent(storefront)}/search/suggestions`,
    query: {
      l: client.language,
      term,
      kinds: "terms,topResults",
      limit: String(opts?.limit ?? 10),
    },
    mediaUserToken: opts?.mediaUserToken,
    signal: opts?.signal,
  });
}

export function getCharts(
  client: AmpApiClient,
  storefront: string,
  opts?: { types?: string[]; genre?: string; limit?: number; mediaUserToken?: string; signal?: AbortSignal },
): Promise<Record<string, unknown>> {
  return client.requestJson({
    pathOrUrl: `/v1/catalog/${encodeURIComponent(storefront)}/charts`,
    query: {
      l: client.language,
      types: (opts?.types ?? ["songs", "albums", "playlists"]).join(","),
      genre: opts?.genre,
      limit: String(opts?.limit ?? 20),
    },
    mediaUserToken: opts?.mediaUserToken,
    signal: opts?.signal,
  });
}

export function getRecommendations(
  client: AmpApiClient,
  mediaUserToken: string,
  opts?: { limit?: number; offset?: number; signal?: AbortSignal },
): Promise<Record<string, unknown>> {
  return client.requestJson({
    pathOrUrl: "/v1/me/recommendations",
    query: {
      l: client.language,
      limit: String(opts?.limit ?? 10),
      offset: opts?.offset ? String(opts.offset) : undefined,
    },
    mediaUserToken,
    signal: opts?.signal,
  });
}

export function getRecentPlayed(
  client: AmpApiClient,
  mediaUserToken: string,
  opts?: { limit?: number; offset?: number; signal?: AbortSignal },
): Promise<Record<string, unknown>> {
  return client.requestJson({
    pathOrUrl: "/v1/me/recent/played",
    query: {
      l: client.language,
      limit: String(opts?.limit ?? 20),
      offset: opts?.offset ? String(opts.offset) : undefined,
    },
    mediaUserToken,
    signal: opts?.signal,
  });
}
