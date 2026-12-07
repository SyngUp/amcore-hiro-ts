// Single-flight FairPlay KeyStore backed by a pluggable KeyCacheStore (Memory / IndexedDB).

import { Aes128CbcDecrypter } from "./crypto/aes.js";
import { MemoryKeyCacheStore } from "./store/memory.js";
import type { KeyCacheStore } from "./store/types.js";
import { fromHex, toHex } from "./util/bytes.js";

export interface FairPlayKey {
  key: Uint8Array;
  iv: Uint8Array;
  keyUri: string;
  ckc?: Uint8Array;
  createDecrypter(): Aes128CbcDecrypter;
}

export function createFairPlayKey(
  key: Uint8Array,
  iv: Uint8Array,
  keyUri: string,
  ckc?: Uint8Array,
): FairPlayKey {
  if (key.byteLength !== 16 || iv.byteLength !== 16) {
    throw new Error(`keystore: FairPlay key/iv must be 16 bytes each (got ${key.byteLength}/${iv.byteLength})`);
  }
  const k = key.slice();
  const v = iv.slice();
  return {
    key: k,
    iv: v,
    keyUri,
    ckc: ckc ? ckc.slice() : undefined,
    createDecrypter: () => new Aes128CbcDecrypter(k),
  };
}

export class KeyStore {
  private readonly cache: KeyCacheStore;
  private readonly flights = new Map<string, Promise<FairPlayKey>>();

  constructor(cache?: KeyCacheStore) {
    this.cache = cache ?? new MemoryKeyCacheStore();
  }

  static cacheKey(accountId: string, keyUri: string): string {
    return `${accountId}::${keyUri}`;
  }

  async get(accountId: string, keyUri: string): Promise<FairPlayKey | undefined> {
    const entry = await this.cache.get(KeyStore.cacheKey(accountId, keyUri));
    if (!entry) return undefined;
    return createFairPlayKey(fromHex(entry.keyHex), fromHex(entry.ivHex), keyUri);
  }

  async put(accountId: string, fpKey: FairPlayKey): Promise<void> {
    await this.cache.set(KeyStore.cacheKey(accountId, fpKey.keyUri), {
      keyHex: toHex(fpKey.key),
      ivHex: toHex(fpKey.iv),
      cachedAt: Date.now(),
    });
  }

  async evict(accountId: string, keyUri: string): Promise<void> {
    await this.cache.delete(KeyStore.cacheKey(accountId, keyUri));
  }

  async clear(): Promise<void> {
    await this.cache.clear();
  }

  /**
   * Returns a cached FairPlayKey or runs `loader` once per (accountId, keyUri)
   * across concurrent callers (single-flight deduplication).
   */
  async getOrFetch(
    accountId: string,
    keyUri: string,
    loader: () => Promise<FairPlayKey>,
    forceRefresh = false,
  ): Promise<FairPlayKey> {
    const ck = KeyStore.cacheKey(accountId, keyUri);
    if (!forceRefresh) {
      const hit = await this.get(accountId, keyUri);
      if (hit) return hit;
    } else {
      await this.cache.delete(ck);
    }

    const existing = this.flights.get(ck);
    if (existing) return existing;

    const flight = (async () => {
      try {
        const fresh = await loader();
        await this.put(accountId, fresh);
        return fresh;
      } finally {
        this.flights.delete(ck);
      }
    })();
    this.flights.set(ck, flight);
    return flight;
  }
}
