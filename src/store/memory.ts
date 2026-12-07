import type { CachedFairPlayKey, KeyCacheStore, StateStore } from "./types.js";

export class MemoryStateStore implements StateStore {
  private readonly map = new Map<string, string>();

  async get(key: string): Promise<string | undefined> {
    return this.map.get(key);
  }

  async set(key: string, value: string): Promise<void> {
    this.map.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.map.delete(key);
  }

  async list(prefix = ""): Promise<string[]> {
    const out: string[] = [];
    for (const k of this.map.keys()) {
      if (!prefix || k.startsWith(prefix)) out.push(k);
    }
    return out.sort();
  }
}

export interface MemoryKeyCacheOptions {
  maxEntries?: number;
  ttlMs?: number;
}

/** Bounded LRU + TTL FairPlay key cache (default 512 entries, 24h TTL). */
export class MemoryKeyCacheStore implements KeyCacheStore {
  private readonly map = new Map<string, CachedFairPlayKey>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;

  constructor(opts?: MemoryKeyCacheOptions) {
    this.maxEntries = Math.max(1, opts?.maxEntries ?? 512);
    this.ttlMs = Math.max(0, opts?.ttlMs ?? 24 * 60 * 60 * 1000);
  }

  async get(cacheKey: string): Promise<CachedFairPlayKey | undefined> {
    const entry = this.map.get(cacheKey);
    if (!entry) return undefined;
    if (this.ttlMs > 0 && Date.now() - entry.cachedAt > this.ttlMs) {
      this.map.delete(cacheKey);
      return undefined;
    }
    // Refresh LRU position.
    this.map.delete(cacheKey);
    this.map.set(cacheKey, entry);
    return entry;
  }

  async set(cacheKey: string, entry: CachedFairPlayKey): Promise<void> {
    this.map.delete(cacheKey);
    this.map.set(cacheKey, entry);
    while (this.map.size > this.maxEntries) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.map.delete(oldest);
    }
  }

  async delete(cacheKey: string): Promise<void> {
    this.map.delete(cacheKey);
  }

  async clear(): Promise<void> {
    this.map.clear();
  }
}
