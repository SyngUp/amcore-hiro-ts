// Pluggable credential storage encryption codec and EncryptedStateStore wrapper
// (aligned with amcore-hiro-go/account/codec.go #66; zero runtime dependencies).

import { fromB64, fromUtf8, toB64, utf8 } from "../util/bytes.js";
import type { StateStore } from "./types.js";

const ENVELOPE_PREFIX = "amcore-enc-v1:";

export interface StorageCodec {
  /** Seals a plaintext value for persistent storage. */
  seal(plaintext: string): Promise<string> | string;
  /** Opens a persisted value back into plaintext. */
  open(encoded: string): Promise<string> | string;
}

/**
 * Creates a WebCrypto AES-256-GCM StorageCodec from a 32-byte master key.
 * Output format: `amcore-enc-v1:<base64(12B-iv || ciphertext || 16B-tag)>`.
 * Supports optional `acceptLegacyPlaintext` migration for pre-encryption entries.
 */
export function createAesGcmStorageCodec(
  keyBytes: Uint8Array,
  opts: { acceptLegacyPlaintext?: boolean } = {},
): StorageCodec {
  if (keyBytes.byteLength !== 32) {
    throw new Error(`store: AES-256-GCM key must be 32 bytes, got ${keyBytes.byteLength}`);
  }
  const keyCopy = keyBytes.slice();
  const acceptLegacy = opts.acceptLegacyPlaintext ?? true;
  let imported: Promise<CryptoKey> | null = null;
  const getKey = () => {
    if (!imported) {
      imported = globalThis.crypto.subtle.importKey("raw", keyCopy, { name: "AES-GCM" }, false, [
        "encrypt",
        "decrypt",
      ]);
    }
    return imported;
  };

  return {
    async seal(plaintext: string): Promise<string> {
      const key = await getKey();
      const iv = new Uint8Array(12);
      globalThis.crypto.getRandomValues(iv);
      const pt = utf8(plaintext);
      const ct = new Uint8Array(
        await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, pt as BufferSource),
      );
      const combined = new Uint8Array(12 + ct.byteLength);
      combined.set(iv, 0);
      combined.set(ct, 12);
      return `${ENVELOPE_PREFIX}${toB64(combined)}`;
    },

    async open(encoded: string): Promise<string> {
      if (!encoded.startsWith(ENVELOPE_PREFIX)) {
        if (acceptLegacy) return encoded;
        throw new Error("store: entry is not sealed with StorageCodec");
      }
      const key = await getKey();
      const raw = fromB64(encoded.slice(ENVELOPE_PREFIX.length));
      if (raw.byteLength < 12 + 16) {
        throw new Error("store: truncated sealed credential envelope");
      }
      const iv = raw.slice(0, 12);
      const ct = raw.slice(12);
      const pt = new Uint8Array(
        await globalThis.crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct),
      );
      return fromUtf8(pt);
    },
  };
}

/**
 * Wraps any `StateStore` (`MemoryStateStore`, `IndexedDBStateStore`, `NodeFsStateStore`)
 * with transparent `StorageCodec` sealing on write and opening on read, plus `migrateAll()`
 * to re-seal legacy plaintext entries in-place.
 */
export class EncryptedStateStore implements StateStore {
  readonly inner: StateStore;
  readonly codec: StorageCodec;
  private readonly keyQueues = new Map<string, Promise<unknown>>();

  constructor(inner: StateStore, codec: StorageCodec) {
    this.inner = inner;
    this.codec = codec;
  }

  private enqueueKey<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.keyQueues.get(key) ?? Promise.resolve();
    const next = prev.catch(() => undefined).then(fn);
    const tail = next.finally(() => {
      if (this.keyQueues.get(key) === tail) this.keyQueues.delete(key);
    });
    this.keyQueues.set(key, tail);
    return next;
  }

  async get(key: string): Promise<string | undefined> {
    const raw = await this.inner.get(key);
    if (raw === undefined) return undefined;
    return await this.codec.open(raw);
  }

  set(key: string, value: string): Promise<void> {
    return this.enqueueKey(key, async () => {
      const sealed = await this.codec.seal(value);
      await this.inner.set(key, sealed);
    });
  }

  delete(key: string): Promise<void> {
    return this.enqueueKey(key, () => this.inner.delete(key));
  }

  list(prefix?: string): Promise<string[]> {
    return this.inner.list(prefix);
  }

  /**
   * Re-seals all existing entries matching `prefix` through `codec`.
   * Serialized per key with `set`/`delete` so concurrent mutations are never overwritten.
   */
  async migrateAll(prefix = ""): Promise<number> {
    const keys = await this.inner.list(prefix);
    let count = 0;
    for (const k of keys) {
      const migrated = await this.enqueueKey(k, async () => {
        const raw = await this.inner.get(k);
        if (raw === undefined) return false;
        const plain = await this.codec.open(raw);
        const sealed = await this.codec.seal(plain);
        await this.inner.set(k, sealed);
        return true;
      });
      if (migrated) count++;
    }
    return count;
  }
}
