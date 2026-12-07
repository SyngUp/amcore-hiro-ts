// Browser IndexedDB StateStore with optional WebCrypto AES-GCM-256 encryption at rest.
// Avoids localStorage 5MB quota and plaintext credential storage; works in main thread and Workers.

import { concat, fromB64, fromUtf8, toB64, utf8 } from "../util/bytes.js";
import { cryptoRandom } from "../util/rng.js";
import type { StateStore } from "./types.js";

const ENC_PREFIX = "enc:v1:";

export interface IndexedDBStateStoreOptions {
  dbName?: string;
  storeName?: string;
  /** Optional WebCrypto AES-GCM key (e.g., non-extractable key or PBKDF2-derived key) to encrypt values at rest. */
  encryptionKey?: CryptoKey;
}

/** Derive a 256-bit AES-GCM CryptoKey from a user passphrase and salt via WebCrypto PBKDF2. */
export async function deriveStorageKey(
  passphrase: string,
  salt: Uint8Array,
  iterations = 210_000,
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    utf8(passphrase) as BufferSource,
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: salt as BufferSource, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function sealValue(key: CryptoKey, plaintext: string): Promise<string> {
  const iv = cryptoRandom(12);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource }, key, utf8(plaintext) as BufferSource),
  );
  return ENC_PREFIX + toB64(concat(iv, ct));
}

async function openValue(key: CryptoKey, raw: string): Promise<string> {
  if (!raw.startsWith(ENC_PREFIX)) return raw;
  const packed = fromB64(raw.slice(ENC_PREFIX.length));
  if (packed.byteLength < 28) throw new Error("store: truncated encrypted record");
  const iv = packed.subarray(0, 12);
  const ct = packed.subarray(12);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv as BufferSource },
    key,
    ct as BufferSource,
  );
  return fromUtf8(new Uint8Array(pt));
}

export class IndexedDBStateStore implements StateStore {
  private readonly dbName: string;
  private readonly storeName: string;
  private readonly encryptionKey?: CryptoKey;
  private dbPromise: Promise<IDBDatabase> | null = null;

  constructor(opts?: IndexedDBStateStoreOptions) {
    this.dbName = opts?.dbName ?? "amcore-hiro-ts";
    this.storeName = opts?.storeName ?? "state";
    this.encryptionKey = opts?.encryptionKey;
  }

  private openDb(): Promise<IDBDatabase> {
    if (this.dbPromise) return this.dbPromise;
    if (typeof indexedDB === "undefined") {
      return Promise.reject(new Error("IndexedDB is not available in this runtime"));
    }
    this.dbPromise = new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(this.dbName, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(this.storeName)) {
          db.createObjectStore(this.storeName);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error("IndexedDB open failed"));
    });
    return this.dbPromise;
  }

  async get(key: string): Promise<string | undefined> {
    const db = await this.openDb();
    const raw = await new Promise<string | undefined>((resolve, reject) => {
      const tx = db.transaction(this.storeName, "readonly");
      const req = tx.objectStore(this.storeName).get(key);
      req.onsuccess = () => resolve(typeof req.result === "string" ? req.result : undefined);
      req.onerror = () => reject(req.error ?? new Error("IndexedDB get failed"));
    });
    if (raw === undefined) return undefined;
    if (this.encryptionKey) return openValue(this.encryptionKey, raw);
    if (raw.startsWith(ENC_PREFIX)) {
      throw new Error("store: record is encrypted but no encryptionKey was provided");
    }
    return raw;
  }

  async set(key: string, value: string): Promise<void> {
    const db = await this.openDb();
    const payload = this.encryptionKey ? await sealValue(this.encryptionKey, value) : value;
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(this.storeName, "readwrite");
      const req = tx.objectStore(this.storeName).put(payload, key);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error ?? new Error("IndexedDB set failed"));
    });
  }

  async delete(key: string): Promise<void> {
    const db = await this.openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(this.storeName, "readwrite");
      const req = tx.objectStore(this.storeName).delete(key);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error ?? new Error("IndexedDB delete failed"));
    });
  }

  async list(prefix = ""): Promise<string[]> {
    const db = await this.openDb();
    return new Promise<string[]>((resolve, reject) => {
      const tx = db.transaction(this.storeName, "readonly");
      const req = tx.objectStore(this.storeName).getAllKeys();
      req.onsuccess = () => {
        const keys = (req.result as unknown[])
          .filter((k): k is string => typeof k === "string")
          .filter((k) => !prefix || k.startsWith(prefix))
          .sort();
        resolve(keys);
      };
      req.onerror = () => reject(req.error ?? new Error("IndexedDB list failed"));
    });
  }
}
