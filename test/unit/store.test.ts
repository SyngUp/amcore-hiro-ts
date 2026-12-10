import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { MemoryKeyCacheStore, MemoryStateStore, deriveStorageKey } from "../../src/store/index.js";
import { NodeFsStateStore } from "../../src/store/node-fs.js";
import { utf8 } from "../../src/util/bytes.js";

describe("store layer: MemoryStateStore, MemoryKeyCacheStore, NodeFsStateStore, WebCrypto KDF", () => {
  it("supports MemoryStateStore CRUD + prefix listing", async () => {
    const st = new MemoryStateStore();
    await st.set("accounts/a/device.json", "{}");
    await st.set("accounts/b/device.json", "{}");
    await st.set("meta/default", "a");
    expect(await st.list("accounts/")).toEqual(["accounts/a/device.json", "accounts/b/device.json"]);
    await st.delete("accounts/a/device.json");
    expect(await st.get("accounts/a/device.json")).toBeUndefined();
  });

  it("enforces LRU eviction on MemoryKeyCacheStore", async () => {
    const cache = new MemoryKeyCacheStore({ maxEntries: 2, ttlMs: 60_000 });
    await cache.set("k1", { keyHex: "11", ivHex: "aa", cachedAt: Date.now() });
    await cache.set("k2", { keyHex: "22", ivHex: "bb", cachedAt: Date.now() });
    // Touch k1 so k2 becomes least-recently used.
    expect((await cache.get("k1"))?.keyHex).toBe("11");
    await cache.set("k3", { keyHex: "33", ivHex: "cc", cachedAt: Date.now() });
    expect(await cache.get("k2")).toBeUndefined();
    expect((await cache.get("k1"))?.keyHex).toBe("11");
    expect((await cache.get("k3"))?.keyHex).toBe("33");
  });

  it("derives non-extractable AES-GCM-256 key from passphrase via WebCrypto PBKDF2", async () => {
    const key = await deriveStorageKey("my-secret-passphrase", utf8("amcore-hiro-ts-salt"), 10_000);
    expect(key.extractable).toBe(false);
    expect(key.algorithm.name).toBe("AES-GCM");
  });

  it("reads/writes atomically with 0600/0700 permissions in NodeFsStateStore and rejects path traversal", async () => {
    const dir = await mkdtemp(join(tmpdir(), "amcore-hiro-ts-store-"));
    try {
      const fsStore = new NodeFsStateStore(dir);
      await Promise.all([
        fsStore.set("accounts/u1/device.json", '{"guid":"g1"}'),
        fsStore.set("accounts/u1/session.json", '{"dsid":"123"}'),
        fsStore.set("accounts/u1/session.json", '{"dsid":"456"}'),
      ]);
      expect(await fsStore.get("accounts/u1/device.json")).toBe('{"guid":"g1"}');
      expect(['{"dsid":"123"}', '{"dsid":"456"}']).toContain(await fsStore.get("accounts/u1/session.json"));
      expect(await fsStore.list("accounts/")).toEqual([
        "accounts/u1/device.json",
        "accounts/u1/session.json",
      ]);
      if (process.platform !== "win32") {
        const dirMode = (await stat(join(dir, "accounts", "u1"))).mode & 0o777;
        const devMode = (await stat(join(dir, "accounts", "u1", "device.json"))).mode & 0o777;
        const sessMode = (await stat(join(dir, "accounts", "u1", "session.json"))).mode & 0o777;
        expect(dirMode).toBe(0o700);
        expect(devMode).toBe(0o600);
        expect(sessMode).toBe(0o600);
      }
      await expect(fsStore.get("..")).rejects.toThrow(/invalid key/);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
