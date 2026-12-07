// Node.js filesystem StateStore with atomic 0600/0700 writes.
// Restricted to Node-only runtimes (explicitly allowlisted in scripts/check-dag.mjs).

import { mkdir, readdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import type { StateStore } from "./types.js";

function sanitizeRelPath(key: string): string {
  const parts = key
    .split("/")
    .map((p) => p.trim())
    .filter((p) => p !== "" && p !== "." && p !== "..");
  if (parts.length === 0) throw new Error(`NodeFsStateStore: invalid key "${key}"`);
  return parts.join("/");
}

export class NodeFsStateStore implements StateStore {
  readonly rootDir: string;

  constructor(rootDir: string) {
    this.rootDir = resolve(rootDir);
  }

  private pathFor(key: string): string {
    const rel = sanitizeRelPath(key);
    const full = resolve(this.rootDir, rel);
    if (!full.startsWith(this.rootDir + "/") && full !== this.rootDir) {
      throw new Error(`NodeFsStateStore: key escapes rootDir: "${key}"`);
    }
    return full;
  }

  async get(key: string): Promise<string | undefined> {
    try {
      return await readFile(this.pathFor(key), "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return undefined;
      throw err;
    }
  }

  async set(key: string, value: string): Promise<void> {
    const full = this.pathFor(key);
    await mkdir(dirname(full), { recursive: true, mode: 0o700 });
    const tmp = `${full}.tmp.${process.pid}.${Date.now()}`;
    await writeFile(tmp, value, { encoding: "utf8", mode: 0o600 });
    await rename(tmp, full);
  }

  async delete(key: string): Promise<void> {
    try {
      await rm(this.pathFor(key), { force: true });
    } catch {
      // ignore missing file
    }
  }

  async list(prefix = ""): Promise<string[]> {
    const out: string[] = [];
    const walk = async (dir: string, relBase: string): Promise<void> => {
      let entries;
      try {
        entries = await readdir(dir, { withFileTypes: true });
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return;
        throw err;
      }
      for (const e of entries) {
        const rel = relBase ? `${relBase}/${e.name}` : e.name;
        if (e.isDirectory()) {
          await walk(join(dir, e.name), rel);
        } else if (e.isFile() && !e.name.includes(".tmp.")) {
          if (!prefix || rel.startsWith(prefix)) out.push(rel);
        }
      }
    };
    await walk(this.rootDir, "");
    return out.sort();
  }
}
