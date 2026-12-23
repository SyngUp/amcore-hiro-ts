// Node.js filesystem StateStore with atomic 0600/0700 writes.
// Restricted to Node-only runtimes (explicitly allowlisted in scripts/check-dag.mjs).

import { chmod, lstat, mkdir, readdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import type { StateStore } from "./types.js";

let tmpSeq = 0;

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

  private async ensurePrivateDir(targetDir: string): Promise<void> {
    await mkdir(targetDir, { recursive: true, mode: 0o700 });
    // Enforce 0700 on created subdirectories inside rootDir regardless of process umask.
    let cur = targetDir;
    while (cur !== this.rootDir && cur.startsWith(this.rootDir + "/")) {
      await chmod(cur, 0o700);
      cur = dirname(cur);
    }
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
    await this.ensurePrivateDir(dirname(full));
    const tmp = `${full}.tmp.${process.pid}.${Date.now()}.${++tmpSeq}`;
    try {
      await writeFile(tmp, value, { encoding: "utf8", mode: 0o600 });
      await chmod(tmp, 0o600);
      await rename(tmp, full);
    } catch (err) {
      try {
        await rm(tmp, { force: true });
      } catch {
        // best-effort cleanup of temp file
      }
      throw err;
    }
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

/**
 * Reads regular files from a legacy wrapper data directory (root + `mpl_db/`)
 * into a `WrapperFileMap` suitable for `convertWrapperFiles` or `Manager.importWrapperFiles`.
 */
export async function readWrapperDirFiles(dir: string): Promise<Record<string, Uint8Array>> {
  const root = resolve(dir);
  const out: Record<string, Uint8Array> = {};
  const loadDir = async (absDir: string, relPrefix: string): Promise<void> => {
    let entries;
    try {
      entries = await readdir(absDir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return;
      throw err;
    }
    for (const name of entries) {
      const full = join(absDir, name);
      const st = await lstat(full).catch(() => null);
      if (!st || st.isSymbolicLink() || !st.isFile()) continue;
      const rel = relPrefix ? `${relPrefix}/${name}` : name;
      out[rel] = new Uint8Array(await readFile(full));
    }
  };
  await loadDir(root, "");
  await loadDir(join(root, "mpl_db"), "mpl_db");
  return out;
}
