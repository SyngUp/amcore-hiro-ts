// Browser-native streaming OutputSinks (OPFS, File System Access API) + in-memory/Blob sinks.

import { BlobPartsSink, MemorySink, type OutputSink } from "../mp4/progressive.js";

export { BlobPartsSink, MemorySink, type OutputSink };

/** Minimal structural type for FileSystemWritableFileStream (works without lib.dom extras). */
export interface WritableFileLike {
  write(data: Uint8Array | BufferSource | Blob | string): Promise<void>;
  close(): Promise<void>;
  abort?(reason?: unknown): Promise<void>;
}

/** Minimal structural type for FileSystemFileHandle. */
export interface FileHandleLike {
  createWritable(options?: { keepExistingData?: boolean }): Promise<WritableFileLike>;
}

/** Minimal structural type for FileSystemDirectoryHandle. */
export interface DirectoryHandleLike {
  getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<DirectoryHandleLike>;
  getFileHandle(name: string, options?: { create?: boolean }): Promise<FileHandleLike>;
}

/** Wraps a browser File System Access API `FileSystemWritableFileStream` (or handle). */
export class FileSystemWritableSink implements OutputSink {
  private writable: WritableFileLike | null = null;
  private readonly handle?: FileHandleLike;
  private total = 0;

  constructor(writableOrHandle: WritableFileLike | FileHandleLike) {
    if ("createWritable" in writableOrHandle && typeof writableOrHandle.createWritable === "function") {
      this.handle = writableOrHandle;
    } else {
      this.writable = writableOrHandle as WritableFileLike;
    }
  }

  private async ensureWritable(): Promise<WritableFileLike> {
    if (!this.writable) {
      if (!this.handle) throw new Error("sink: missing file handle");
      this.writable = await this.handle.createWritable();
    }
    return this.writable;
  }

  async write(chunk: Uint8Array): Promise<void> {
    if (chunk.byteLength === 0) return;
    const w = await this.ensureWritable();
    // Copy into an ArrayBuffer-backed view so TypeScript strict BufferSource and SAB safety both hold.
    const view = new Uint8Array(chunk.byteLength);
    view.set(chunk);
    await w.write(view);
    this.total += chunk.byteLength;
  }

  async close(): Promise<void> {
    if (this.writable) {
      await this.writable.close();
      this.writable = null;
    }
  }

  async abort(reason?: unknown): Promise<void> {
    if (this.writable?.abort) {
      await this.writable.abort(reason);
      this.writable = null;
    }
  }

  get bytesWritten(): number {
    return this.total;
  }
}

/**
 * Resolves nested subdirectories inside a `FileSystemDirectoryHandle` (e.g. OPFS root)
 * and returns a `FileSystemWritableSink` for the target relative path.
 */
export async function openDirectoryPathSink(
  root: DirectoryHandleLike,
  relativePath: string,
): Promise<{ sink: FileSystemWritableSink; handle: FileHandleLike }> {
  const parts = relativePath.split("/").filter(Boolean);
  if (parts.length === 0) throw new Error("sink: empty relativePath");
  let dir = root;
  for (let i = 0; i < parts.length - 1; i++) {
    dir = await dir.getDirectoryHandle(parts[i]!, { create: true });
  }
  const handle = await dir.getFileHandle(parts[parts.length - 1]!, { create: true });
  return { sink: new FileSystemWritableSink(handle), handle };
}

/**
 * Opens an Origin Private File System (OPFS) file sink via `navigator.storage.getDirectory()`.
 */
export async function openOpfsSink(
  relativePath: string,
): Promise<{ sink: FileSystemWritableSink; handle: FileHandleLike }> {
  const nav = (globalThis as { navigator?: { storage?: { getDirectory?: () => Promise<DirectoryHandleLike> } } })
    .navigator;
  if (!nav?.storage?.getDirectory) {
    throw new Error("OPFS is not available in this runtime");
  }
  const root = await nav.storage.getDirectory();
  return openDirectoryPathSink(root, relativePath);
}
