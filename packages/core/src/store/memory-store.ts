import { createHash } from "node:crypto";
import { ConflictError, FormatError, NotFoundError } from "../errors.js";
import { sha256Base64 } from "./checksum.js";
import {
  checkByteRange,
  suffixBounds,
  type ByteRange,
  type GetOptions,
  type ListOptions,
  type ObjectInfo,
  type ObjectStore,
  type PutOptions,
  type RangeResult,
  type StoredObject,
} from "./object-store.js";

interface Entry {
  body: Buffer;
  etag: string;
  checksumSha256: string;
  contentType: string;
}

/** In-memory ObjectStore with S3's conditional-write semantics. For tests and tools. */
export class MemoryStore implements ObjectStore {
  readonly #objects = new Map<string, Entry>();

  async get(key: string, opts?: GetOptions): Promise<StoredObject> {
    const e = this.#objects.get(key);
    if (!e) throw new NotFoundError(`no such key: ${key}`);
    if (opts?.maxBytes !== undefined && e.body.length > opts.maxBytes)
      throw new FormatError(`${key} is larger than ${opts.maxBytes} bytes`);
    return { body: Buffer.from(e.body), etag: e.etag };
  }

  async getRange(key: string, range: ByteRange): Promise<RangeResult> {
    checkByteRange(range);
    const e = this.#objects.get(key);
    if (!e) throw new NotFoundError(`no such key: ${key}`);
    const size = e.body.length;
    const [start, end] = suffixBounds(range, size);
    if (start < 0 || end > size)
      throw new FormatError(`range ${start}-${end} lies outside ${key} (${size} bytes)`);
    return { body: Buffer.from(e.body.subarray(start, end)), size, etag: e.etag };
  }

  async head(key: string): Promise<ObjectInfo | null> {
    const e = this.#objects.get(key);
    return e ? { key, size: e.body.length, etag: e.etag, checksumSha256: e.checksumSha256 } : null;
  }

  async putIfAbsent(key: string, body: Uint8Array, opts?: PutOptions): Promise<{ etag: string }> {
    if (this.#objects.has(key)) throw new ConflictError(`key exists: ${key}`);
    return this.#write(key, body, opts);
  }

  async putIfMatch(
    key: string,
    body: Uint8Array,
    etag: string,
    opts?: PutOptions,
  ): Promise<{ etag: string }> {
    const e = this.#objects.get(key);
    if (!e || e.etag !== etag) throw new ConflictError(`ETag mismatch: ${key}`);
    return this.#write(key, body, opts);
  }

  async *list(prefix: string, opts?: ListOptions): AsyncIterable<ObjectInfo> {
    const keys = [...this.#objects.keys()].filter((k) => k.startsWith(prefix)).sort();
    for (const key of keys) {
      if (opts?.startAfter !== undefined && key <= opts.startAfter) continue;
      const info = await this.head(key);
      if (info) yield info;
    }
  }

  async delete(key: string): Promise<void> {
    this.#objects.delete(key);
  }

  /** Test helper: the raw stored bytes, or undefined. */
  peek(key: string): Buffer | undefined {
    return this.#objects.get(key)?.body;
  }

  /** Test helper: overwrite without any condition, as an adversary with bucket access could. */
  tamper(key: string, body: Uint8Array): void {
    this.#write(key, body);
  }

  #write(key: string, body: Uint8Array, opts?: PutOptions): { etag: string } {
    const copy = Buffer.from(body);
    const etag = `"${createHash("md5").update(copy).digest("hex")}"`;
    this.#objects.set(key, {
      body: copy,
      etag,
      checksumSha256: sha256Base64(copy),
      contentType: opts?.contentType ?? "application/octet-stream",
    });
    return { etag };
  }
}
