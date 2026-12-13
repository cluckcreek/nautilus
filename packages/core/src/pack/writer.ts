/**
 * Writes packs (spec §8.2). Chunks from many files go into shared packs: records are sealed one by
 * one and appended to a spool file on local disk, never held in memory, and a pack is closed with
 * its trailer once it reaches the target size. Uploading a closed pack is a separate step
 * (`uploadPack`), so a run can spool ahead of the network and resume after a crash.
 *
 * Calls on one writer run one at a time, in the order they were made, so callers may issue them
 * concurrently. If a write fails, the writer fails: the open pack's spool file is deleted, its
 * chunks are forgotten, and every later call rejects. Packs it had already closed stay on disk.
 */
import { open, readFile, rename, rm, stat, type FileHandle } from "node:fs/promises";
import { basename, join } from "node:path";
import { chunkId } from "../crypto/hash.js";
import { FormatError } from "../errors.js";
import {
  EnvelopeType,
  MAX_PAYLOAD,
  openEnvelope,
  sealEnvelope,
  sealRecord,
} from "../format/envelope.js";
import { chunkBindingName, packKey, randomObjectName } from "../format/names.js";
import {
  encodePackTrailer,
  MAX_PACK_BYTES,
  MAX_RECORD,
  parsePackTrailer,
  splitPack,
  TRAILER_LEN_BYTES,
  type ChunkLoc,
  type ChunkType,
} from "../format/pack.js";
import type { ObjectStore } from "../store/object-store.js";
import { putImmutable } from "../store/immutable.js";
import { openPackRecord, type PackKeys } from "./reader.js";

const MiB = 1024 * 1024;
/** Writers target 16–64 MiB per pack (spec §8.2). */
export const PACK_TARGET_BYTES = 32 * MiB;
export const PACK_MAX_BYTES = 64 * MiB;
/** An upper bound on the CBOR of a trailer of n records: each chunk-loc is at most 51 bytes. */
const trailerPayloadBound = (n: number) => 16 + 51 * n;
/**
 * An upper bound on the trailer of a pack of n records, as stored: padding (spec §6.1) at most
 * doubles the payload, or adds up to 1 KiB; then 42 bytes of envelope header, nonce and tag, and
 * the 4-byte trailerLen (46 in all).
 */
const trailerBound = (n: number) => 2 * trailerPayloadBound(n) + 1024 + 42 + TRAILER_LEN_BYTES;

export interface PackWriterOptions {
  keys: PackKeys;
  vaultId: Uint8Array;
  /** Where spool files go; created by the caller. */
  spoolDir: string;
  /** Close a pack once it holds this much. */
  targetBytes?: number;
  /** Never let a pack grow past this, trailer included. */
  maxBytes?: number;
  /**
   * Tests only: allow a `maxBytes` too small for the largest chunk. Such a writer rejects large
   * records with RangeError.
   */
  allowSmallPacks?: boolean;
}

/** A closed pack waiting on disk to be uploaded. */
export interface SpooledPack {
  /** 64 hex characters. */
  name: string;
  /** Its S3 key, `packs/<2>/<name>`. */
  key: string;
  /** The spool file. */
  path: string;
  size: number;
  /** Every record, in pack order. */
  chunks: ChunkLoc[];
}

export interface AddResult {
  /** The chunk ID (spec §8.1). */
  id: Buffer;
  /** False if this writer already held the chunk, so nothing was written. */
  added: boolean;
  /** Packs this call closed, ready to upload. */
  closed: SpooledPack[];
}

/**
 * Why a writer failed. `closed` lists packs the failing call had closed before the failure:
 * they're complete on disk and the caller should upload them like any other.
 */
export class PackWriterError extends Error {
  override readonly name = "PackWriterError";
  constructor(
    readonly closed: SpooledPack[],
    options: { cause: unknown },
  ) {
    super(
      `pack writer failed: ${(options.cause as Error)?.message ?? String(options.cause)}`,
      options,
    );
  }
}

interface OpenPack {
  name: string;
  path: string;
  file: FileHandle;
  size: number;
  chunks: ChunkLoc[];
}

/** Keys in `#written`: the raw ID as a 32-character latin1 string, half the size of hex. */
const idKey = (id: Uint8Array) =>
  Buffer.from(id.buffer, id.byteOffset, id.length).toString("latin1");

export class PackWriter {
  readonly #o: Required<Omit<PackWriterOptions, "keys" | "vaultId">> & PackWriterOptions;
  #open: OpenPack | undefined;
  /** Chunks this writer holds, in open or closed packs, so a run doesn't store a chunk twice. */
  readonly #written = new Set<string>();
  /** The last queued call; each call waits for it. */
  #tail: Promise<unknown> = Promise.resolve();
  #failed: unknown;
  #aborted = false;

  constructor(o: PackWriterOptions) {
    const maxBytes = o.maxBytes ?? PACK_MAX_BYTES;
    const targetBytes = o.targetBytes ?? Math.min(PACK_TARGET_BYTES, maxBytes);
    if (maxBytes > MAX_PACK_BYTES) throw new RangeError("a pack must not exceed 1 GiB");
    if (targetBytes > maxBytes) throw new RangeError("targetBytes exceeds maxBytes");
    if (!o.allowSmallPacks && maxBytes < MAX_RECORD + trailerBound(1))
      throw new RangeError(`maxBytes ${maxBytes} can't hold the largest chunk`);
    this.#o = { allowSmallPacks: false, ...o, maxBytes, targetBytes };
  }

  /** True if this writer holds the chunk (in any of its packs, open or closed). */
  has(id: Uint8Array): boolean {
    return this.#written.has(idKey(id));
  }

  /**
   * Seals one chunk and appends it to the open pack. Computes the chunk ID; if `id` is given it
   * must match, else FormatError and nothing is written.
   * Closes the open pack first if the record wouldn't fit under `maxBytes`, and the pack it lands
   * in once that reaches `targetBytes`. A chunk this writer already holds is skipped. A record that
   * can't fit even an empty pack is RangeError, and the writer carries on.
   */
  add(type: ChunkType, payload: Uint8Array, id?: Uint8Array): Promise<AddResult> {
    return this.#queue(async () => {
      const actual = chunkId(this.#o.keys.chunkId, type, payload);
      if (id && !actual.equals(id)) throw new FormatError("chunk ID doesn't match its payload");
      const k = idKey(actual);
      if (this.#written.has(k)) return { id: actual, added: false, closed: [] };
      const record = sealRecord({
        type,
        key: type === EnvelopeType.DataChunk ? this.#o.keys.data : this.#o.keys.meta,
        vaultId: this.#o.vaultId,
        name: chunkBindingName(actual),
        payload,
      });
      // Checked before anything changes, so a record that can never fit leaves the writer as it was.
      if (!this.#fits(0, 0, record.length))
        throw new RangeError(`a record of ${record.length} bytes can't fit in a pack`);
      const closed: SpooledPack[] = [];
      try {
        if (this.#open && !this.#fits(this.#open.size, this.#open.chunks.length, record.length))
          closed.push(await this.#close());
        const p = this.#open ?? (this.#open = await this.#start());
        await writeAll(p.file, record, p.size);
        p.chunks.push({ id: actual, type, offset: p.size, length: record.length });
        p.size += record.length;
        this.#written.add(k);
        if (p.size >= this.#o.targetBytes) closed.push(await this.#close());
      } catch (e) {
        await this.#fail(e);
        throw new PackWriterError(closed, { cause: e });
      }
      return { id: actual, added: true, closed };
    });
  }

  /** Closes the open pack, if any: the last pack of a run may be smaller than the target. */
  finish(): Promise<SpooledPack | undefined> {
    return this.#queue(async () => {
      if (!this.#open) return undefined;
      try {
        return await this.#close();
      } catch (e) {
        await this.#fail(e);
        throw new PackWriterError([], { cause: e });
      }
    });
  }

  /**
   * Drops the open pack's spool file (a cancelled run) and fails later calls. Closed packs are the
   * caller's. Waits for the call in progress; queued calls that haven't started reject with
   * PackWriterError. Safe to call more than once or after a failure.
   */
  abort(): Promise<void> {
    this.#aborted = true;
    const run = this.#tail.then(
      () => this.#discard(),
      () => this.#discard(),
    );
    this.#tail = run.catch(() => {});
    return run;
  }

  #queue<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.#tail.then(() => {
      if (this.#aborted) throw new PackWriterError([], { cause: new Error("pack writer aborted") });
      if (this.#failed !== undefined) throw new PackWriterError([], { cause: this.#failed });
      return fn();
    });
    this.#tail = run.catch(() => {});
    return run;
  }

  /** Whether a record of `length` fits a pack of `size` bytes and `n` records, trailer included. */
  #fits(size: number, n: number, length: number): boolean {
    return (
      size + length + trailerBound(n + 1) <= this.#o.maxBytes &&
      trailerPayloadBound(n + 1) <= MAX_PAYLOAD[EnvelopeType.PackTrailer]
    );
  }

  async #fail(e: unknown): Promise<void> {
    this.#failed = e;
    await this.#discard();
  }

  /** Deletes the open pack, if any, and forgets its chunks: they're stored nowhere now. */
  async #discard(): Promise<void> {
    const p = this.#open;
    this.#open = undefined;
    if (!p) return;
    for (const c of p.chunks) this.#written.delete(idKey(c.id));
    await p.file.close().catch(() => {});
    await rm(p.path, { force: true });
  }

  async #start(): Promise<OpenPack> {
    const name = randomObjectName();
    const path = join(this.#o.spoolDir, `${name}.pack.partial`);
    const file = await open(path, "wx", 0o600);
    return { name, path, file, size: 0, chunks: [] };
  }

  /**
   * Writes the trailer, syncs, and renames the spool file: a `.pack` file is always complete. On
   * failure the pack stays open, for the caller to discard.
   */
  async #close(): Promise<SpooledPack> {
    const p = this.#open!;
    const key = packKey(p.name);
    const trailer = sealEnvelope({
      type: EnvelopeType.PackTrailer,
      key: this.#o.keys.meta,
      vaultId: this.#o.vaultId,
      name: key,
      payload: encodePackTrailer({ chunks: p.chunks }, p.size),
    });
    const len = Buffer.alloc(TRAILER_LEN_BYTES);
    len.writeUInt32BE(trailer.length);
    const size = p.size + trailer.length + len.length;
    if (size > this.#o.maxBytes) throw new FormatError(`pack would be ${size} bytes`);
    await writeAll(p.file, Buffer.concat([trailer, len]), p.size);
    await p.file.sync();
    await p.file.close();
    const path = join(this.#o.spoolDir, `${p.name}.pack`);
    await rename(p.path, path);
    try {
      await syncDir(this.#o.spoolDir);
    } catch (e) {
      await rm(path, { force: true });
      throw e;
    }
    this.#open = undefined;
    return { name: p.name, key, path, size, chunks: p.chunks };
  }
}

/** Writes all of `buf` at `position`, looping on short writes. */
async function writeAll(file: FileHandle, buf: Buffer, position: number): Promise<void> {
  for (let done = 0; done < buf.length;) {
    const { bytesWritten } = await file.write(buf, done, buf.length - done, position + done);
    if (bytesWritten <= 0) throw new Error("write made no progress");
    done += bytesWritten;
  }
}

/** Makes a rename durable. Windows can't open a directory for this; NTFS journals renames. */
async function syncDir(dir: string): Promise<void> {
  if (process.platform === "win32") return;
  const d = await open(dir, "r");
  try {
    await d.sync();
  } finally {
    await d.close();
  }
}

/**
 * Reads back a `.pack` spool file left by an earlier run (resume after a crash) and checks it: the
 * trailer opens, bound to the pack's key, and tiles the records; with `checkRecords`, every record
 * opens and matches its ID too. Throws FormatError or AuthError for a file that isn't a pack of
 * this vault, which the caller should delete.
 */
export async function readSpooledPack(
  path: string,
  keys: PackKeys,
  vaultId: Uint8Array,
  opts: { checkRecords?: boolean } = {},
): Promise<SpooledPack> {
  const m = /^([0-9a-f]{64})\.pack$/.exec(basename(path));
  if (!m) throw new FormatError(`${path} isn't named <64 hex>.pack`);
  const name = m[1]!;
  const key = packKey(name);
  if ((await stat(path)).size > MAX_PACK_BYTES)
    throw new FormatError(`${path} is larger than 1 GiB`);
  const body = await readFile(path);
  const { trailer, recordsEnd } = splitPack(body);
  const payload = openEnvelope(trailer, {
    expectedType: EnvelopeType.PackTrailer,
    key: keys.meta,
    vaultId,
    name: key,
  });
  const { chunks } = parsePackTrailer(payload, recordsEnd);
  if (opts.checkRecords) {
    for (const c of chunks)
      openPackRecord(body.subarray(c.offset, c.offset + c.length), c, keys, vaultId);
  }
  return { name, key, path, size: body.length, chunks };
}

/**
 * Uploads a spooled pack in one PUT with its SHA-256 (spec §13): a retry that finds the same
 * bytes already there counts as done. The spool file is left for the caller to delete once the
 * upload is recorded.
 */
export async function uploadPack(
  store: ObjectStore,
  pack: SpooledPack,
  signal?: AbortSignal,
): Promise<void> {
  const body = await readFile(pack.path);
  if (body.length !== pack.size) throw new FormatError(`spool file ${pack.path} changed size`);
  await putImmutable(store, pack.key, body, signal ? { signal } : undefined);
}
