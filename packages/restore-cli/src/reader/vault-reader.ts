/**
 * Reads a whole vault through a Source: unlock, list snapshots, find chunks through the index (or
 * the pack trailers when the index is missing), walk trees and read files, checking every chunk ID.
 */
import { toHex } from "./encoding.js";
import { openEnvelope, MAX_PAYLOAD } from "./envelope.js";
import { FormatError, NotFoundError } from "./errors.js";
import { indexKey, liveIndexes, parseIndex, type Index } from "./index-file.js";
import { deriveSubkeys, type Keys } from "./keys.js";
import { MAX_TRAILER, openChunk, openTrailer, packKey, trailerSpan, type Loc } from "./pack.js";
import { parseSnapshot, snapshotKey, type Snapshot } from "./snapshot.js";
import type { Source } from "./source.js";
import { fileChunkIds, fileChunks, readDir, type DirEntry, type Entry } from "./tree.js";
import { VAULT_JSON, openVaultBody, parseVaultJson, unlock, type Secret } from "./vault.js";

const NAME = /^[0-9a-f]{64}$/;
/** An envelope can't be much larger than its type's payload limit (padding is bounded, §6.2). */
const maxEnvelope = (type: number) => 2 * MAX_PAYLOAD[type]! + 4096;

/** Names (hex) of the objects under a prefix such as `snapshots/`; other keys are ignored. */
async function names(source: Source, prefix: string): Promise<string[]> {
  const out: string[] = [];
  for await (const key of source.list(prefix)) {
    const rest = key.slice(prefix.length);
    if (NAME.test(rest)) out.push(rest);
  }
  return out;
}

export interface Located {
  pack: string;
  loc: Loc;
}

export interface SnapshotInfo {
  name: string;
  snapshot: Snapshot;
}

export interface Unreadable {
  name: string;
  error: Error;
}

export class VaultReader {
  readonly #keys: Keys;
  /** "type:id" to every place a live index file says the chunk is; undefined until loaded. */
  #fromIndex: Map<string, Located[]> | undefined;
  /** The same from pack trailers; undefined until the packs were scanned. */
  #fromPacks: Map<string, Located[]> | undefined;
  #loading: Promise<unknown> | undefined;
  #scanning: Promise<unknown> | undefined;
  /** Index files and packs that couldn't be read, from the last load or scan. */
  unreadableIndexes: Unreadable[] = [];
  unreadablePacks: Unreadable[] = [];

  private constructor(
    readonly source: Source,
    readonly vaultId: Uint8Array,
    vk: Uint8Array,
    /** Key slots whose hash in the vault body doesn't match (spec §7.3). */
    readonly damagedSlots: readonly string[] = [],
    /** Device ID (hex) to name, from the vault body, to label snapshots with. */
    readonly devices: ReadonlyMap<string, string> = new Map(),
  ) {
    this.#keys = deriveSubkeys(vk);
  }

  /** Unlocks the vault with a passphrase or the recovery words. */
  static async open(source: Source, secret: Secret): Promise<VaultReader> {
    const v = parseVaultJson(await source.get(VAULT_JSON, 2 * 2 ** 20));
    const vk = unlock(v, secret);
    const { damaged, body } = openVaultBody(v, vk);
    const devices = new Map(
      (body.devices as { id: Uint8Array; name: string }[]).map((d) => [toHex(d.id), d.name]),
    );
    return new VaultReader(source, v.vaultId, vk, damaged, devices);
  }

  /** A reader for a vault key already known (tests and tools). */
  static fromKey(source: Source, vaultId: Uint8Array, vk: Uint8Array): VaultReader {
    return new VaultReader(source, vaultId, vk);
  }

  async #open(key: string, type: number): Promise<Buffer> {
    return openEnvelope({
      envelope: await this.source.get(key, maxEnvelope(type)),
      expectedType: type,
      key: this.#keys.meta,
      vaultId: this.vaultId,
      name: key,
    });
  }

  /** Every snapshot, oldest first, and those that couldn't be read, with why. */
  async snapshots(): Promise<{
    snapshots: SnapshotInfo[];
    unreadable: { name: string; error: Error }[];
  }> {
    const snapshots: SnapshotInfo[] = [];
    const unreadable: { name: string; error: Error }[] = [];
    for (const name of await names(this.source, "snapshots/")) {
      try {
        snapshots.push({
          name,
          snapshot: parseSnapshot(await this.#open(snapshotKey(name), 0x40)),
        });
      } catch (e) {
        unreadable.push({ name, error: e as Error });
      }
    }
    snapshots.sort((a, b) => a.snapshot.time - b.snapshot.time || a.name.localeCompare(b.name));
    return { snapshots, unreadable };
  }

  /** One snapshot by name. */
  async snapshot(name: string): Promise<Snapshot> {
    if (!NAME.test(name)) throw new FormatError("a snapshot name is 64 hex characters");
    return parseSnapshot(await this.#open(snapshotKey(name), 0x40));
  }

  /**
   * Loads the vault index (spec §8.3): the live index files. Unreadable index files are skipped
   * and returned; a chunk they alone locate is then found through the pack trailers.
   */
  async loadIndex(): Promise<{ files: number; unreadable: Unreadable[] }> {
    const files = new Map<string, Index>();
    const unreadable: Unreadable[] = [];
    for (const name of await names(this.source, "index/")) {
      try {
        files.set(name, parseIndex(await this.#open(indexKey(name), 0x30)));
      } catch (e) {
        unreadable.push({ name, error: e as Error });
      }
    }
    const index = new Map<string, Located[]>();
    const live = liveIndexes(files);
    for (const name of live)
      for (const p of files.get(name)!.packs)
        for (const loc of p.chunks) this.#add(index, toHex(p.pack), loc);
    this.#fromIndex = index;
    this.unreadableIndexes = unreadable;
    return { files: live.length, unreadable };
  }

  #add(index: Map<string, Located[]>, pack: string, loc: Loc) {
    const k = `${loc.type}:${toHex(loc.id)}`;
    const at = index.get(k);
    if (at) at.push({ pack, loc });
    else index.set(k, [{ pack, loc }]);
  }

  /** The trailer of one pack (spec §8.2), read with two ranged GETs. */
  async packTrailer(name: string): Promise<Loc[]> {
    const key = packKey(name);
    const tail = await this.source.getRange(key, { suffix: 4 });
    const { recordsEnd, trailerEnd } = trailerSpan(tail.size, tail.bytes);
    if (trailerEnd - recordsEnd > MAX_TRAILER) throw new FormatError("trailer too long");
    const t = await this.source.getRange(key, { start: recordsEnd, end: trailerEnd });
    return openTrailer(t.bytes, key, recordsEnd, this.#keys, this.vaultId);
  }

  /**
   * Adds every pack's trailer to the index, for a vault whose index files are missing or damaged.
   * Returns the packs that couldn't be read.
   */
  async indexFromPacks(): Promise<{ packs: number; unreadable: Unreadable[] }> {
    const index = new Map<string, Located[]>();
    const unreadable: Unreadable[] = [];
    let packs = 0;
    for await (const key of this.source.list("packs/")) {
      const m = /^packs\/([0-9a-f]{2})\/([0-9a-f]{64})$/.exec(key);
      if (!m || !m[2]!.startsWith(m[1]!)) continue;
      try {
        for (const loc of await this.packTrailer(m[2]!)) this.#add(index, m[2]!, loc);
        packs++;
      } catch (e) {
        unreadable.push({ name: m[2]!, error: e as Error });
      }
    }
    this.#fromPacks = index;
    this.unreadablePacks = unreadable;
    return { packs, unreadable };
  }

  /**
   * One chunk's payload, its ID checked. Tries each copy the index files know, then, if none
   * opens, the copies the pack trailers list (scanning the packs once, the first time it's
   * needed): an index entry may name a pack that is gone (spec §8.3). Throws the last error.
   */
  async chunk(id: Uint8Array, type: 0x10 | 0x11 | 0x12): Promise<Buffer> {
    // Concurrent calls share one load of the index and, if needed, one scan of the packs.
    if (!this.#fromIndex) await (this.#loading ??= this.loadIndex());
    const k = `${type}:${toHex(id)}`;
    let last: unknown = new NotFoundError(`no index entry for chunk ${toHex(id)}`);
    const tried = new Set<string>();
    for (const scan of [false, true]) {
      if (scan && !this.#fromPacks) await (this.#scanning ??= this.indexFromPacks());
      for (const { pack, loc } of (scan ? this.#fromPacks : this.#fromIndex)!.get(k) ?? []) {
        const where = `${pack}:${loc.offset}:${loc.length}`;
        if (tried.has(where)) continue;
        tried.add(where);
        try {
          const r = await this.source.getRange(packKey(pack), {
            start: loc.offset,
            end: loc.offset + loc.length,
          });
          return openChunk(r.bytes, loc, this.#keys, this.vaultId);
        } catch (e) {
          last = e;
        }
      }
    }
    throw last;
  }

  readonly #loadPage = (id: Uint8Array, type: 0x11 | 0x12) => this.chunk(id, type);

  /** The entries of a directory given by its pages; pass `ancestors` from the parent entry. */
  readDir(pages: readonly Uint8Array[], ancestors?: ReadonlySet<string>): Promise<DirEntry[]> {
    return readDir(pages, this.#loadPage, ancestors);
  }

  /** A file's data chunk IDs in order. */
  fileChunks(e: Entry): Promise<Uint8Array[]> {
    return fileChunks(e, this.#loadPage);
  }

  /**
   * A file's contents, chunk by chunk. Throws FormatError at the end if the chunks don't add up
   * to the entry's size (spec §9), so a caller writes to a temporary name and renames on success.
   */
  async *readFile(e: Entry): AsyncGenerator<Buffer> {
    let total = 0;
    for await (const id of fileChunkIds(e, this.#loadPage)) {
      const c = await this.chunk(id, 0x10);
      total += c.length;
      if (total > e.size!) throw new FormatError("file is longer than its size");
      yield c;
    }
    if (total !== e.size) throw new FormatError(`file is ${total} bytes, not ${e.size}`);
  }
}
