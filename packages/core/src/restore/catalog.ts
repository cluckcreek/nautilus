/**
 * What a restore reads from the bucket: the snapshots, and where every chunk is (spec §8.3). The
 * vault index is the union of the live index files, those no other live file supersedes. If a
 * chunk isn't there, or no copy the index names opens (a pack deleted since, a damaged index), the
 * pack trailers are scanned once and their copies tried too.
 */
import type { SecretKey } from "../crypto/secret.js";
import { AuthError, FormatError, NotFoundError, UnsupportedError } from "../errors.js";
import { toHex } from "../format/encoding.js";
import { EnvelopeType, MAX_PAYLOAD, openEnvelope } from "../format/envelope.js";
import { liveIndexNames, parseIndexFile, type IndexFile } from "../format/index-file.js";
import { indexKey, snapshotKey } from "../format/names.js";
import type { ChunkLoc, ChunkType } from "../format/pack.js";
import { parseSnapshot, type Snapshot } from "../format/snapshot.js";
import { forEachChunk, readPackTrailer, type PackKeys } from "../pack/reader.js";
import type { ObjectStore } from "../store/object-store.js";

/** What reading a vault needs: an unlocked vault has all of it. */
export interface VaultAccess {
  store: ObjectStore;
  keys: { data: SecretKey; meta: SecretKey; chunkId: SecretKey };
  vaultId: Uint8Array;
}

export interface SnapshotListing {
  /** Oldest first. */
  snapshots: { name: string; snapshot: Snapshot }[];
  /** Snapshot objects that couldn't be read, with why. */
  unreadable: { name: string; error: Error }[];
}

/** One place a chunk is stored. */
export interface ChunkCopy {
  /** Pack name, 64 hex. */
  pack: string;
  loc: ChunkLoc;
}

const NAME = /^[0-9a-f]{64}$/;
/** An envelope is at most its payload limit, padded (≤ 2×), plus a little overhead. */
const maxEnvelope = (type: EnvelopeType) => 2 * MAX_PAYLOAD[type] + 4096;
const key = (type: number, id: Uint8Array) => `${type}:${toHex(id)}`;

/** Errors that say this copy is bad, so another may be tried; anything else is the store's. */
const isBadCopy = (e: unknown) =>
  e instanceof AuthError ||
  e instanceof FormatError ||
  e instanceof UnsupportedError ||
  e instanceof NotFoundError;

async function names(store: ObjectStore, prefix: string): Promise<string[]> {
  const out: string[] = [];
  for await (const o of store.list(prefix)) {
    const n = o.key.slice(prefix.length);
    if (NAME.test(n)) out.push(n);
  }
  return out;
}

export class VaultCatalog {
  readonly #v: VaultAccess;
  readonly #keys: PackKeys;
  #index: Map<string, ChunkCopy[]> | undefined;
  #trailers: Map<string, ChunkCopy[]> | undefined;
  #loading: Promise<unknown> | undefined;
  #scanning: Promise<unknown> | undefined;
  /** Index files that couldn't be read on the last load. */
  unreadableIndexes: { name: string; error: Error }[] = [];
  /** Packs whose trailer couldn't be read, if the packs were scanned. */
  unreadablePacks: { name: string; error: Error }[] = [];

  constructor(v: VaultAccess) {
    this.#v = v;
    this.#keys = v.keys;
  }

  async #open(objectKey: string, type: EnvelopeType): Promise<Buffer> {
    const { body } = await this.#v.store.get(objectKey, { maxBytes: maxEnvelope(type) });
    return openEnvelope(body, {
      expectedType: type,
      key: this.#v.keys.meta,
      vaultId: this.#v.vaultId,
      name: objectKey,
    });
  }

  /** Every snapshot, oldest first, and those that couldn't be read. */
  async snapshots(): Promise<SnapshotListing> {
    const out: SnapshotListing = { snapshots: [], unreadable: [] };
    for (const name of await names(this.#v.store, "snapshots/")) {
      try {
        const snapshot = parseSnapshot(await this.#open(snapshotKey(name), EnvelopeType.Snapshot));
        out.snapshots.push({ name, snapshot });
      } catch (e) {
        if (!isBadCopy(e)) throw e;
        out.unreadable.push({ name, error: e as Error });
      }
    }
    out.snapshots.sort((a, b) => a.snapshot.time - b.snapshot.time || a.name.localeCompare(b.name));
    return out;
  }

  /** One snapshot by name (64 hex). */
  async snapshot(name: string): Promise<Snapshot> {
    if (!NAME.test(name)) throw new FormatError("a snapshot name is 64 hex characters");
    return parseSnapshot(await this.#open(snapshotKey(name), EnvelopeType.Snapshot));
  }

  /** Loads the vault index: the union of the live index files (spec §8.3). */
  async loadIndex(): Promise<void> {
    const files = new Map<string, IndexFile>();
    const unreadable: { name: string; error: Error }[] = [];
    for (const name of await names(this.#v.store, "index/")) {
      try {
        files.set(name, parseIndexFile(await this.#open(indexKey(name), EnvelopeType.Index)));
      } catch (e) {
        if (!isBadCopy(e)) throw e;
        unreadable.push({ name, error: e as Error });
      }
    }
    const index = new Map<string, ChunkCopy[]>();
    for (const name of liveIndexNames(files))
      for (const p of files.get(name)!.packs) {
        const pack = toHex(p.pack);
        for (const loc of p.chunks) add(index, pack, loc);
      }
    this.#index = index;
    this.unreadableIndexes = unreadable;
  }

  /** Reads every pack's trailer, for chunks the index doesn't place (or places wrongly). */
  async scanPacks(): Promise<void> {
    const index = new Map<string, ChunkCopy[]>();
    const unreadable: { name: string; error: Error }[] = [];
    for await (const o of this.#v.store.list("packs/")) {
      const m = /^packs\/([0-9a-f]{2})\/([0-9a-f]{64})$/.exec(o.key);
      if (!m || !m[2]!.startsWith(m[1]!)) continue;
      try {
        const t = await readPackTrailer(this.#v.store, m[2]!, this.#keys, this.#v.vaultId);
        for (const loc of t.chunks) add(index, m[2]!, loc);
      } catch (e) {
        if (!isBadCopy(e)) throw e;
        unreadable.push({ name: m[2]!, error: e as Error });
      }
    }
    this.#trailers = index;
    this.unreadablePacks = unreadable;
  }

  // A load that failed (the store, not the files) is tried again by the next caller.
  async #ensureIndex(): Promise<Map<string, ChunkCopy[]>> {
    if (!this.#index)
      await (this.#loading ??= this.loadIndex().catch((e: unknown) => {
        this.#loading = undefined;
        throw e;
      }));
    return this.#index!;
  }

  async #ensureTrailers(): Promise<Map<string, ChunkCopy[]>> {
    if (!this.#trailers)
      await (this.#scanning ??= this.scanPacks().catch((e: unknown) => {
        this.#scanning = undefined;
        throw e;
      }));
    return this.#trailers!;
  }

  /**
   * One chunk, its ID checked: each copy the index names, then each the trailers name. Throws the
   * last copy's error, or NotFoundError if there's no copy at all.
   */
  async chunk(id: Uint8Array, type: ChunkType): Promise<Buffer> {
    const k = key(type, id);
    let last: unknown = new NotFoundError(`no copy of chunk ${toHex(id)}`);
    const tried = new Set<string>();
    for (const source of [() => this.#ensureIndex(), () => this.#ensureTrailers()]) {
      for (const c of (await source()).get(k) ?? []) {
        const at = `${c.pack}:${c.loc.offset}`;
        if (tried.has(at)) continue;
        tried.add(at);
        try {
          let out: Buffer | undefined;
          await forEachChunk(this.#v.store, c.pack, [c.loc], this.#keys, this.#v.vaultId, (p) => {
            out = p;
          });
          return out!;
        } catch (e) {
          if (!isBadCopy(e)) throw e;
          last = e;
        }
      }
    }
    throw last;
  }

  /**
   * Several chunks at once, in the order asked: each one's first copy, from the index or else the
   * pack trailers, fetched a pack at a time in coalesced ranges (spec §12); a chunk whose pack
   * read fails is fetched on its own, trying its other copies. Duplicate IDs are fetched once.
   */
  async chunks(ids: readonly Uint8Array[], type: ChunkType): Promise<Buffer[]> {
    const index = await this.#ensureIndex();
    if (!this.#trailers && ids.some((id) => !index.has(key(type, id))))
      await this.#ensureTrailers();
    const got = new Map<string, Buffer>();
    const byPack = new Map<string, { locs: ChunkLoc[]; at: Set<number> }>();
    for (const id of ids) {
      const k = key(type, id);
      const first = index.get(k)?.[0] ?? this.#trailers?.get(k)?.[0];
      if (!first) continue;
      let pack = byPack.get(first.pack);
      if (!pack) byPack.set(first.pack, (pack = { locs: [], at: new Set() }));
      if (pack.at.has(first.loc.offset)) continue;
      pack.at.add(first.loc.offset);
      pack.locs.push(first.loc);
    }
    for (const [pack, { locs }] of byPack) {
      try {
        await forEachChunk(this.#v.store, pack, locs, this.#keys, this.#v.vaultId, (p, l) => {
          got.set(key(l.type, l.id), p);
        });
      } catch (e) {
        if (!isBadCopy(e)) throw e;
        // Some record of this pack is bad: the rest are fetched one by one below.
      }
    }
    const out: Buffer[] = [];
    for (const id of ids) {
      const k = key(type, id);
      let p = got.get(k);
      if (!p) got.set(k, (p = await this.chunk(id, type)));
      out.push(p);
    }
    return out;
  }

  /**
   * The stored length of a chunk's first known copy, from the index or the pack trailers if they
   * were scanned, to plan fetches; undefined if unknown.
   */
  async storedLength(id: Uint8Array, type: ChunkType): Promise<number | undefined> {
    const k = key(type, id);
    return ((await this.#ensureIndex()).get(k) ?? this.#trailers?.get(k))?.[0]?.loc.length;
  }
}

function add(index: Map<string, ChunkCopy[]>, pack: string, loc: ChunkLoc): void {
  const k = key(loc.type, loc.id);
  const at = index.get(k);
  if (at) at.push({ pack, loc });
  else index.set(k, [{ pack, loc }]);
}
