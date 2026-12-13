/**
 * The backup engine (M1-09): one run, from the folders on disk to a committed snapshot.
 *
 * In order (spec §7.4, §8.3, §10, §11.4):
 * 1. Re-read vault.json and check it, and that this device is registered and not revoked.
 * 2. Take the shared lock, and keep it refreshed.
 * 3. List `packs/`: chunks the state database places in a pack that's gone are forgotten, and
 *    with them every folder's stored tree, so a file or folder that may name them is read or
 *    walked again rather than trusted.
 * 4. For each root: scan, read and chunk what changed, skip chunks the vault already holds, and
 *    spool the rest into packs, uploaded as they close; build the tree pages bottom-up, through the
 *    same packs.
 * 5. Upload the last pack, then the index files for this run's packs (written along the way too,
 *    every INDEX_EVERY_PACKS packs, so memory doesn't grow with the run).
 * 6. Check the lock is still held (or take a new one and confirm every pack the snapshot needs
 *    still exists), check vault.json again, and write the snapshot last: the commit.
 *
 * vault.json is checked again at least every `vaultCheckMs` while the run writes; a failed check
 * or a revoked device stops the run. A run that stops for any reason leaves nothing but packs (and
 * maybe index files) that no snapshot names, for a later prune.
 *
 * The state database records each folder's entries as they're built, before the commit: it is a
 * cache of what's on disk, not of the vault. That's safe because a chunk only counts as stored once
 * an index file lists its pack (`putChunks` comes after the index upload), and step 3 and the
 * checks below re-read anything that names a chunk not known to be stored: an unchanged file, a
 * reused folder, or an entry that can't be read now and would keep its stored version.
 *
 * Memory: one folder listing per level of the tree being walked, the chunks of one file in flight,
 * and `uploads` packs being uploaded. Large files stream through the chunker.
 */
import { rm } from "node:fs/promises";
import { Chunker } from "../chunk/chunker.js";
import { chunkId } from "../crypto/hash.js";
import { NautilusError } from "../errors.js";
import { toHex } from "../format/encoding.js";
import { EnvelopeType, sealEnvelope } from "../format/envelope.js";
import { encodeIndexFile, type IndexPack } from "../format/index-file.js";
import { indexKey, randomObjectName, snapshotKey } from "../format/names.js";
import type { ChunkType } from "../format/pack.js";
import { encodeSnapshot, type SnapshotRoot } from "../format/snapshot.js";
import {
  acquireLock,
  LockLostError,
  type AcquireOptions,
  type HeldLock,
  type LockOptions,
} from "../lock/lock.js";
import { PackWriter, PackWriterError, uploadPack, type SpooledPack } from "../pack/writer.js";
import { Scanner, type IssueReason, type ScannedDir } from "../scan/scanner.js";
import type { BackupRoot, StateDb } from "../state/state-db.js";
import type { ObjectStore } from "../store/object-store.js";
import { TreeBuilder, TreeReuseError, type FileContent } from "../tree/builder.js";
import type { UnlockedVault } from "../vault/vault.js";

export const VAULT_CHECK_MS = 5 * 60 * 1000;
/** Most chunk locations in one index file: well under its 64 MiB limit. */
const INDEX_FILE_CHUNKS = 500_000;
/** Packs uploaded before their index file is written, mid-run. */
const INDEX_EVERY_PACKS = 256;

export type BackupPhase = "starting" | "backing-up" | "indexing" | "committing" | "done";

export interface BackupProgress {
  phase: BackupPhase;
  /** The root being backed up, as given. */
  root?: Uint8Array;
  /** Files read and stored so far, and their bytes. */
  files: number;
  bytes: number;
  /** Bytes of chunks the vault didn't hold yet. */
  newBytes: number;
  /** Packs uploaded. */
  packs: number;
}

export interface BackupOptions {
  /** This device's ID: its record in the vault body (spec §7.3). */
  device: Uint8Array;
  /** Where packs wait to be uploaded; created by the caller. */
  spoolDir: string;
  /** Absolute folders never backed up: the app's own data folder at least (see ScanOptions). */
  excludedPaths: readonly string[];
  /** Per root ID, the subtrees that changed (from the watcher); the rest may be reused. */
  changed?: ReadonlyMap<number, readonly Uint8Array[]>;
  tags?: string[];
  onProgress?: (p: BackupProgress) => void;
  signal?: AbortSignal;
  /** Milliseconds since the epoch. */
  now?: () => number;
  /** Most time between checks of vault.json while the run writes. Default 5 minutes. */
  vaultCheckMs?: number;
  lock?: AcquireOptions & Pick<LockOptions, "sleep" | "random">;
  /** Packs uploaded at once. Default 2. */
  uploads?: number;
  /** Tests only. */
  test?: {
    packTargetBytes?: number;
    packMaxBytes?: number;
    chunkLists?: { threshold: number; size: number };
    pageBytes?: number;
    /** Packs uploaded before an index file is written mid-run. */
    indexEveryPacks?: number;
    /** Runs between steps, e.g. to simulate a lock expiring. */
    hook?: (step: "uploaded" | "indexed") => void | Promise<void>;
  };
}

export interface BackupIssue {
  root: Uint8Array;
  /** Relative to the root. */
  path: Buffer;
  reason: IssueReason | "omitted";
  message: string;
}

export interface BackupResult {
  /** The snapshot's name, 64 hex. */
  snapshot: string;
  /** This device's previous snapshot, if the state database knew one. */
  parent: string | null;
  stats: { files: number; bytes: number; newBytes: number };
  packs: number;
  /** Entries left at an older version or left out, and why. At most the first 10,000. */
  issues: BackupIssue[];
  issueCount: number;
}

/** This device isn't in the vault's device list, or was revoked there: it must not write. */
export class DeviceRevokedError extends NautilusError {}

const MAX_ISSUES = 10_000;
const hexOf = (b: Uint8Array) => toHex(b);
const sameBytes = (a: Uint8Array, b: Uint8Array) => Buffer.compare(a, b) === 0;

async function listPackNames(store: ObjectStore): Promise<Set<string>> {
  const out = new Set<string>();
  for await (const o of store.list("packs/")) {
    const m = /^packs\/([0-9a-f]{2})\/([0-9a-f]{64})$/.exec(o.key);
    if (m && m[2]!.startsWith(m[1]!)) out.add(m[2]!);
  }
  return out;
}

/** Uploads closed packs, a few at a time, so spooling waits when uploads fall behind. */
class Uploader {
  readonly #store: ObjectStore;
  readonly #max: number;
  readonly #inFlight = new Set<Promise<void>>();
  readonly #onDone: (p: SpooledPack, seq: number) => void | Promise<void>;
  #error: unknown;
  /** Packs handed over so far: each pack's number is its place in the order packs closed. */
  #seq = 0;
  /** Packs closed but not yet uploaded: their spool files are removed if the run fails. */
  readonly pending = new Set<SpooledPack>();

  constructor(
    store: ObjectStore,
    max: number,
    onDone: (p: SpooledPack, seq: number) => void | Promise<void>,
  ) {
    this.#store = store;
    this.#max = max;
    this.#onDone = onDone;
  }

  async push(packs: readonly SpooledPack[]): Promise<void> {
    // Every pack handed over is tracked first, so a failure can't leave its spool file behind.
    for (const p of packs) this.pending.add(p);
    for (const p of packs) {
      this.#throwIfFailed();
      const seq = this.#seq++;
      const run = uploadPack(this.#store, p)
        .then(async () => {
          this.pending.delete(p);
          await rm(p.path, { force: true }).catch(() => {});
          await this.#onDone(p, seq);
        })
        .catch((e: unknown) => {
          this.#error ??= e;
        })
        .finally(() => this.#inFlight.delete(run));
      this.#inFlight.add(run);
      while (this.#inFlight.size >= this.#max) await Promise.race(this.#inFlight);
    }
    this.#throwIfFailed();
  }

  async drain(): Promise<void> {
    while (this.#inFlight.size) await Promise.race(this.#inFlight);
    this.#throwIfFailed();
  }

  #throwIfFailed(): void {
    if (this.#error !== undefined) throw this.#error;
  }
}

/**
 * Backs up `roots` into the vault in one run and commits a snapshot of them all. See the module
 * comment for the order of things. Throws, having committed nothing, if anything stops the run;
 * entries that couldn't be read don't: they're in `issues`.
 */
export async function runBackup(
  vault: UnlockedVault,
  store: ObjectStore,
  state: StateDb,
  roots: readonly BackupRoot[],
  o: BackupOptions,
): Promise<BackupResult> {
  if (roots.length === 0) throw new RangeError("nothing to back up: no roots");
  const now = o.now ?? Date.now;
  const keys = vault.keys;
  const progress: BackupProgress = { phase: "starting", files: 0, bytes: 0, newBytes: 0, packs: 0 };
  const emit = (phase: BackupPhase, root?: Uint8Array) => {
    progress.phase = phase;
    if (root) progress.root = root;
    o.onProgress?.({ ...progress });
  };

  let lastCheck = 0;
  const checkVault = async () => {
    await vault.refresh();
    const me = vault.body.devices.find((d) => sameBytes(d.id, o.device));
    if (!me) throw new DeviceRevokedError("this device isn't in the vault's device list");
    if (me.revoked !== undefined) throw new DeviceRevokedError("this device has been revoked");
    lastCheck = now();
  };
  /** Before each write: stops on cancellation, and re-checks vault.json when it's due. */
  const checkpoint = async () => {
    o.signal?.throwIfAborted();
    if (now() - lastCheck >= (o.vaultCheckMs ?? VAULT_CHECK_MS)) await checkVault();
  };

  emit("starting");
  await checkVault();
  const lockOpts: LockOptions = {
    store,
    meta: keys.meta,
    vaultId: vault.vaultId,
    device: o.device,
    now,
    ...(o.lock?.sleep ? { sleep: o.lock.sleep } : {}),
    ...(o.lock?.random ? { random: o.lock.random } : {}),
  };
  let lock: HeldLock = await acquireLock(lockOpts, "shared", "backup", o.lock);
  let runId: number | undefined;
  let writer: PackWriter | undefined;
  let uploader: Uploader | undefined;
  let chunker: Chunker | undefined;

  try {
    lock.startRefreshing();
    runId = state.startRun();
    const w = new PackWriter({
      keys,
      vaultId: vault.vaultId,
      spoolDir: o.spoolDir,
      ...(o.test?.packTargetBytes ? { targetBytes: o.test.packTargetBytes } : {}),
      ...(o.test?.packMaxBytes ? { maxBytes: o.test.packMaxBytes } : {}),
    });
    writer = w;
    chunker = Chunker.fromKey(keys.chunker);
    const ck = chunker;

    /** Uploaded packs not yet in an index file. */
    let unindexed: IndexPack[] = [];
    const indexNames: string[] = [];
    /** Every pack this run uploaded, by name. */
    const runPacks = new Set<string>();
    let indexing: Promise<void> = Promise.resolve();
    /** Writes an index file (or several) for the uploaded packs not yet indexed (spec §8.3). */
    const writeIndex = async () => {
      const packs = unindexed;
      unindexed = [];
      for (const group of indexGroups(packs)) {
        await checkpoint();
        const name = randomObjectName();
        const k = indexKey(name);
        await store.putIfAbsent(
          k,
          sealEnvelope({
            type: EnvelopeType.Index,
            key: keys.meta,
            vaultId: vault.vaultId,
            name: k,
            payload: encodeIndexFile({ packs: group }),
          }),
        );
        indexNames.push(name);
        // Only now do these chunks count as stored for later runs.
        state.transaction(() => {
          for (const p of group) state.putChunks(p.pack, p.chunks);
        });
      }
    };
    // Packs are indexed in the order they closed, never one before an earlier pack is uploaded:
    // a chunk is always stored before any page or chunk list that names it, so a page counts as
    // stored (and its folder may be reused by a later run) only once everything below it does.
    const uploaded = new Map<number, IndexPack>();
    let nextToIndex = 0;
    const up = new Uploader(store, o.uploads ?? 2, async (p, seq) => {
      uploaded.set(seq, { pack: Buffer.from(p.name, "hex"), chunks: p.chunks });
      runPacks.add(p.name);
      progress.packs++;
      for (let q; (q = uploaded.get(nextToIndex)); nextToIndex++) {
        uploaded.delete(nextToIndex);
        unindexed.push(q);
      }
      if (unindexed.length >= (o.test?.indexEveryPacks ?? INDEX_EVERY_PACKS)) {
        indexing = indexing.then(writeIndex);
        await indexing;
      }
    });
    uploader = up;
    const issues: BackupIssue[] = [];
    let issueCount = 0;
    const issue = (i: BackupIssue) => {
      if (issueCount++ < MAX_ISSUES) issues.push(i);
    };
    const stats = { files: 0, bytes: 0, newBytes: 0 };

    // Step 3: what the vault still holds (spec §8.3).
    const present = await listPackNames(store);
    state.forgetPacks(state.cachedPacks().filter((p) => !present.has(hexOf(p))));

    /** True if the vault holds this chunk (in an indexed pack), or this run has stored it. */
    const stored = (id: Uint8Array): boolean => w.has(id) || state.getChunk(id) !== null;
    const allStored = (ids: Uint8Array[] | null | undefined): boolean =>
      !!ids?.length && ids.every(stored);
    /** Stores a chunk unless the vault holds it already. */
    const put = async (type: ChunkType, payload: Uint8Array): Promise<Buffer> => {
      const id = chunkId(keys.chunkId, type, payload);
      if (stored(id)) return id;
      await checkpoint();
      try {
        const r = await w.add(type, payload, id);
        if (r.added) {
          stats.newBytes += payload.length;
          progress.newBytes = stats.newBytes;
        }
        await up.push(r.closed);
      } catch (e) {
        if (e instanceof PackWriterError) await up.push(e.closed).catch(() => {});
        throw e;
      }
      return id;
    };

    const snapshotRoots: SnapshotRoot[] = [];
    for (const root of roots) {
      await checkpoint();
      emit("backing-up", root.path);
      const changed = o.changed?.get(root.id);
      const before = { files: progress.files, bytes: progress.bytes };
      let tree: Uint8Array[];
      try {
        tree = await backUpRoot(root, changed);
      } catch (e) {
        // A folder the watcher said was unchanged, whose stored pages aren't known to be in
        // the vault: walk the whole root instead.
        if (!(e instanceof TreeReuseError) || !changed) throw e;
        Object.assign(progress, before);
        tree = await backUpRoot(root, undefined);
      }
      snapshotRoots.push({ path: rootPathOf(root.path), tree });
    }

    async function backUpRoot(
      root: BackupRoot,
      changed: readonly Uint8Array[] | undefined,
    ): Promise<Uint8Array[]> {
      const scanner = new Scanner({
        state,
        root,
        excludedPaths: o.excludedPaths,
        ...(changed ? { changed } : {}),
      });
      const contents = new Map<string, FileContent>();
      const pathKey = (p: Uint8Array) => Buffer.from(p).toString("latin1");
      const builder = new TreeBuilder({
        put: (type, payload) => put(type, payload),
        content: async (entry) => {
          await checkpoint();
          const r = await scanner.readStable(entry, async (data) => {
            const chunks: Uint8Array[] = [];
            let size = 0;
            for await (const chunk of ck.chunks(data)) {
              chunks.push(await put(EnvelopeType.DataChunk, chunk));
              size += chunk.length;
            }
            return { chunks, size };
          });
          if (!r.ok) {
            // It keeps its stored version only if that is still in the vault.
            if (!allStored(entry.previous?.chunks)) entry.previous = null;
            return null;
          }
          contents.set(pathKey(entry.path), r.value);
          progress.files++;
          progress.bytes += r.value.size;
          emit("backing-up");
          return r.value;
        },
        onDir: (dir, tree) => {
          record(dir, tree);
          contents.clear();
        },
        ...(o.test?.chunkLists ? { testChunkLists: o.test.chunkLists } : {}),
        ...(o.test?.pageBytes ? { testPageBytes: o.test.pageBytes } : {}),
      });
      /** Folder trees built this run, by path, until the parent folder is recorded. */
      const trees = new Map<string, Uint8Array[]>();

      /** Records what this folder now holds in the state database (see the module comment). */
      function record(dir: ScannedDir, tree: Uint8Array[]): void {
        state.transaction(() => {
          for (const f of dir.removed) state.deleteSubtree(root.id, f.path);
          for (const c of dir.children) {
            if (c.status === "reused" || c.status === "unreadable") continue;
            const k = pathKey(c.path);
            const content = contents.get(k);
            const sub = c.kind === "dir" ? trees.get(k) : undefined;
            if (sub) trees.delete(k);
            state.putFile({
              rootId: root.id,
              path: c.path,
              fileId: c.fileId,
              kind: c.kind,
              size: content?.size ?? c.size,
              mode: c.mode,
              mtimeNs: c.mtimeNs,
              ctimeNs: c.ctimeNs,
              inode: c.inode,
              // A racy file is read again next time, whatever its times say.
              chunks: c.kind === "file" && !c.racy ? (content?.chunks ?? c.chunks) : null,
              tree: sub ?? null,
            });
          }
        });
        if (dir.entry) trees.set(pathKey(dir.path), tree);
      }

      /**
       * What would name chunks without reading them is checked first: an unchanged file whose
       * chunks aren't all known to be stored is read again; a reused folder whose pages aren't
       * walks the root again; an unreadable entry keeps its stored version only if that's stored.
       * (A folder's stored tree is only kept while no pack has gone: see forgetPacks.)
       */
      async function* checked(dirs: AsyncIterable<ScannedDir>): AsyncGenerator<ScannedDir> {
        for await (const d of dirs) {
          for (const c of d.children) {
            if (c.status === "unchanged" && c.kind === "file" && !allStored(c.chunks))
              c.status = "changed";
            if (c.status === "reused" && !allStored(c.previous?.tree))
              throw new TreeReuseError(c.path);
            if (c.status === "unreadable" && c.previous) {
              const ok =
                c.kind === "file"
                  ? allStored(c.previous.chunks)
                  : c.kind === "dir"
                    ? allStored(c.previous.tree)
                    : true;
              if (!ok) c.previous = null;
            }
          }
          yield d;
        }
      }

      const built = await builder.build(checked(scanner.dirs()));
      stats.files += built.files;
      stats.bytes += built.bytes;
      for (const i of scanner.issues)
        issue({ root: root.path, path: i.path, reason: i.reason, message: i.message });
      for (const x of built.omitted)
        issue({ root: root.path, path: x.path, reason: "omitted", message: x.why });
      return built.tree;
    }

    // Step 5: the last pack, then the index files for this run's packs.
    await checkpoint();
    emit("indexing");
    const last = await w.finish();
    if (last) await up.push([last]);
    await up.drain();
    await indexing;
    await o.test?.hook?.("uploaded");
    await writeIndex();
    await o.test?.hook?.("indexed");

    // Step 6: the commit.
    emit("committing");
    o.signal?.throwIfAborted();
    try {
      await lock.verifyHeld();
    } catch (e) {
      if (!(e instanceof LockLostError)) throw e;
      // Asleep past the lock's expiry, say: a prune may have run. Take a new lock, and commit only
      // if no pack has gone since the run began: the snapshot may name any of them, through
      // reused folders and unchanged files (spec §11.4). Index files that cover older packs are
      // kept by prune's compaction rule (§8.3); this run's own are checked here.
      // Strict on purpose: a prune of packs this snapshot never named also stops the commit,
      // and the next run starts afresh.
      await lock.release().catch(() => {});
      lock = await acquireLock(lockOpts, "shared", "backup", o.lock);
      lock.startRefreshing();
      const packs = await listPackNames(store);
      for (const p of [...present, ...runPacks])
        if (!packs.has(p))
          throw new NautilusError(
            `pack ${p} went missing while the lock was lost; nothing committed`,
          );
      for (const n of indexNames)
        if (!(await store.head(indexKey(n))))
          throw new NautilusError(`index file ${n} went missing while the lock was lost`);
      await lock.verifyHeld();
    }
    await checkVault();

    const parent = state.lastSnapshot(o.device);
    const time = now();
    const name = randomObjectName();
    const k = snapshotKey(name);
    const payload = encodeSnapshot({
      time,
      device: o.device,
      roots: snapshotRoots,
      ...(parent ? { parent: parent.name } : {}),
      ...(o.tags?.length ? { tags: o.tags } : {}),
      stats,
    });
    await store.putIfAbsent(
      k,
      sealEnvelope({
        type: EnvelopeType.Snapshot,
        key: keys.meta,
        vaultId: vault.vaultId,
        name: k,
        payload,
      }),
    );
    state.addSnapshot({ name: Buffer.from(name, "hex"), time, device: o.device, runId });
    state.finishRun(runId, "committed", Buffer.from(name, "hex"));
    emit("done");
    return {
      snapshot: name,
      parent: parent ? hexOf(parent.name) : null,
      stats,
      packs: runPacks.size,
      issues,
      issueCount,
    };
  } catch (e) {
    await writer?.abort().catch(() => {});
    await uploader?.drain().catch(() => {});
    for (const p of uploader?.pending ?? []) await rm(p.path, { force: true }).catch(() => {});
    if (runId !== undefined) state.finishRun(runId, o.signal?.aborted ? "cancelled" : "failed");
    throw e;
  } finally {
    chunker?.dispose();
    await lock.release().catch(() => {});
  }
}

/** A root's path as a snapshot stores it: text if it's UTF-8, else bytes (spec §10). */
function rootPathOf(path: Uint8Array): string | Uint8Array {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(path);
  } catch {
    return path;
  }
}

/** Packs in groups small enough for one index file each. */
function* indexGroups(packs: readonly IndexPack[]): Generator<IndexPack[]> {
  let group: IndexPack[] = [];
  let chunks = 0;
  for (const p of packs) {
    if (group.length && chunks + p.chunks.length > INDEX_FILE_CHUNKS) {
      yield group;
      group = [];
      chunks = 0;
    }
    group.push(p);
    chunks += p.chunks.length;
  }
  if (group.length) yield group;
}
