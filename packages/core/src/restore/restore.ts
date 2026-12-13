/**
 * Restores a snapshot, one root, or one subtree into a folder the user picks (M1-11), following
 * spec §9.2:
 * - nothing is created outside that folder: each path is built under it one checked name at a
 *   time, and only folders this restore made, or found to be real folders, are entered; a folder
 *   is re-checked (device and inode) before anything is written into it;
 * - names the target system can't hold, or that collide there, are renamed, and each is reported;
 * - files are written to a temporary name opened without following symlinks, and moved into
 *   place only once every chunk ID has been checked and the sizes add up (spec §9);
 * - symlinks are created last of all, with their stored target, or not at all; then the folders
 *   this restore made get their stored mode and time, deepest first.
 * An existing file is kept, and the restored one put beside it as `name (restored).ext`, unless
 * `overwrite` is set; nothing this restore made is ever overwritten. Chunks are fetched a pack at
 * a time in coalesced ranges (spec §12), small files in batches, large files a window at a time.
 * A failure on one entry is reported and the restore carries on; the report lists everything not
 * restored.
 */
import { randomBytes } from "node:crypto";
import { constants, rmSync } from "node:fs";
import {
  chmod,
  link,
  lstat,
  lutimes,
  mkdir,
  open,
  realpath,
  rename,
  rm,
  symlink,
  unlink,
  utimes,
} from "node:fs/promises";
import { join, sep } from "node:path";
import { FormatError, NautilusError } from "../errors.js";
import { EnvelopeType } from "../format/envelope.js";
import { MAX_RECORD } from "../format/pack.js";
import type { Snapshot } from "../format/snapshot.js";
import {
  parseChunkList,
  readDirectory,
  type LoadTreeChunk,
  type TreeEntry,
} from "../format/tree.js";
import { VaultCatalog, type VaultAccess } from "./catalog.js";
import { NameTable, printable, withSuffix, type TargetPlatform } from "./names.js";

export interface RestoreOptions {
  /** The snapshot's name, 64 hex. */
  snapshot: string;
  /** The folder to restore into; created if missing. */
  into: string;
  /** Restore only this root (an index into the snapshot's roots). Default: every root. */
  root?: number;
  /**
   * Restore only the entry at this path (its names, one per level) under `root`, or under each
   * root, when `root` isn't given (a root without it is reported as failed).
   */
  path?: readonly (string | Uint8Array)[];
  /** Replace existing files (never folders, never what this restore made). Default false. */
  overwrite?: boolean;
  /** Create symlinks, last of all. Default true. */
  symlinks?: boolean;
  /**
   * Whose naming rules apply, e.g. "win32" when restoring onto a drive a Windows machine will
   * read. Default: this system's. On Windows, Windows' rules apply whatever this says.
   */
  platform?: TargetPlatform;
  /**
   * Most entries to restore: a tree sharing pages can describe far more than it stores. Default:
   * from the snapshot's own count of files, with room to spare, or 100 million.
   */
  maxEntries?: number;
  /** Called after each file, folder and symlink. */
  onProgress?: (p: RestoreProgress) => void;
  signal?: AbortSignal;
}

export interface RestoreProgress {
  files: number;
  bytes: number;
  /** The entry just restored. */
  path: string;
}

export interface RestoreReport {
  files: number;
  dirs: number;
  symlinks: number;
  bytes: number;
  /** Entries restored under another name, and why. */
  renamed: { path: string; as: string; why: string }[];
  /** Entries not restored, or not completely. Empty means everything was restored and checked. */
  failed: { path: string; error: string }[];
  /** Symlinks left out because `symlinks` was false. */
  skipped: { path: string; why: string }[];
  /** Index files that couldn't be read: chunks they'd have placed were looked for in the packs. */
  unreadableIndexes: { name: string; error: string }[];
  /** Packs whose trailer couldn't be read, if the packs had to be scanned. */
  unreadablePacks: { name: string; error: string }[];
}

/** Paths are bytes on POSIX (names needn't be UTF-8), text on Windows (long-path handling). */
type P = string | Buffer;
interface Folder {
  path: P;
  /** Device and inode when entered, to notice the folder being swapped for something else. */
  id: string;
}
/** A folder being restored into: the names given out in it, and what this restore made there. */
interface Dir {
  folder: Folder;
  names: NameTable;
  /** Device and inode of each entry this restore made in the folder: never overwritten. */
  made: Set<string>;
}

const isWindows = process.platform === "win32";
const NOFOLLOW = isWindows ? 0 : constants.O_NOFOLLOW;
const SEP = Buffer.from(sep);
const DEFAULT_MAX_ENTRIES = 100_000_000;
/** Files of at most this many chunks are fetched together with their neighbours. */
const SMALL_FILE_CHUNKS = 4;
/** Stored bytes fetched in one go: a batch of small files, or a window of a large file. */
const BATCH_BYTES = 32 * 1024 * 1024;
/** Most chunks fetched in one go, however small. */
const BATCH_CHUNKS = 1024;
/** Tree pages and chunk lists kept for folders and files that share them, in bytes. */
const PAGE_CACHE_BYTES = 64 * 1024 * 1024;

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
const idOf = (st: { dev: bigint; ino: bigint }) => `${st.dev}:${st.ino}`;
/** Permission bits only (no setuid, setgid or sticky). A stored 0 means "none" (spec §9). */
const modeOf = (e: TreeEntry) => e.mode & 0o777 || (e.kind === "dir" ? 0o755 : 0o644);
const timeOf = (e: TreeEntry) => e.mtime[0] + e.mtime[1] / 1e9;
const hex = (id: Uint8Array) => Buffer.from(id.buffer, id.byteOffset, id.length).toString("hex");

/** `dir/name`, refusing any name that isn't exactly one path component. */
function under(dir: P, name: string | Buffer): P {
  const text = typeof name === "string" ? name : name.toString("latin1");
  if (
    text === "" ||
    text === "." ||
    text === ".." ||
    /[/\0]/.test(text) ||
    (isWindows && text.includes("\\"))
  )
    throw new Error("a name that isn't one path component reached the restore");
  if (typeof dir === "string") return join(dir, typeof name === "string" ? name : name.toString());
  return Buffer.concat([dir, SEP, typeof name === "string" ? Buffer.from(name) : name]);
}

async function lstatOrNull(p: P) {
  try {
    return await lstat(p, { bigint: true });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw e;
  }
}

/**
 * The tree describes more entries than `maxEntries`: the restore stops. Like a cancellation's
 * error, it carries the report of what was done before it stopped as `report`.
 */
export class RestoreLimitError extends NautilusError {
  report?: RestoreReport;
}

/** Lists the vault's snapshots, oldest first. */
export function listSnapshots(v: VaultAccess) {
  return new VaultCatalog(v).snapshots();
}

/**
 * Restores (part of) a snapshot; see the module comment. Throws if nothing could start (the
 * snapshot or the vault index can't be read, the folder can't be made), and when cancelled or
 * past `maxEntries`, with the report so far as the error's `report`.
 */
export async function restoreSnapshot(v: VaultAccess, o: RestoreOptions): Promise<RestoreReport> {
  const catalog = new VaultCatalog(v);
  const snap = await catalog.snapshot(o.snapshot);
  const roots = o.root === undefined ? snap.roots.map((_, i) => i) : [o.root];
  for (const i of roots) if (!snap.roots[i]) throw new RangeError(`the snapshot has no root ${i}`);
  await catalog.loadIndex();
  await mkdir(o.into, { recursive: true });
  const real = await realpath(o.into);
  const st = await lstat(real, { bigint: true });
  if (!st.isDirectory()) throw new NautilusError(`${o.into} isn't a folder`);
  const r = new Restore(catalog, o, snap);
  const top: Dir = {
    folder: { path: isWindows ? real : Buffer.from(real), id: idOf(st) },
    names: new NameTable(r.platform),
    made: new Set(),
  };
  try {
    for (const i of roots) {
      const root = snap.roots[i]!;
      const rootPath = printable(root.path);
      if (o.path?.length) await r.restorePath(root.tree, o.path, top, rootPath);
      else await r.restoreTree(root.tree, top, rootName(root.path, i), rootPath);
    }
    await r.finish();
    return r.done();
  } catch (e) {
    if (e !== null && typeof e === "object") (e as { report?: RestoreReport }).report = r.done();
    throw e;
  } finally {
    r.removeTemps();
  }
}

/** The folder a root restores as: its last path component (either separator), else root-<i>. */
function rootName(path: string | Uint8Array, i: number): string {
  const text = typeof path === "string" ? path : new TextDecoder().decode(path);
  const last =
    text
      .split(/[/\\]/)
      .filter((x) => x !== "")
      .at(-1) ?? "";
  return last === "." || last === ".." || last === "" || /^[A-Za-z]:$/.test(last)
    ? `root-${i}`
    : last;
}

/** Tree pages and chunk lists by type and ID, least recently used dropped first. */
class PageCache {
  readonly #m = new Map<string, Uint8Array>();
  #bytes = 0;

  get(k: string): Uint8Array | undefined {
    const v = this.#m.get(k);
    if (v) {
      this.#m.delete(k);
      this.#m.set(k, v);
    }
    return v;
  }

  set(k: string, v: Uint8Array): void {
    if (v.length > PAGE_CACHE_BYTES / 4 || this.#m.has(k)) return;
    this.#m.set(k, v);
    this.#bytes += v.length;
    for (const [old, page] of this.#m) {
      if (this.#bytes <= PAGE_CACHE_BYTES) break;
      this.#m.delete(old);
      this.#bytes -= page.length;
    }
  }
}

class Restore {
  readonly report: RestoreReport = {
    files: 0,
    dirs: 0,
    symlinks: 0,
    bytes: 0,
    renamed: [],
    failed: [],
    skipped: [],
    unreadableIndexes: [],
    unreadablePacks: [],
  };
  readonly platform: TargetPlatform;
  readonly #o: RestoreOptions;
  readonly #catalog: VaultCatalog;
  readonly #load: LoadTreeChunk;
  readonly #max: number;
  /** Symlinks to create once everything else is in place: only what creating one needs. */
  readonly #links: {
    dir: Dir;
    name: string | Buffer;
    target: string | Uint8Array;
    time: number;
    path: string;
  }[] = [];
  /** Folders this restore made, children before parents, for their mode and time at the end. */
  readonly #folders: { folder: Folder; mode: number; time: number }[] = [];
  readonly #temps = new Set<P>();
  #entries = 0;

  constructor(catalog: VaultCatalog, o: RestoreOptions, snap: Snapshot) {
    this.#catalog = catalog;
    this.#o = o;
    // There, a name only another system's rules allow could step out of its folder (`..\x`).
    this.platform = isWindows ? "win32" : (o.platform ?? process.platform);
    const files = snap.stats?.files;
    this.#max =
      o.maxEntries ??
      (files === undefined
        ? DEFAULT_MAX_ENTRIES
        : Math.min(DEFAULT_MAX_ENTRIES, 4 * files + 1_000_000));
    const cache = new PageCache();
    this.#load = async (id, type) => {
      const k = `${type}:${hex(id)}`;
      const hit = cache.get(k);
      if (hit) return hit;
      const page = await catalog.chunk(id, type);
      cache.set(k, page);
      return page;
    };
  }

  removeTemps(): void {
    for (const t of this.#temps) rmSync(t, { force: true });
    this.#temps.clear();
  }

  /** The report, with what the catalog couldn't read. */
  done(): RestoreReport {
    const text = (l: { name: string; error: Error }[]) =>
      l.map((x) => ({ name: x.name, error: x.error.message }));
    this.report.unreadableIndexes = text(this.#catalog.unreadableIndexes);
    this.report.unreadablePacks = text(this.#catalog.unreadablePacks);
    return this.report;
  }

  #count(): void {
    this.#o.signal?.throwIfAborted();
    if (++this.#entries > this.#max)
      throw new RestoreLimitError(
        `the snapshot describes more than ${this.#max} entries; set maxEntries to restore more`,
      );
  }

  #fail(path: string, e: unknown): void {
    // Cancellation and limits end the restore; anything else is this entry's problem.
    if (this.#o.signal?.aborted || e instanceof RestoreLimitError) throw e;
    this.report.failed.push({ path, error: message(e) });
  }

  #progress(path: string): void {
    this.#o.onProgress?.({ files: this.report.files, bytes: this.report.bytes, path });
  }

  async restoreTree(
    pages: readonly Uint8Array[],
    dir: Dir,
    name: string,
    path: string,
  ): Promise<void> {
    try {
      const d = dir.names.assign(name);
      if (d.renamed) this.report.renamed.push({ path, as: printable(d.name), why: d.renamed });
      const into = await this.#folder(dir, d.name, path);
      await this.#children(pages, new Set(), into, path);
    } catch (e) {
      this.#fail(path, e);
    }
  }

  /** Restores the entry at `parts` under the root `pages`. */
  async restorePath(
    pages: readonly Uint8Array[],
    parts: readonly (string | Uint8Array)[],
    dir: Dir,
    rootPath: string,
  ): Promise<void> {
    let path = rootPath;
    try {
      let ancestors: ReadonlySet<string> = new Set();
      let entry: TreeEntry | undefined;
      for (const part of parts) {
        if (entry && entry.kind !== "dir") throw new NautilusError(`${path} isn't a folder`);
        const want = Buffer.from(typeof part === "string" ? Buffer.from(part) : part);
        const listing = await readDirectory(entry ? entry.tree! : pages, this.#load, ancestors);
        const i = listing.entries.findIndex((e) =>
          (typeof e.name === "string" ? Buffer.from(e.name) : Buffer.from(e.name)).equals(want),
        );
        path = `${path}/${printable(part)}`;
        if (i === -1) throw new NautilusError(`${path} isn't in the snapshot`);
        entry = listing.entries[i]!;
        ancestors = listing.ancestorsFor(i);
      }
      await this.#entry(entry!, ancestors, dir, path);
    } catch (e) {
      this.#fail(path, e);
    }
  }

  /** Creates the symlinks, then gives the folders this restore made their mode and time. */
  async finish(): Promise<void> {
    for (const l of this.#links.splice(0)) {
      try {
        this.#o.signal?.throwIfAborted();
        await this.#check(l.dir.folder);
        const { at } = await this.#place(l.dir, l.name, l.path, false);
        const t = l.target;
        await symlink(
          typeof t === "string" ? t : isWindows ? Buffer.from(t).toString() : Buffer.from(t),
          at,
        );
        l.dir.made.add(idOf(await lstat(at, { bigint: true })));
        // A link's own times; not every system lets them be set.
        if (!isWindows) await lutimes(at, l.time, l.time).catch(() => {});
        this.report.symlinks++;
        this.#progress(l.path);
      } catch (e) {
        this.#fail(l.path, e);
      }
    }
    // Children were listed before their parents, so a folder's time is set after anything is
    // made inside it, and a read-only folder only becomes read-only once it's complete.
    for (const f of this.#folders.splice(0)) {
      this.#o.signal?.throwIfAborted();
      const now = await lstatOrNull(f.folder.path).catch(() => null);
      if (!now?.isDirectory() || idOf(now) !== f.folder.id) continue;
      if (!isWindows) await chmod(f.folder.path, f.mode).catch(() => {});
      await utimes(f.folder.path, f.time, f.time).catch(() => {});
    }
  }

  async #children(
    pages: readonly Uint8Array[],
    ancestors: ReadonlySet<string>,
    into: Folder,
    path: string,
  ): Promise<void> {
    const listing = await readDirectory(pages, this.#load, ancestors);
    const dir: Dir = { folder: into, names: new NameTable(this.platform), made: new Set() };
    const batches = await this.#planBatches(listing.entries);
    let fetched: { batch: number; chunks: Map<string, Buffer> } | undefined;
    for (const [i, e] of listing.entries.entries()) {
      const p = `${path}/${printable(e.name)}`;
      const b = batches.get(i);
      if (b !== undefined && fetched?.batch !== b.batch) {
        // A batch of small files' chunks, in as few ranged reads as the packs allow.
        fetched = { batch: b.batch, chunks: new Map() };
        try {
          const ids = b.members.flatMap((m) => listing.entries[m]!.chunks!);
          const got = await this.#catalog.chunks(ids, EnvelopeType.DataChunk);
          fetched.chunks = new Map(ids.map((id, k) => [hex(id), got[k]!]));
        } catch {
          // Each file fetches its own below, and reports its own error.
        }
      }
      await this.#entry(e, listing.ancestorsFor(i), dir, p, fetched?.chunks);
    }
  }

  /** Stored bytes fetching a chunk reads; one the bucket doesn't place counts as the most. */
  async #cost(id: Uint8Array): Promise<number> {
    return (await this.#catalog.storedLength(id, EnvelopeType.DataChunk)) ?? MAX_RECORD;
  }

  /** Groups small files into batches of at most BATCH_BYTES stored and BATCH_CHUNKS chunks. */
  async #planBatches(entries: readonly TreeEntry[]) {
    const out = new Map<number, { batch: number; members: number[] }>();
    let batch = 0;
    let current: number[] = [];
    let bytes = 0;
    let chunks = 0;
    for (const [i, e] of entries.entries()) {
      if (e.kind !== "file" || !e.chunks || e.chunks.length > SMALL_FILE_CHUNKS) continue;
      let size = 0;
      for (const id of e.chunks) size += await this.#cost(id);
      const full = bytes + size > BATCH_BYTES || chunks + e.chunks.length > BATCH_CHUNKS;
      if (current.length && full) {
        batch++;
        current = [];
        bytes = 0;
        chunks = 0;
      }
      current.push(i);
      bytes += size;
      chunks += e.chunks.length;
      out.set(i, { batch, members: current });
    }
    return out;
  }

  async #entry(
    e: TreeEntry,
    ancestors: ReadonlySet<string>,
    dir: Dir,
    path: string,
    prefetched?: Map<string, Buffer>,
  ): Promise<void> {
    this.#count();
    try {
      const d = dir.names.assign(e.name);
      if (d.renamed) this.report.renamed.push({ path, as: printable(d.name), why: d.renamed });
      if (e.kind === "dir") {
        const into = await this.#folder(dir, d.name, path);
        try {
          await this.#children(e.tree!, ancestors, into, path);
        } finally {
          if (dir.made.has(into.id))
            this.#folders.push({ folder: into, mode: modeOf(e), time: timeOf(e) });
        }
      } else if (e.kind === "file") await this.#file(e, dir, d.name, path, prefetched);
      else if (this.#o.symlinks === false)
        this.report.skipped.push({ path, why: "symlinks are not being restored" });
      else this.#links.push({ dir, name: d.name, target: e.target!, time: timeOf(e), path });
    } catch (x) {
      this.#fail(path, x);
    }
  }

  async #check(dir: Folder): Promise<void> {
    const st = await lstatOrNull(dir.path);
    if (!st?.isDirectory() || idOf(st) !== dir.id)
      throw new NautilusError("its folder was replaced during the restore; nothing written there");
  }

  /** A real folder `name` in `dir`: an existing one is merged into; anything else kept aside. */
  async #folder(dir: Dir, name: string | Buffer, path: string): Promise<Folder> {
    await this.#check(dir.folder);
    let p = under(dir.folder.path, name);
    const st = await lstatOrNull(p);
    if (st?.isDirectory() && !dir.made.has(idOf(st))) return { path: p, id: idOf(st) };
    if (st) {
      const why = dir.made.has(idOf(st))
        ? "is the same name as another restored entry on this file system"
        : "something else already has that name";
      const alt = await this.#free(dir, name);
      this.report.renamed.push({ path, as: printable(alt.name), why });
      p = alt.path;
    }
    await mkdir(p, { mode: 0o700 });
    const made = await lstat(p, { bigint: true });
    dir.made.add(idOf(made));
    this.report.dirs++;
    this.#progress(path);
    return { path: p, id: idOf(made) };
  }

  /** The first `name (restored)`, `name (restored 2)`… free in the folder and on disk. */
  async #free(dir: Dir, name: string | Buffer) {
    for (let n = 1; ; n++) {
      const alt = withSuffix(name, n === 1 ? "restored" : `restored ${n}`);
      if (dir.names.has(alt)) continue;
      const p = under(dir.folder.path, alt);
      if (await lstatOrNull(p)) continue;
      dir.names.take(alt);
      return { name: alt, path: p };
    }
  }

  /**
   * Where a file or link `name` goes in `dir`; see the module comment for existing ones.
   * `replace` says an existing file is to be replaced there.
   */
  async #place(
    dir: Dir,
    name: string | Buffer,
    path: string,
    isFile: boolean,
  ): Promise<{ at: P; replace: boolean }> {
    const p = under(dir.folder.path, name);
    const st = await lstatOrNull(p);
    if (!st) return { at: p, replace: false };
    const ours = dir.made.has(idOf(st));
    if (this.#o.overwrite && !st.isDirectory() && !ours) {
      // A rename replaces a file or link without following it; a link needs the name free.
      if (!isFile) await unlink(p);
      return { at: p, replace: isFile };
    }
    const alt = await this.#free(dir, name);
    const why = ours
      ? "is the same name as another restored entry on this file system"
      : st.isDirectory()
        ? "something else already has that name"
        : "kept the existing file";
    this.report.renamed.push({ path, as: printable(alt.name), why });
    return { at: alt.path, replace: false };
  }

  /** A file's data chunk IDs, in order, reading its chunk lists one at a time (spec §9.1). */
  async *#chunkIds(e: TreeEntry): AsyncGenerator<Uint8Array> {
    if (e.chunks) {
      yield* e.chunks;
      return;
    }
    for (const id of e.chunkLists!) {
      this.#o.signal?.throwIfAborted();
      yield* parseChunkList(await this.#load(id, EnvelopeType.ChunkList)).chunks;
    }
  }

  async #file(
    e: TreeEntry,
    dir: Dir,
    name: string | Buffer,
    path: string,
    prefetched?: Map<string, Buffer>,
  ): Promise<void> {
    await this.#check(dir.folder);
    const tmp = under(dir.folder.path, `.${randomBytes(8).toString("hex")}.nautilus-restore`);
    const fh = await open(
      tmp,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NOFOLLOW,
      0o600,
    );
    this.#temps.add(tmp);
    try {
      let written = 0;
      let window: Uint8Array[] = [];
      let cost = 0;
      // Writes the window's chunks in order, fetching those not already fetched with others.
      const flush = async () => {
        this.#o.signal?.throwIfAborted();
        const missing = window.filter((id) => !prefetched?.has(hex(id)));
        const got = missing.length
          ? await this.#catalog.chunks(missing, EnvelopeType.DataChunk)
          : [];
        const byId = new Map(missing.map((id, k) => [hex(id), got[k]!]));
        for (const id of window) {
          const data = prefetched?.get(hex(id)) ?? byId.get(hex(id))!;
          written += data.length;
          if (written > e.size!) throw new FormatError("the file is longer than its size");
          for (let off = 0; off < data.length;) {
            const { bytesWritten } = await fh.write(data, off, data.length - off);
            if (bytesWritten <= 0) throw new NautilusError("a write made no progress");
            off += bytesWritten;
          }
        }
        window = [];
        cost = 0;
      };
      for await (const id of this.#chunkIds(e)) {
        window.push(id);
        if (!prefetched?.has(hex(id))) cost += await this.#cost(id);
        if (cost >= BATCH_BYTES || window.length >= BATCH_CHUNKS) await flush();
      }
      if (window.length) await flush();
      // Every chunk ID was checked as it was read; the sizes must add up (spec §9), on disk too.
      if (written !== e.size) throw new FormatError(`the file is ${written} bytes, not ${e.size}`);
      await fh.sync();
      const st = await fh.stat({ bigint: true });
      if (st.size !== BigInt(e.size))
        throw new NautilusError(`wrote ${st.size} of ${e.size} bytes`);
      if (!isWindows) await fh.chmod(modeOf(e));
      await fh.utimes(timeOf(e), timeOf(e));
      await fh.close();
      await this.#check(dir.folder);
      // If the temporary name outlives the move, it's removed with the others at the end.
      if (await this.#move(tmp, dir, name, path)) this.#temps.delete(tmp);
      dir.made.add(idOf(st));
      this.report.files++;
      this.report.bytes += written;
      this.#progress(path);
    } catch (x) {
      await fh.close().catch(() => {});
      await rm(tmp, { force: true });
      this.#temps.delete(tmp);
      throw x;
    }
  }

  /**
   * Moves a finished temporary file to its name. Unless it's to replace a file, it's hard-linked
   * there, which fails rather than replace something that appeared since the name was looked at;
   * where the file system has no hard links, it's renamed. False if the temporary name is left.
   */
  async #move(tmp: P, dir: Dir, name: string | Buffer, path: string): Promise<boolean> {
    let { at, replace } = await this.#place(dir, name, path, true);
    for (;;) {
      if (replace) {
        await rename(tmp, at);
        return true;
      }
      try {
        await link(tmp, at);
      } catch (e) {
        const code = (e as NodeJS.ErrnoException).code;
        if (code === "EEXIST") {
          const alt = await this.#free(dir, name);
          this.report.renamed.push({
            path,
            as: printable(alt.name),
            why: "kept the existing file",
          });
          at = alt.path;
          continue;
        }
        if (code === "EPERM" || code === "ENOTSUP" || code === "EOPNOTSUPP" || code === "ENOSYS") {
          replace = true; // No hard links here: the look in #place is all there is.
          continue;
        }
        throw e;
      }
      return unlink(tmp).then(
        () => true,
        () => false,
      );
    }
  }
}
