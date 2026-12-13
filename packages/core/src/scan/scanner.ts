/**
 * The scanner (M1-07). Walks one backup root and compares what it finds with the state database:
 * a file whose path, size, mtime, ctime and inode all match its stored state is unchanged and keeps
 * its stored chunk list without being read. Everything else is for the backup engine to read, with
 * `readStable`, which re-reads a file that changes under it.
 *
 * Directories come out in post-order (children before their parent, the root last), each with its
 * entries sorted as a tree page wants them (spec §9), so a tree builder can work bottom-up with
 * memory bounded by the depth of the tree, not its size.
 *
 * Symlinks are recorded, never followed. Sockets, FIFOs and devices are skipped and reported, as
 * are entries the OS won't let us see; those stay at their previous version. The scanner never
 * writes to the state database: what it finds is the engine's to record once the run commits.
 *
 * Not yet, noted for a later ticket: mount points are crossed (no one-file-system option); the
 * stored inode carries no device number; and readStable's checks cover the file itself, not its
 * parent folders, so a folder swapped for a symlink mid-run could be read through (Node has no
 * openat).
 */
import { constants, type BigIntStats } from "node:fs";
import { lstat, open, readdir, readlink, stat, type FileHandle } from "node:fs/promises";
import { homedir } from "node:os";
import { resolve } from "node:path";
import { randomBytes } from "../crypto/secret.js";
import { NautilusError } from "../errors.js";
import type { Timespec } from "../format/tree.js";
import type { BackupRoot, FileState, StateDb } from "../state/state-db.js";
import {
  compileExclude,
  DEFAULT_EXCLUDES,
  defaultExcludedPaths,
  type ExcludeRule,
} from "./glob.js";

/**
 * How an entry compares with the state database.
 * - `new`: no stored state at this path.
 * - `changed`: files and symlinks whose stored state differs, and every directory that was
 *   walked (a folder's own times say nothing of its contents): build its tree afresh.
 * - `unchanged`: files and symlinks whose stored state matches. Files keep `chunks` from it.
 * - `reused`: a directory outside the changed subtrees given to the scan, whose stored tree page
 *   IDs are known. It wasn't walked; only this status means its previous tree may be reused.
 * - `unreadable`: something the OS wouldn't let us read (or that changed under every read). It
 *   stays at its previous version (from the previous snapshot's tree), or is left out if new.
 */
export type EntryStatus = "new" | "changed" | "unchanged" | "reused" | "unreadable";

export interface ScannedEntry {
  /** The name as a tree entry stores it: text, or bytes if it isn't valid UTF-8 (spec §9). */
  name: string | Uint8Array;
  /** The name as the OS gave it. */
  nameBytes: Buffer;
  /** Relative to the root, components joined by "/", as bytes (the state database's key). */
  path: Buffer;
  kind: "file" | "dir" | "symlink";
  /** Stable file ID: the stored one for a known path, else a new random one (spec §9). */
  fileId: Uint8Array;
  /** Permission bits; 0 on Windows, which has none (spec §9). */
  mode: number;
  mtime: Timespec;
  mtimeNs: bigint;
  ctimeNs: bigint;
  size: number;
  /** The OS file identity as a decimal string. */
  inode: string;
  /** Symlinks: the target as stored, text or bytes. */
  target?: string | Uint8Array;
  status: EntryStatus;
  /** What the state database held for this path, if anything. */
  previous: FileState | null;
  /** Unchanged files: the stored chunk IDs. */
  chunks: Uint8Array[] | null;
  /**
   * Set by `readStable` when the file was modified within the clock's granularity of the read, so
   * a later write could leave its times unchanged. Record its state without chunks, so the next
   * scan reads it again instead of trusting the times. (A write within the same clock tick as this
   * read can't be seen at all: this run's snapshot may then hold that torn copy until the next.)
   */
  racy?: boolean;
}

export interface ScannedDir {
  /** Relative path; empty for the root. */
  path: Buffer;
  /** The directory's own entry, as it appears in its parent; null for the root. */
  entry: ScannedEntry | null;
  /** Its entries, sorted by name bytes (spec §9). Excluded and skipped ones aren't here. */
  children: ScannedEntry[];
  /**
   * Stored states to delete, each with everything under it (`StateDb.deleteSubtree`), before the
   * children are recorded: names that are gone or now excluded, and folders now replaced by a file
   * or symlink of the same name.
   */
  removed: FileState[];
}

export type IssueReason =
  | "permission"
  | "socket"
  | "fifo"
  | "device"
  | "changed-while-reading"
  | "unreadable-dir"
  | "gone"
  | "error";

export interface ScanIssue {
  /** Relative path. */
  path: Buffer;
  reason: IssueReason;
  message: string;
}

export interface ScanOptions {
  /** Read only: the scanner never writes to it. */
  state: StateDb;
  root: BackupRoot;
  /**
   * User exclude patterns (see glob.ts). Default: the global and this root's patterns from the
   * state database.
   */
  excludes?: readonly string[];
  /** Apply DEFAULT_EXCLUDES and the OS cache folders. Default true. */
  defaultExcludes?: boolean;
  /**
   * Absolute folders never backed up. The app's own data folder (state database, spool) MUST be
   * here: backing it up would back up the spool into itself.
   */
  excludedPaths: readonly string[];
  /**
   * Only these subtrees (relative paths) changed: directories elsewhere that the state database
   * knows are `reused` rather than walked. From the watcher (M1-15). An empty path means all.
   */
  changed?: readonly Uint8Array[];
  /** Re-reads of a file that changes while being read, after the first read. Default 3. */
  reReads?: number;
  /** For tests: the platform whose case rules exclude matching follows. */
  platform?: NodeJS.Platform;
  /** For tests: the current time in nanoseconds since the epoch. */
  nowNs?: () => bigint;
}

/** Most issues kept in `issues`; `issueCount` counts them all. */
export const MAX_ISSUES = 10_000;
/** lstat calls in flight per directory. */
const STAT_CONCURRENCY = 32;
/** Names stat'ed ahead of the walk. */
const STAT_WINDOW = 1024;
/**
 * Times within this of the end of a read are "racy": coarse clocks (2 s on FAT, 1 s on HFS+ and
 * SMB) let a later write leave them unchanged.
 */
const RACY_NS = 2_000_000_000n;
const SLASH = Buffer.from("/");
const REPLACEMENT = Buffer.from("�");
const utf8 = new TextDecoder("utf-8", { fatal: true });
const lossy = new TextDecoder("utf-8");
const isWindows = process.platform === "win32";
// No following a symlink swapped in at the last component, and no blocking on a FIFO swapped in:
// the fstat that follows refuses anything but a regular file.
const OPEN_FLAGS = isWindows
  ? constants.O_RDONLY
  : constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;

const key = (b: Uint8Array) => Buffer.from(b.buffer, b.byteOffset, b.length).toString("latin1");
const join = (dir: Buffer, name: Buffer) =>
  dir.length === 0 ? name : Buffer.concat([dir, SLASH, name]);
const code = (e: unknown) => (e as NodeJS.ErrnoException).code;
const isPermission = (e: unknown) => code(e) === "EACCES" || code(e) === "EPERM";
const isGone = (e: unknown) => code(e) === "ENOENT" || code(e) === "ENOTDIR";
const nowNs = () => BigInt(Date.now()) * 1_000_000n;

function decodeName(b: Buffer): string | Uint8Array {
  try {
    return utf8.decode(b);
  } catch {
    return Uint8Array.prototype.slice.call(b);
  }
}

function timespec(ns: bigint): Timespec {
  let s = ns / 1_000_000_000n;
  let n = ns % 1_000_000_000n;
  if (n < 0n) {
    s -= 1n;
    n += 1_000_000_000n;
  }
  return [Number(s), Number(n)];
}

const sameContent = (a: BigIntStats, b: BigIntStats) =>
  a.size === b.size &&
  a.mtimeNs === b.mtimeNs &&
  a.ctimeNs === b.ctimeNs &&
  a.ino === b.ino &&
  a.dev === b.dev;

type Stat = { st: BigIntStats } | { error: unknown };

export class Scanner {
  readonly #o: ScanOptions;
  readonly #rootAbs: Buffer;
  readonly #rules: ExcludeRule[];
  readonly #excludedPaths: Set<string>;
  readonly #fold: boolean;
  readonly #changed: Buffer[] | undefined;
  readonly #now: () => bigint;
  /** Problems found so far, at most MAX_ISSUES of them. */
  readonly issues: ScanIssue[] = [];
  issueCount = 0;
  /** Counts so far. */
  readonly stats = { files: 0, dirs: 0, symlinks: 0, unchanged: 0, reused: 0, excluded: 0 };

  constructor(o: ScanOptions) {
    this.#o = o;
    this.#now = o.nowNs ?? nowNs;
    this.#rootAbs = Buffer.from(o.root.path);
    const platform = o.platform ?? process.platform;
    // Windows and macOS file systems ignore case by default: so do their excludes.
    this.#fold = platform === "win32" || platform === "darwin";
    const patterns = [
      ...(o.defaultExcludes === false ? [] : DEFAULT_EXCLUDES),
      ...(o.excludes ?? [...o.state.listExcludes(null), ...o.state.listExcludes(o.root.id)]),
    ];
    this.#rules = patterns.flatMap((p) => compileExclude(p, { ignoreCase: this.#fold }) ?? []);
    const paths = [
      ...(o.defaultExcludes === false ? [] : defaultExcludedPaths(homedir(), platform)),
      ...o.excludedPaths,
    ];
    this.#excludedPaths = new Set(paths.map((p) => this.#normalizeAbs(p)));
    this.#changed = o.changed?.map((c) => Buffer.from(c));
    if (this.#changed?.some((c) => c.length === 0)) this.#changed = undefined;
  }

  /** The absolute path of an entry, as bytes. */
  absolute(rel: Uint8Array): Buffer {
    return rel.length === 0 ? this.#rootAbs : join(this.#rootAbs, Buffer.from(rel));
  }

  /**
   * Walks the root. Throws if the root itself is missing or can't be listed: a root that can't be
   * seen must not look like a root whose files were all deleted.
   */
  async *dirs(): AsyncGenerator<ScannedDir> {
    const s = await stat(this.#rootAbs, { bigint: true });
    if (!s.isDirectory()) throw new NautilusError(`backup root ${this.#rootAbs} isn't a folder`);
    const names = await readdir(this.#rootAbs, { encoding: "buffer" });
    yield* this.#walk(Buffer.alloc(0), null, names);
  }

  #issue(path: Buffer, reason: IssueReason, e: unknown): void {
    this.issueCount++;
    if (this.issues.length < MAX_ISSUES)
      this.issues.push({ path, reason, message: e instanceof Error ? e.message : String(e) });
  }

  /** Whether a directory at `rel` must be walked rather than reused, given the changed subtrees. */
  #relevant(rel: Buffer): boolean {
    if (!this.#changed) return true;
    return this.#changed.some(
      (c) =>
        c.equals(rel) ||
        (c.length > rel.length &&
          c[rel.length] === 0x2f &&
          c.subarray(0, rel.length).equals(rel)) ||
        (rel.length > c.length && rel[c.length] === 0x2f && rel.subarray(0, c.length).equals(c)),
    );
  }

  /** An entry kept at its stored version because it can't be read now. */
  #fromPrevious(prev: FileState, name: Buffer): ScannedEntry {
    return {
      name: decodeName(name),
      nameBytes: name,
      path: Buffer.from(prev.path),
      kind: prev.kind,
      fileId: prev.fileId,
      mode: prev.mode,
      mtime: timespec(prev.mtimeNs),
      mtimeNs: prev.mtimeNs,
      ctimeNs: prev.ctimeNs,
      size: prev.size,
      inode: prev.inode,
      status: "unreadable",
      previous: prev,
      chunks: prev.chunks,
    };
  }

  /** lstat of every name in a folder, a few at a time. */
  async #statAll(dir: Buffer, names: Buffer[]): Promise<Stat[]> {
    const out: Stat[] = new Array<Stat>(names.length);
    let next = 0;
    const worker = async () => {
      while (next < names.length) {
        const i = next++;
        try {
          out[i] = { st: await lstat(this.absolute(join(dir, names[i]!)), { bigint: true }) };
        } catch (error) {
          out[i] = { error };
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(STAT_CONCURRENCY, names.length) }, worker));
    return out;
  }

  async *#walk(
    dir: Buffer,
    entry: ScannedEntry | null,
    names: Buffer[],
  ): AsyncGenerator<ScannedDir> {
    const previous = new Map(
      this.#o.state.children(this.#o.root.id, dir).map((f) => [key(f.path), f] as const),
    );
    const children: ScannedEntry[] = [];
    const removed: FileState[] = [];
    names.sort(Buffer.compare);
    // Stat a window of names at a time, so a huge folder doesn't hold a stat for every entry.
    let stats: Stat[] = [];
    for (const [i, name] of names.entries()) {
      if (i % STAT_WINDOW === 0) stats = await this.#statAll(dir, names.slice(i, i + STAT_WINDOW));
      const rel = join(dir, name);
      const abs = this.absolute(rel);
      const prev = previous.get(key(rel)) ?? null;
      const s = stats[i % STAT_WINDOW]!;
      // Kept at its previous version: stat failed, or (below) a symlink couldn't be read.
      const keep = (reason: IssueReason, e: unknown) => {
        this.#issue(rel, reason, e);
        if (!prev) return;
        children.push(this.#fromPrevious(prev, name));
        // Kept as it was, so nothing under it is to be forgotten.
        const at = removed.indexOf(prev);
        if (at !== -1) removed.splice(at, 1);
      };
      if ("error" in s) {
        // Windows: a name with an unpaired surrogate comes back from readdir with U+FFFD and
        // can't be found by that name. It isn't gone.
        if (isGone(s.error) && !(isWindows && name.includes(REPLACEMENT))) continue;
        keep(isPermission(s.error) ? "permission" : "error", s.error);
        continue;
      }
      const st = s.st;
      if (this.#excluded(rel, name, abs, st.isDirectory())) {
        this.stats.excluded++;
        continue;
      }
      const kind = st.isFile()
        ? "file"
        : st.isDirectory()
          ? "dir"
          : st.isSymbolicLink()
            ? "symlink"
            : undefined;
      if (!kind) {
        const reason = st.isSocket() ? "socket" : st.isFIFO() ? "fifo" : "device";
        this.#issue(rel, reason, new Error(`skipped a ${reason}`));
        continue;
      }
      // A folder replaced by a file or link: whatever was stored under it goes.
      if (prev?.kind === "dir" && kind !== "dir") removed.push(prev);
      const e: ScannedEntry = {
        name: decodeName(name),
        nameBytes: name,
        path: rel,
        kind,
        fileId: prev?.fileId ?? randomBytes(16),
        mode: isWindows ? 0 : Number(st.mode & 0o7777n),
        mtime: timespec(st.mtimeNs),
        mtimeNs: st.mtimeNs,
        ctimeNs: st.ctimeNs,
        size: kind === "file" ? Number(st.size) : 0,
        inode: st.ino.toString(),
        status: "new",
        previous: prev,
        chunks: null,
      };
      const same =
        prev !== null &&
        prev.kind === kind &&
        prev.size === e.size &&
        prev.mtimeNs === e.mtimeNs &&
        prev.ctimeNs === e.ctimeNs &&
        prev.inode === e.inode;
      if (prev) e.status = same ? "unchanged" : "changed";
      if (kind === "file") {
        this.stats.files++;
        if (e.status === "unchanged" && prev!.chunks) {
          e.chunks = prev!.chunks;
          this.stats.unchanged++;
        } else if (e.status === "unchanged") e.status = "changed"; // never stored, or racy
      } else if (kind === "symlink") {
        try {
          e.target = decodeName(await readlink(abs, { encoding: "buffer" }));
        } catch (x) {
          if (isGone(x)) continue;
          keep(isPermission(x) ? "permission" : "error", x);
          continue;
        }
        this.stats.symlinks++;
      } else {
        this.stats.dirs++;
        if (prev) e.status = "changed"; // a folder's times say nothing of its contents
        // Reused only if its stored pages are known; otherwise it's walked like any other.
        if (prev?.kind === "dir" && prev.tree?.length && !this.#relevant(rel)) {
          e.status = "reused";
          this.stats.reused++;
        } else {
          let sub: Buffer[];
          try {
            sub = await readdir(abs, { encoding: "buffer" });
            // Swapped for a symlink between the lstat and the listing? Then the listing was of
            // wherever it points.
            const again = await lstat(abs, { bigint: true });
            if (!again.isDirectory() || again.ino !== st.ino || again.dev !== st.dev)
              throw new Error("replaced while being listed");
          } catch (x) {
            if (isGone(x)) continue;
            this.#issue(rel, isPermission(x) ? "permission" : "unreadable-dir", x);
            e.status = "unreadable";
            if (prev?.kind === "dir") children.push(e);
            continue;
          }
          yield* this.#walk(rel, e, sub);
        }
      }
      children.push(e);
    }
    const seen = new Set(children.map((c) => key(c.path)));
    for (const f of previous.values()) if (!seen.has(key(f.path))) removed.push(f);
    yield { path: dir, entry, children, removed };
  }

  #excluded(rel: Buffer, name: Buffer, abs: Buffer, isDir: boolean): boolean {
    const relText = lossy.decode(rel);
    const nameText = lossy.decode(name);
    if (this.#rules.some((r) => r.test(relText, nameText, isDir))) return true;
    return isDir && this.#excludedPaths.has(this.#normalizeAbs(lossy.decode(abs)));
  }

  #normalizeAbs(p: string): string {
    const r = resolve(p);
    return this.#fold ? r.toLowerCase() : r;
  }

  /**
   * Reads a file for backup and makes sure it didn't change while being read: its size, mtime,
   * ctime, device and inode must be the same before and after, and the path must still name it. A
   * file that changes is read again, up to `reReads` times; then it's reported, marked
   * `unreadable`, and `{ ok: false }` is returned, so it stays at its previous version. The file is
   * opened without following symlinks or blocking on FIFOs, and only a regular file is read.
   *
   * `consume` gets the file's bytes and returns what it made of them (the chunk IDs). It may be
   * called more than once, so whatever it stores must be harmless to repeat. Its errors propagate.
   * On success the entry's size and times are updated to the version read, and `racy` is set if
   * they're too recent to trust next time.
   */
  async readStable<T>(
    entry: ScannedEntry,
    consume: (data: AsyncIterable<Buffer>) => Promise<T>,
  ): Promise<{ ok: true; value: T } | { ok: false }> {
    const abs = this.absolute(entry.path);
    const reReads = this.#o.reReads ?? 3;
    const fail = (reason: IssueReason, e: unknown) => {
      entry.status = "unreadable";
      this.#issue(entry.path, reason, e);
      return { ok: false } as const;
    };
    for (let i = 0; i <= reReads; i++) {
      let fh: FileHandle;
      try {
        fh = await open(abs, OPEN_FLAGS);
      } catch (e) {
        if (isGone(e)) return fail("gone", e);
        if (code(e) === "ELOOP") return fail("error", new Error("became a symlink"));
        return fail(isPermission(e) ? "permission" : "error", e);
      }
      try {
        const before = await fh.stat({ bigint: true });
        if (!before.isFile()) return fail("error", new Error("no longer a regular file"));
        const named = await lstat(abs, { bigint: true }).catch(() => undefined);
        if (!named) return fail("gone", new Error("removed while being opened"));
        if (named.ino !== before.ino || named.dev !== before.dev) continue; // swapped: again
        const value = await consume(
          fh.createReadStream({ autoClose: false, highWaterMark: 1024 * 1024 }),
        );
        const after = await fh.stat({ bigint: true });
        const now = await lstat(abs, { bigint: true }).catch(() => undefined);
        if (sameContent(before, after) && now?.ino === before.ino && now.dev === before.dev) {
          entry.size = Number(before.size);
          entry.mtimeNs = before.mtimeNs;
          entry.ctimeNs = before.ctimeNs;
          entry.mtime = timespec(before.mtimeNs);
          entry.inode = before.ino.toString();
          if (!isWindows) entry.mode = Number(before.mode & 0o7777n);
          const t = this.#now();
          entry.racy = t - before.mtimeNs < RACY_NS || t - before.ctimeNs < RACY_NS;
          return { ok: true, value };
        }
      } finally {
        await fh.close();
      }
    }
    return fail(
      "changed-while-reading",
      new Error(`changed while being read, ${reReads + 1} times`),
    );
  }
}
