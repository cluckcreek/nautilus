/**
 * Restores trees to disk following spec §9.2, independently of core's restore:
 * - nothing is created outside the folder restored into: every path is built one checked name at a
 *   time under it, and the folders entered are ones this restore created or found to be real
 *   folders (never symlinks);
 * - names the target system can't hold, or that collide there, are renamed and reported;
 * - files are written to a temporary name opened without following symlinks, checked (chunk IDs
 *   and size), then renamed into place;
 * - symlinks are created last of all, as links with their stored target, or not at all, and the
 *   mode and time of folders this restore made are set after them.
 * An existing file is kept, and the restored one written beside it as `name (restored).ext`,
 * unless `overwrite` is set. A failure on one file is reported and the restore carries on.
 */
import { randomBytes } from "node:crypto";
import { constants, rmSync } from "node:fs";
import {
  chmod,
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
import type { DirEntry, Entry, VaultReader } from "../reader/index.js";
import { display, FolderNames, numbered, type Platform } from "./names.js";

export interface RestoreOptions {
  /** Replace existing files rather than restoring beside them. */
  overwrite?: boolean;
  /** Create symlinks (last of all). Default true. */
  symlinks?: boolean;
  /** Whose naming rules apply. Default: this system's. */
  platform?: Platform;
  /** Progress lines. */
  log?: (line: string) => void;
}

export interface RestoreReport {
  files: number;
  dirs: number;
  symlinks: number;
  bytes: number;
  renamed: { path: string; as: string; why: string }[];
  /** Entries not restored, or restored incompletely. */
  failed: { path: string; error: string }[];
  /** Symlinks left out because the user asked. */
  skipped: { path: string; why: string }[];
}

/** A path: bytes on POSIX (names need not be UTF-8), text on Windows (long-path prefixing). */
type P = string | Buffer;
/** A folder restored into, with its identity when entered, to notice it being swapped. */
export interface Folder {
  path: P;
  id: string;
}

const NOFOLLOW = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const isWindows = process.platform === "win32";
const SEP = Buffer.from(sep);

const toBuf = (n: string | Buffer): Buffer => (typeof n === "string" ? Buffer.from(n, "utf8") : n);
const under = (dir: P, name: string | Buffer): P =>
  typeof dir === "string"
    ? join(dir, typeof name === "string" ? name : name.toString("utf8"))
    : Buffer.concat([dir, SEP, toBuf(name)]);
const show = (n: string | Buffer) => display(typeof n === "string" ? n : new Uint8Array(n));
const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));
// bigint stats: Windows file IDs can pass 2^53.
const idOf = (st: { dev: bigint; ino: bigint }) => `${st.dev}:${st.ino}`;

async function lstatOrNull(p: P) {
  try {
    return await lstat(p, { bigint: true });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw e;
  }
}

/** Mode bits to apply: permissions only (no setuid, setgid or sticky); 0 means the OS had none. */
const modeOf = (e: Entry, dir: boolean) => e.mode & 0o777 || (dir ? 0o755 : 0o644);
const timeOf = (e: Entry) => e.mtime[0] + e.mtime[1] / 1e9;

interface PendingLink {
  dir: Folder;
  names: FolderNames;
  name: string | Buffer;
  target: string | Uint8Array;
  path: string;
  entry: Entry;
}

/** The folder to restore into, which must be a real folder; created if missing. */
export async function targetFolder(path: string): Promise<Folder> {
  await mkdir(path, { recursive: true });
  const real = await realpath(path);
  const st = await lstat(real, { bigint: true });
  if (!st.isDirectory()) throw new Error(`${path} isn't a folder`);
  return { path: isWindows ? real : Buffer.from(real), id: idOf(st) };
}

export class Restorer {
  readonly report: RestoreReport = {
    files: 0,
    dirs: 0,
    symlinks: 0,
    bytes: 0,
    renamed: [],
    failed: [],
    skipped: [],
  };
  readonly #o: Required<Omit<RestoreOptions, "log">> & { log: RestoreOptions["log"] | undefined };
  readonly #links: PendingLink[] = [];
  readonly #folderMeta: { folder: Folder; entry: DirEntry }[] = [];
  /**
   * Everything this run created, by device and inode. A name that turns out to reach one of them
   * (the file system folds case, say, where the naming rules didn't expect it) is a collision:
   * never overwritten or merged into.
   */
  readonly #created = new Set<string>();
  /** Temporary files being written, for `removeTemps` on an interrupt. */
  readonly #temps = new Set<P>();

  constructor(
    readonly reader: VaultReader,
    o: RestoreOptions = {},
  ) {
    this.#o = {
      overwrite: o.overwrite ?? false,
      symlinks: o.symlinks ?? true,
      platform: o.platform ?? process.platform,
      log: o.log,
    };
  }

  /** Deletes the temporary files of writes in progress (on Ctrl-C). */
  removeTemps(): void {
    for (const t of this.#temps) rmSync(t, { force: true });
    this.#temps.clear();
  }

  /**
   * Restores `entry` into `dir`, a real folder: a directory with everything under it, a file, or a
   * symlink (queued until `finish`). `names` holds the names already given out in `dir`; `path`
   * is the entry's path in the snapshot, for messages.
   */
  async restoreEntry(
    entry: DirEntry,
    dir: Folder,
    names: FolderNames,
    path: string,
  ): Promise<void> {
    try {
      const assigned = names.assign(entry.name);
      if (assigned.renamed)
        this.report.renamed.push({ path, as: show(assigned.name), why: assigned.renamed });
      if (entry.kind === "dir") await this.#dir(entry, dir, names, assigned.name, path);
      else if (entry.kind === "file") await this.#file(entry, dir, names, assigned.name, path);
      else if (!this.#o.symlinks)
        this.report.skipped.push({ path, why: "symlinks not restored (--no-symlinks)" });
      else
        this.#links.push({ dir, names, name: assigned.name, target: entry.target!, path, entry });
    } catch (e) {
      this.report.failed.push({ path, error: errText(e) });
    }
  }

  /** Restores a whole tree (a snapshot root) as the folder `name` inside `dir`. */
  async restoreTree(
    pages: readonly Uint8Array[],
    dir: Folder,
    names: FolderNames,
    name: string,
    path: string,
  ): Promise<void> {
    try {
      const assigned = names.assign(name);
      if (assigned.renamed)
        this.report.renamed.push({ path, as: show(assigned.name), why: assigned.renamed });
      const into = await this.#folder(dir, names, assigned.name, path);
      await this.#children(pages, new Set(), into.folder, path);
    } catch (e) {
      this.report.failed.push({ path, error: errText(e) });
    }
  }

  /** Creates the queued symlinks, last of all (spec §9.2). */
  async finish(): Promise<RestoreReport> {
    for (const l of this.#links.splice(0)) {
      try {
        await this.#check(l.dir);
        const final = await this.#place(l.dir, l.names, l.name, l.path, false);
        const target = typeof l.target === "string" ? l.target : Buffer.from(l.target);
        await symlink(isWindows ? target.toString() : toBuf(target), final);
        this.#created.add(idOf(await lstat(final, { bigint: true })));
        // A link's own times; not every system can set them.
        if (!isWindows) await lutimes(final, timeOf(l.entry), timeOf(l.entry)).catch(() => {});
        this.report.symlinks++;
      } catch (e) {
        this.report.failed.push({ path: l.path, error: errText(e) });
      }
    }
    // Queued children first (each folder is queued after its contents), and only folders that are
    // still the ones made.
    for (const { folder, entry } of this.#folderMeta.splice(0)) {
      if ((await lstatOrNull(folder.path).then((s) => s && idOf(s))) !== folder.id) continue;
      if (!isWindows) await chmod(folder.path, modeOf(entry, true)).catch(() => {});
      await utimes(folder.path, timeOf(entry), timeOf(entry)).catch(() => {});
    }
    return this.report;
  }

  /** Throws if `dir` is no longer the folder that was entered (swapped for a link, say). */
  async #check(dir: Folder): Promise<void> {
    const st = await lstatOrNull(dir.path);
    if (!st?.isDirectory() || idOf(st) !== dir.id)
      throw new Error("the folder was replaced during the restore; nothing written into it");
  }

  async #children(
    pages: readonly Uint8Array[],
    ancestors: ReadonlySet<string>,
    into: Folder,
    path: string,
  ): Promise<void> {
    const entries = await this.reader.readDir(pages, ancestors);
    const names = new FolderNames(this.#o.platform);
    for (const e of entries) await this.restoreEntry(e, into, names, `${path}/${display(e.name)}`);
  }

  async #dir(
    e: DirEntry,
    dir: Folder,
    names: FolderNames,
    name: string | Buffer,
    path: string,
  ): Promise<void> {
    const into = await this.#folder(dir, names, name, path);
    try {
      await this.#children(e.tree!, e.ancestors, into.folder, path);
    } finally {
      // Only folders this run made take the stored mode and time, in `finish`: after their contents
      // and symlinks (writing into a folder changes its mtime; a read-only mode would stop links).
      if (into.created) this.#folderMeta.push({ folder: into.folder, entry: e });
    }
  }

  /**
   * A real folder `name` in `dir`: an existing one is merged into, unless this run made it under
   * another name; anything else in the way is kept, and the folder made beside it.
   */
  async #folder(
    dir: Folder,
    names: FolderNames,
    name: string | Buffer,
    path: string,
  ): Promise<{ folder: Folder; created: boolean }> {
    await this.#check(dir);
    let p = under(dir.path, name);
    const st = await lstatOrNull(p);
    if (st?.isDirectory() && !this.#created.has(idOf(st)))
      return { folder: { path: p, id: idOf(st) }, created: false };
    if (st) {
      const why = this.#created.has(idOf(st))
        ? "collides with another restored name on this file system"
        : "something else has that name";
      const alt = await this.#free(dir, names, name);
      this.report.renamed.push({ path, as: show(alt.name), why });
      p = alt.path;
    }
    await mkdir(p, { mode: 0o700 });
    const made = await lstat(p, { bigint: true });
    this.#created.add(idOf(made));
    this.report.dirs++;
    return { folder: { path: p, id: idOf(made) }, created: true };
  }

  /** The first `name (restored)`, `name (restored 2)`… free both in `names` and on disk. */
  async #free(
    dir: Folder,
    names: FolderNames,
    name: string | Buffer,
  ): Promise<{ name: string | Buffer; path: P }> {
    for (let n = 1; ; n++) {
      const alt = numbered(name, n, n === 1 ? "restored" : `restored ${n}`);
      if (names.has(alt)) continue;
      const p = under(dir.path, alt);
      if (await lstatOrNull(p)) continue;
      names.claim(alt);
      return { name: alt, path: p };
    }
  }

  /**
   * Where to put a file or link called `name` in `dir`: the name itself if free; with overwrite,
   * an existing file or link this run didn't make; else a free `(restored)` name.
   */
  async #place(
    dir: Folder,
    names: FolderNames,
    name: string | Buffer,
    path: string,
    isFile: boolean,
  ): Promise<P> {
    const p = under(dir.path, name);
    const st = await lstatOrNull(p);
    if (!st) return p;
    const ours = this.#created.has(idOf(st));
    if (this.#o.overwrite && !st.isDirectory() && !ours) {
      // A file is renamed over (which replaces a link rather than following it); a link is
      // created fresh, so the old entry goes first.
      if (!isFile) await unlink(p);
      return p;
    }
    const alt = await this.#free(dir, names, name);
    const why = ours
      ? "collides with another restored name on this file system"
      : st.isDirectory()
        ? "something else has that name"
        : "kept the existing file";
    this.report.renamed.push({ path, as: show(alt.name), why });
    return alt.path;
  }

  async #file(
    e: Entry,
    dir: Folder,
    names: FolderNames,
    name: string | Buffer,
    path: string,
  ): Promise<void> {
    await this.#check(dir);
    const tmp = under(dir.path, `.${randomBytes(8).toString("hex")}.nautilus-restore.tmp`);
    const fh = await open(
      tmp,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NOFOLLOW,
      0o600,
    );
    this.#temps.add(tmp);
    let written = 0;
    try {
      for await (const chunk of this.reader.readFile(e)) {
        // write() may write less than asked (a full disk, a network file system).
        for (let off = 0; off < chunk.length;) {
          const { bytesWritten } = await fh.write(chunk, off, chunk.length - off);
          if (bytesWritten <= 0) throw new Error("write made no progress");
          off += bytesWritten;
        }
        written += chunk.length;
      }
      // readFile has checked every chunk ID and that the sizes add up (spec §9); check the disk
      // holds them all too.
      await fh.sync();
      const st = await fh.stat({ bigint: true });
      if (st.size !== BigInt(e.size!)) throw new Error(`wrote ${st.size} bytes of ${e.size}`);
      if (!isWindows) await fh.chmod(modeOf(e, false));
      await fh.utimes(timeOf(e), timeOf(e));
      await fh.close();
      await this.#check(dir);
      const final = await this.#place(dir, names, name, path, true);
      await rename(tmp, final);
      this.#temps.delete(tmp);
      this.#created.add(idOf(st));
      this.report.files++;
      this.report.bytes += written;
      this.#o.log?.(path);
    } catch (x) {
      await fh.close().catch(() => {});
      await rm(tmp, { force: true });
      this.#temps.delete(tmp);
      throw x;
    }
  }
}
