/**
 * The local state database: what this device knows between backup runs. It holds the backup roots
 * and excludes, each file's last scanned state and chunk IDs, a cache of where chunks are stored,
 * the packs a run has spooled or uploaded, and the snapshots this device wrote.
 *
 * Everything in it can be rebuilt: from the bucket (index files and snapshots, see rebuild.ts) and
 * by scanning the disk again. So a database that is missing, corrupt, from another vault or
 * unreadable is set aside and replaced, never trusted. It is plain SQLite with mode 0600: it holds
 * paths and sizes that are already on this disk, and no file contents or keys (user decision,
 * 2026-12-12; SQLCipher comes with search in M6).
 *
 * Uses node:sqlite, which Node 22.13+ and Electron both build in, so there is no native module to
 * rebuild for Electron.
 */
import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readdirSync,
  renameSync,
  rmSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { DatabaseSync, type StatementSync } from "node:sqlite";
import { FormatError, UnsupportedError } from "../errors.js";
import type { ChunkLoc, ChunkType } from "../format/pack.js";

/** Schema migrations, in order. `PRAGMA user_version` is how many have run. Never edit one. */
const MIGRATIONS: readonly string[] = [
  `
  CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB) STRICT;
  CREATE TABLE roots (
    id INTEGER PRIMARY KEY,
    path BLOB NOT NULL UNIQUE,
    added INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE excludes (
    id INTEGER PRIMARY KEY,
    root_id INTEGER REFERENCES roots(id) ON DELETE CASCADE,
    pattern TEXT NOT NULL
  ) STRICT;
  CREATE UNIQUE INDEX excludes_root_pattern ON excludes(ifnull(root_id, 0), pattern);
  CREATE TABLE files (
    root_id INTEGER NOT NULL REFERENCES roots(id) ON DELETE CASCADE,
    path BLOB NOT NULL,
    file_id BLOB NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('file', 'dir', 'symlink')),
    size INTEGER NOT NULL,
    mode INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL,
    inode TEXT NOT NULL,
    chunks BLOB,
    PRIMARY KEY (root_id, path)
  ) STRICT;
  CREATE INDEX files_inode ON files(root_id, inode);
  CREATE TABLE chunks (
    id BLOB PRIMARY KEY,
    pack BLOB NOT NULL,
    type INTEGER NOT NULL,
    offset INTEGER NOT NULL,
    length INTEGER NOT NULL
  ) STRICT, WITHOUT ROWID;
  CREATE INDEX chunks_pack ON chunks(pack);
  CREATE TABLE runs (
    id INTEGER PRIMARY KEY,
    started INTEGER NOT NULL,
    finished INTEGER,
    status TEXT NOT NULL,
    snapshot BLOB
  ) STRICT;
  CREATE TABLE packs (
    name BLOB PRIMARY KEY,
    run_id INTEGER REFERENCES runs(id),
    state TEXT NOT NULL CHECK (state IN ('spooled', 'uploaded')),
    spool_path TEXT,
    size INTEGER NOT NULL,
    created INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE snapshots (
    name BLOB PRIMARY KEY,
    time INTEGER NOT NULL,
    device BLOB NOT NULL,
    run_id INTEGER REFERENCES runs(id)
  ) STRICT;
  CREATE INDEX snapshots_device_time ON snapshots(device, time);
  `,
  // 2: a folder's tree page IDs, so a folder that wasn't walked can reuse them (M1-08).
  `ALTER TABLE files ADD COLUMN tree BLOB;`,
  // 3: the chunks of packs uploaded but not yet in an index file, so a later run can index them
  // without the spool file (M1-10).
  `
  CREATE TABLE pack_chunks (
    pack BLOB NOT NULL REFERENCES packs(name) ON DELETE CASCADE,
    id BLOB NOT NULL,
    type INTEGER NOT NULL,
    offset INTEGER NOT NULL,
    length INTEGER NOT NULL
  ) STRICT;
  CREATE INDEX pack_chunks_pack ON pack_chunks(pack);
  `,
];

/** The schema version this code writes. */
export const STATE_SCHEMA_VERSION = MIGRATIONS.length;

export interface BackupRoot {
  id: number;
  /** The folder's absolute path as the OS gives it, as bytes. */
  path: Uint8Array;
  added: number;
}

/** What a scan last saw of one path under a root, and the chunks it was stored as. */
export interface FileState {
  rootId: number;
  /** Relative to the root, components joined by "/", as bytes. */
  path: Uint8Array;
  /** Stable file ID (spec §9), 16 bytes. */
  fileId: Uint8Array;
  kind: "file" | "dir" | "symlink";
  size: number;
  mode: number;
  mtimeNs: bigint;
  ctimeNs: bigint;
  /** The OS file identity (inode, or file index on Windows), as a decimal string. */
  inode: string;
  /** Files: data chunk IDs in order; null until the file has been stored. */
  chunks: Uint8Array[] | null;
  /**
   * Folders: the tree page IDs the last committed snapshot stored it as; null or absent if not
   * known (never stored, or the database was rebuilt), and then the folder must be walked.
   */
  tree?: Uint8Array[] | null;
}

/** Where a chunk is stored. */
export interface KnownChunk extends ChunkLoc {
  /** The pack's name, 32 raw bytes. */
  pack: Uint8Array;
}

export interface PackRecord {
  name: Uint8Array;
  runId: number | null;
  state: "spooled" | "uploaded";
  /** Where the pack's bytes wait on disk until uploaded. */
  spoolPath: string | null;
  size: number;
  created: number;
}

export interface SnapshotRecord {
  name: Uint8Array;
  time: number;
  device: Uint8Array;
  runId: number | null;
}

export interface OpenStateOptions {
  /** The vault this database belongs to. A database of another vault is replaced. */
  vaultId: Uint8Array;
  /** For tests: the current time. */
  now?: () => number;
}

export interface OpenedState {
  db: StateDb;
  /**
   * Why the database was created rather than reopened, if it was: "new" when there was none, or a
   * description of what was wrong with the old one, which was renamed with a `.broken-<time>`
   * suffix. Anything but "opened" means the next run must rebuild from the bucket and rescan.
   */
  status: "opened" | "new" | { replaced: string; movedTo: string };
}

const VAULT_ID_KEY = "vaultId";
const CHECKED_KEY = "checkedAt";
const REBUILT_KEY = "rebuiltAt";
const CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000;
const ID = 32;
const SLASH = Buffer.from("/");
/** The byte after "/": `x0` sorts after every `x/…`. */
const ZERO = Buffer.from("0");

const joinIds = (ids: readonly Uint8Array[]): Buffer => Buffer.concat(ids.map((i) => checkId(i)));
function splitIds(b: Uint8Array): Uint8Array[] {
  if (b.length % ID !== 0)
    throw new FormatError("state: a chunk list isn't a multiple of 32 bytes");
  const out: Uint8Array[] = [];
  for (let i = 0; i < b.length; i += ID) out.push(Uint8Array.prototype.slice.call(b, i, i + ID));
  return out;
}
function checkId(id: Uint8Array, size = ID): Uint8Array {
  if (id.length !== size) throw new FormatError(`state: expected a ${size}-byte ID`);
  return id;
}
const num = (v: unknown): number => Number(v as bigint | number);
const bytes = (v: unknown): Uint8Array => v as Uint8Array;

type Row = Record<string, unknown>;

export class StateDb {
  readonly #db: DatabaseSync;
  readonly #now: () => number;
  readonly #stmts = new Map<string, StatementSync>();
  // Tracked here: DatabaseSync's isOpen and isTransaction need Node 22.15 and 22.16.
  #open = true;
  #depth = 0;

  private constructor(db: DatabaseSync, now: () => number) {
    this.#db = db;
    this.#now = now;
  }

  /**
   * Opens the database at `path`, creating it (mode 0600, in a 0700 folder) if needed and running
   * migrations. A file that can't be read, fails its integrity check, or belongs to another vault
   * is renamed aside (the newest such copy is kept, older ones deleted) and replaced. A database
   * from a newer version of the app is left alone: UnsupportedError.
   */
  static open(path: string, o: OpenStateOptions): OpenedState {
    checkId(o.vaultId, 16);
    const now = o.now ?? Date.now;
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    if (!existsSync(path)) return { db: StateDb.#create(path, o.vaultId, now), status: "new" };
    let problem: string;
    try {
      const db = StateDb.#tryOpen(path, o.vaultId, now);
      if (typeof db !== "string") return { db, status: "opened" };
      problem = db;
    } catch (e) {
      if (e instanceof UnsupportedError) throw e;
      problem = `it can't be read (${(e as Error).message})`;
    }
    const prefix = `${basename(path)}.broken-`;
    for (const f of readdirSync(dirname(path)))
      if (f.startsWith(prefix)) rmSync(join(dirname(path), f), { force: true });
    const movedTo = `${path}.broken-${now()}`;
    for (const suffix of ["", "-wal", "-shm"])
      if (existsSync(path + suffix)) renameSync(path + suffix, movedTo + suffix);
    return {
      db: StateDb.#create(path, o.vaultId, now),
      status: { replaced: problem, movedTo },
    };
  }

  /** The open database, or a reason to replace it. */
  static #tryOpen(path: string, vaultId: Uint8Array, now: () => number): StateDb | string {
    chmodSync(path, 0o600);
    const raw = new DatabaseSync(path);
    let handedOut = false;
    try {
      const version = num((raw.prepare("PRAGMA user_version").get() as Row).user_version);
      if (version > STATE_SCHEMA_VERSION)
        throw new UnsupportedError(
          `the state database has schema ${version}; this version of Nautilus knows ${STATE_SCHEMA_VERSION}`,
        );
      if (version === 0) return "it was never set up";
      // Check whose it is before changing anything in it.
      const stored = raw.prepare("SELECT value FROM meta WHERE key = ?").get(VAULT_ID_KEY) as
        Row | undefined;
      if (!stored || !Buffer.from(bytes(stored.value)).equals(Buffer.from(vaultId)))
        return "it belongs to another vault";
      // A full check reads the whole file, so it runs at most once a day.
      const checked = raw.prepare("SELECT value FROM meta WHERE key = ?").get(CHECKED_KEY) as
        Row | undefined;
      const last = checked ? Number(Buffer.from(bytes(checked.value)).toString()) : 0;
      // Due a day after the last check, or at once if the clock went back past it.
      const stale = (t: number) => !(t <= now() && now() - t < CHECK_INTERVAL_MS);
      if (stale(last)) {
        const ok = raw.prepare("PRAGMA quick_check").get() as Row | undefined;
        if (ok?.quick_check !== "ok") return "it failed its integrity check";
      }
      const db = new StateDb(raw, now);
      db.#configure();
      db.#migrate(version);
      if (stale(last)) db.setMeta(CHECKED_KEY, Buffer.from(String(now())));
      handedOut = true;
      return db;
    } finally {
      if (!handedOut) raw.close();
    }
  }

  static #create(path: string, vaultId: Uint8Array, now: () => number): StateDb {
    rmSync(path, { force: true });
    // Create the file with its mode first, so it is never readable by others, even briefly.
    closeSync(openSync(path, "wx", 0o600));
    const db = new StateDb(new DatabaseSync(path), now);
    db.#configure();
    db.#migrate(0);
    db.setMeta(VAULT_ID_KEY, vaultId);
    db.setMeta(CHECKED_KEY, Buffer.from(String(now())));
    return db;
  }

  #configure(): void {
    this.#db.exec(
      "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;",
    );
  }

  #migrate(from: number): void {
    for (let v = from; v < MIGRATIONS.length; v++)
      this.transaction(() => {
        this.#db.exec(MIGRATIONS[v]!);
        this.#db.exec(`PRAGMA user_version = ${v + 1}`);
      });
  }

  #stmt(sql: string): StatementSync {
    let s = this.#stmts.get(sql);
    if (!s) {
      s = this.#db.prepare(sql);
      s.setReadBigInts(true);
      this.#stmts.set(sql, s);
    }
    return s;
  }

  get schemaVersion(): number {
    return num((this.#stmt("PRAGMA user_version").get() as Row).user_version);
  }

  get isOpen(): boolean {
    return this.#open;
  }

  close(): void {
    if (!this.#open) return;
    this.#open = false;
    this.#db.close();
  }

  /** Runs `fn` in one transaction: all of its writes land, or none. Nests as a savepoint. */
  transaction<T>(fn: () => T): T {
    const outer = this.#depth === 0;
    const sp = `sp${this.#depth}`;
    this.#db.exec(outer ? "BEGIN IMMEDIATE" : `SAVEPOINT ${sp}`);
    this.#depth++;
    try {
      const r = fn();
      this.#db.exec(outer ? "COMMIT" : `RELEASE ${sp}`);
      return r;
    } catch (e) {
      // SQLite may have rolled back already (a full disk, an I/O error): keep the first error.
      try {
        this.#db.exec(outer ? "ROLLBACK" : `ROLLBACK TO ${sp}; RELEASE ${sp}`);
      } catch {
        // nothing left to undo
      }
      throw e;
    } finally {
      this.#depth--;
    }
  }

  // ---- rebuild bookkeeping ----

  /**
   * True once the database holds everything the bucket can give it: set by rebuildState when it
   * finishes. Until then, rebuild again.
   */
  get rebuilt(): boolean {
    return this.getMeta(REBUILT_KEY) !== null;
  }

  markRebuilt(): void {
    this.setMeta(REBUILT_KEY, Buffer.from(String(this.#now())));
  }

  // ---- meta ----

  getMeta(key: string): Uint8Array | null {
    const r = this.#stmt("SELECT value FROM meta WHERE key = ?").get(key) as Row | undefined;
    return r ? bytes(r.value) : null;
  }

  setMeta(key: string, value: Uint8Array | null): void {
    if (value === null) this.#stmt("DELETE FROM meta WHERE key = ?").run(key);
    else
      this.#stmt(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
      ).run(key, value);
  }

  // ---- roots and excludes ----

  listRoots(): BackupRoot[] {
    return this.#stmt("SELECT id, path, added FROM roots ORDER BY id")
      .all()
      .map((r) => ({ id: num(r.id), path: bytes(r.path), added: num(r.added) }));
  }

  /** Adds a root, or returns the existing one with the same path. */
  addRoot(path: Uint8Array): BackupRoot {
    this.#stmt("INSERT INTO roots (path, added) VALUES (?, ?) ON CONFLICT (path) DO NOTHING").run(
      path,
      this.#now(),
    );
    const r = this.#stmt("SELECT id, path, added FROM roots WHERE path = ?").get(path) as Row;
    return { id: num(r.id), path: bytes(r.path), added: num(r.added) };
  }

  /** Removes a root with its excludes and file state. */
  removeRoot(id: number): void {
    this.#stmt("DELETE FROM roots WHERE id = ?").run(id);
  }

  /** Exclude patterns for one root, or with `rootId` null the global ones that apply to every root. */
  listExcludes(rootId: number | null): string[] {
    return this.#stmt(
      "SELECT pattern FROM excludes WHERE ifnull(root_id, 0) = ifnull(?, 0) ORDER BY id",
    )
      .all(rootId)
      .map((r) => r.pattern as string);
  }

  setExcludes(rootId: number | null, patterns: readonly string[]): void {
    this.transaction(() => {
      this.#stmt("DELETE FROM excludes WHERE ifnull(root_id, 0) = ifnull(?, 0)").run(rootId);
      const ins = this.#stmt(
        "INSERT INTO excludes (root_id, pattern) VALUES (?, ?) ON CONFLICT DO NOTHING",
      );
      for (const p of patterns) ins.run(rootId, p);
    });
  }

  // ---- files ----

  getFile(rootId: number, path: Uint8Array): FileState | null {
    const r = this.#stmt("SELECT * FROM files WHERE root_id = ? AND path = ?").get(rootId, path) as
      Row | undefined;
    return r ? fileFromRow(r) : null;
  }

  putFile(f: FileState): void {
    checkId(f.fileId, 16);
    this.#stmt(
      `INSERT INTO files (root_id, path, file_id, kind, size, mode, mtime_ns, ctime_ns, inode, chunks, tree)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (root_id, path) DO UPDATE SET file_id = excluded.file_id, kind = excluded.kind,
         size = excluded.size, mode = excluded.mode, mtime_ns = excluded.mtime_ns,
         ctime_ns = excluded.ctime_ns, inode = excluded.inode, chunks = excluded.chunks,
         tree = excluded.tree`,
    ).run(
      f.rootId,
      f.path,
      f.fileId,
      f.kind,
      f.size,
      f.mode,
      f.mtimeNs,
      f.ctimeNs,
      f.inode,
      f.chunks ? joinIds(f.chunks) : null,
      f.tree?.length ? joinIds(f.tree) : null,
    );
  }

  deleteFile(rootId: number, path: Uint8Array): void {
    this.#stmt("DELETE FROM files WHERE root_id = ? AND path = ?").run(rootId, path);
  }

  /**
   * Every file state under a root, in path byte order. It may be iterated while writing to the same
   * table, but changing a row's root or path during the loop may show it twice or not at all.
   */
  *files(rootId: number): Generator<FileState> {
    // A statement of its own: a shared one would be reset by a second loop over the same root.
    const s = this.#db.prepare("SELECT * FROM files WHERE root_id = ? ORDER BY path");
    s.setReadBigInts(true);
    for (const r of s.iterate(rootId)) yield fileFromRow(r as Row);
  }

  /**
   * The file states directly inside the directory `dir` (relative path bytes, empty for the root),
   * in path byte order. One indexed seek per child: deeper rows are skipped over, not read.
   */
  children(rootId: number, dir: Uint8Array): FileState[] {
    const prefix = dir.length === 0 ? Buffer.alloc(0) : Buffer.concat([dir, SLASH]);
    // Everything under the prefix sorts below the prefix with its last byte raised by one.
    const end = dir.length === 0 ? null : Buffer.concat([dir, ZERO]);
    const first = this.#stmt(
      end
        ? "SELECT * FROM files WHERE root_id = ? AND path >= ? AND path < ? ORDER BY path LIMIT 1"
        : "SELECT * FROM files WHERE root_id = ? AND path >= ? ORDER BY path LIMIT 1",
    );
    const after = this.#stmt(
      end
        ? "SELECT * FROM files WHERE root_id = ? AND path > ? AND path < ? ORDER BY path LIMIT 1"
        : "SELECT * FROM files WHERE root_id = ? AND path > ? ORDER BY path LIMIT 1",
    );
    const out: FileState[] = [];
    let q = first;
    let lo: Uint8Array = prefix;
    for (;;) {
      const r = (end ? q.get(rootId, lo, end) : q.get(rootId, lo)) as Row | undefined;
      if (!r) return out;
      const path = Buffer.from(bytes(r.path));
      const slash = path.indexOf(0x2f, prefix.length);
      if (slash === -1) {
        // A child; next comes the first row after it (its own subtree, then its siblings).
        out.push(fileFromRow(r));
        q = after;
        lo = path;
      } else {
        // A row inside a child folder: skip that child's whole subtree.
        q = first;
        lo = Buffer.concat([path.subarray(0, slash), ZERO]);
      }
    }
  }

  /** Deletes the state of `path` and of everything under it. */
  deleteSubtree(rootId: number, path: Uint8Array): void {
    const p = Buffer.from(path);
    this.transaction(() => {
      this.deleteFile(rootId, p);
      this.#stmt("DELETE FROM files WHERE root_id = ? AND path >= ? AND path < ?").run(
        rootId,
        Buffer.concat([p, SLASH]),
        Buffer.concat([p, ZERO]),
      );
    });
  }

  /** The file states under a root with this OS file identity: how a rename keeps its file ID. */
  findByInode(rootId: number, inode: string): FileState[] {
    return this.#stmt("SELECT * FROM files WHERE root_id = ? AND inode = ? ORDER BY path")
      .all(rootId, inode)
      .map((r) => fileFromRow(r));
  }

  // ---- chunk cache ----

  getChunk(id: Uint8Array): KnownChunk | null {
    const r = this.#stmt("SELECT * FROM chunks WHERE id = ?").get(id) as Row | undefined;
    return r ? chunkFromRow(r) : null;
  }

  /** Records where chunks are stored in a pack. A chunk already known keeps its first copy. */
  putChunks(pack: Uint8Array, locs: readonly ChunkLoc[]): void {
    checkId(pack);
    const ins = this.#stmt(
      "INSERT INTO chunks (id, pack, type, offset, length) VALUES (?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING",
    );
    this.transaction(() => {
      for (const l of locs) ins.run(checkId(l.id), pack, l.type, l.offset, l.length);
    });
  }

  /**
   * Forgets every chunk stored in these packs, for example because they no longer exist. Any
   * folder's stored tree may name one of them somewhere below it, so every folder's stored tree
   * is forgotten too, and each is walked again before it's reused.
   */
  forgetPacks(packs: Iterable<Uint8Array>): void {
    const del = this.#stmt("DELETE FROM chunks WHERE pack = ?");
    this.transaction(() => {
      let any = false;
      for (const p of packs) {
        del.run(p);
        any = true;
      }
      if (any) this.#stmt("UPDATE files SET tree = NULL WHERE tree IS NOT NULL").run();
    });
  }

  /** The distinct packs the chunk cache refers to. */
  cachedPacks(): Uint8Array[] {
    return this.#stmt("SELECT DISTINCT pack FROM chunks ORDER BY pack")
      .all()
      .map((r) => bytes(r.pack));
  }

  // ---- runs, packs and snapshots ----

  startRun(): number {
    return num(
      this.#stmt("INSERT INTO runs (started, status) VALUES (?, 'running')").run(this.#now())
        .lastInsertRowid,
    );
  }

  finishRun(id: number, status: string, snapshot: Uint8Array | null = null): void {
    this.#stmt("UPDATE runs SET finished = ?, status = ?, snapshot = ? WHERE id = ?").run(
      this.#now(),
      status,
      snapshot,
      id,
    );
  }

  /** Runs that started and never finished: a crash or quit. */
  unfinishedRuns(): number[] {
    return this.#stmt("SELECT id FROM runs WHERE finished IS NULL ORDER BY id")
      .all()
      .map((r) => num(r.id));
  }

  addSpooledPack(p: { name: Uint8Array; runId: number | null; spoolPath: string; size: number }) {
    this.#stmt(
      "INSERT INTO packs (name, run_id, state, spool_path, size, created) VALUES (?, ?, 'spooled', ?, ?, ?)",
    ).run(checkId(p.name), p.runId, p.spoolPath, p.size, this.#now());
  }

  markPackUploaded(name: Uint8Array): void {
    this.#stmt("UPDATE packs SET state = 'uploaded', spool_path = NULL WHERE name = ?").run(name);
  }

  /**
   * A spooled pack is in the vault: its chunks are kept here until an index file lists them
   * (`packsIndexed`), and the spool file may go.
   */
  packUploaded(name: Uint8Array, locs: readonly ChunkLoc[]): void {
    const ins = this.#stmt(
      "INSERT INTO pack_chunks (pack, id, type, offset, length) VALUES (?, ?, ?, ?, ?)",
    );
    this.transaction(() => {
      this.markPackUploaded(name);
      this.#stmt("DELETE FROM pack_chunks WHERE pack = ?").run(name);
      for (const l of locs) ins.run(name, checkId(l.id), l.type, l.offset, l.length);
    });
  }

  /** Packs uploaded but not yet in an index file, with their chunks, oldest first. */
  unindexedPacks(): { name: Uint8Array; chunks: ChunkLoc[] }[] {
    const chunks = this.#stmt(
      "SELECT id, type, offset, length FROM pack_chunks WHERE pack = ? ORDER BY offset",
    );
    return this.#stmt("SELECT name FROM packs WHERE state = 'uploaded' ORDER BY created, name")
      .all()
      .map((r) => ({
        name: bytes(r.name),
        chunks: chunks.all(bytes(r.name)).map((c) => ({
          id: bytes(c.id),
          type: num(c.type) as ChunkType,
          offset: num(c.offset),
          length: num(c.length),
        })),
      }));
  }

  /** Index files now list these packs (their chunks are in the chunk cache): no more to do. */
  packsIndexed(names: Iterable<Uint8Array>): void {
    const del = this.#stmt("DELETE FROM packs WHERE name = ?");
    this.transaction(() => {
      for (const n of names) del.run(n);
    });
  }

  /**
   * Forgets a pack that will never be uploaded or indexed (its spool file is gone or bad, or it was
   * pruned). A later pack of its run may hold tree pages naming its chunks, so, as in
   * `forgetPacks`, every folder's stored tree is forgotten too.
   */
  dropPack(name: Uint8Array): void {
    this.transaction(() => {
      this.#stmt("DELETE FROM packs WHERE name = ?").run(name);
      this.#stmt("UPDATE files SET tree = NULL WHERE tree IS NOT NULL").run();
    });
  }

  getPack(name: Uint8Array): PackRecord | null {
    const r = this.#stmt("SELECT * FROM packs WHERE name = ?").get(name) as Row | undefined;
    return r ? packFromRow(r) : null;
  }

  spooledPacks(): PackRecord[] {
    return this.#stmt("SELECT * FROM packs WHERE state = 'spooled' ORDER BY created, name")
      .all()
      .map(packFromRow);
  }

  addSnapshot(s: SnapshotRecord): void {
    this.#stmt(
      "INSERT INTO snapshots (name, time, device, run_id) VALUES (?, ?, ?, ?) ON CONFLICT (name) DO NOTHING",
    ).run(checkId(s.name), s.time, checkId(s.device, 16), s.runId);
  }

  /** The newest snapshot `device` wrote that this database knows of: the next one's `parent`. */
  lastSnapshot(device: Uint8Array): SnapshotRecord | null {
    const r = this.#stmt(
      "SELECT * FROM snapshots WHERE device = ? ORDER BY time DESC, name DESC LIMIT 1",
    ).get(device) as Row | undefined;
    return r
      ? {
          name: bytes(r.name),
          time: num(r.time),
          device: bytes(r.device),
          runId: r.run_id === null ? null : num(r.run_id),
        }
      : null;
  }
}

function fileFromRow(r: Row): FileState {
  return {
    rootId: num(r.root_id),
    path: bytes(r.path),
    fileId: bytes(r.file_id),
    kind: r.kind as FileState["kind"],
    size: num(r.size),
    mode: num(r.mode),
    mtimeNs: r.mtime_ns as bigint,
    ctimeNs: r.ctime_ns as bigint,
    inode: r.inode as string,
    chunks: r.chunks === null ? null : splitIds(bytes(r.chunks)),
    tree: r.tree === null || r.tree === undefined ? null : splitIds(bytes(r.tree)),
  };
}

function chunkFromRow(r: Row): KnownChunk {
  return {
    id: bytes(r.id),
    pack: bytes(r.pack),
    type: num(r.type) as ChunkType,
    offset: num(r.offset),
    length: num(r.length),
  };
}

function packFromRow(r: Row): PackRecord {
  return {
    name: bytes(r.name),
    runId: r.run_id === null ? null : num(r.run_id),
    state: r.state as PackRecord["state"],
    spoolPath: (r.spool_path as string | null) ?? null,
    size: num(r.size),
    created: num(r.created),
  };
}
