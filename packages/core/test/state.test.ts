/** The local state database (packages/core/src/state) and its rebuild from the bucket. */
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import {
  deriveSubkeys,
  encodeIndexFile,
  encodeSnapshot,
  EnvelopeType,
  indexKey,
  MemoryStore,
  rebuildState,
  SecretKey,
  sealEnvelope,
  snapshotKey,
  StateDb,
  STATE_SCHEMA_VERSION,
  toHex,
  type ChunkLoc,
  type ObjectStore,
} from "../src/index.js";
import { errorName } from "./helpers.js";

const VAULT = Buffer.alloc(16, 0xaa);
const OTHER = Buffer.alloc(16, 0xbb);
const id = (b: number, n = 32) => new Uint8Array(n).fill(b);
const loc = (b: number, offset: number): ChunkLoc => ({
  id: id(b),
  type: EnvelopeType.DataChunk,
  offset,
  length: 1024,
});

const opened: StateDb[] = [];
function openAt(path: string, vaultId = VAULT, now?: () => number) {
  const r = StateDb.open(path, { vaultId, ...(now && { now }) });
  opened.push(r.db);
  return r;
}
afterEach(() => {
  for (const db of opened.splice(0)) db.close();
});
const tmp = () => join(mkdtempSync(join(tmpdir(), "nt-state-")), "sub", "state.db");

describe("StateDb", () => {
  it("creates the file with mode 0600 and the current schema", () => {
    const path = tmp();
    const { db, status } = openAt(path);
    expect(status).toBe("new");
    expect(db.schemaVersion).toBe(STATE_SCHEMA_VERSION);
    if (process.platform !== "win32") expect(statSync(path).mode & 0o777).toBe(0o600);
  });

  it("reopens what it wrote", () => {
    const path = tmp();
    const a = openAt(path).db;
    const root = a.addRoot(Buffer.from("/home/me"));
    a.close();
    const { db, status } = openAt(path);
    expect(status).toBe("opened");
    expect(db.listRoots()).toEqual([root]);
  });

  it("keeps roots, excludes and file state, and removing a root removes its files", () => {
    const { db } = openAt(tmp());
    const r = db.addRoot(Buffer.from("/a"));
    expect(db.addRoot(Buffer.from("/a")).id).toBe(r.id);
    db.setExcludes(null, ["*.tmp", "node_modules"]);
    db.setExcludes(r.id, ["build/"]);
    expect(db.listExcludes(null)).toEqual(["*.tmp", "node_modules"]);
    expect(db.listExcludes(r.id)).toEqual(["build/"]);
    db.setExcludes(r.id, []);
    expect(db.listExcludes(r.id)).toEqual([]);

    const file = {
      rootId: r.id,
      path: Buffer.from([0x78, 0xff]), // not UTF-8
      fileId: id(1, 16),
      kind: "file" as const,
      size: 2 ** 40,
      mode: 0o644,
      mtimeNs: -1_234_567_890_123n,
      ctimeNs: 1_700_000_000_123_456_789n,
      inode: "18446744073709551615",
      chunks: [id(2), id(3)],
    };
    db.putFile(file);
    expect(db.getFile(r.id, file.path)).toEqual({
      ...file,
      path: new Uint8Array(file.path),
      tree: null,
    });
    // A folder keeps the tree page IDs it was stored as (M1-08).
    const folder = { ...file, path: Buffer.from("d"), kind: "dir" as const, chunks: null };
    db.putFile({ ...folder, tree: [id(4), id(5)] });
    expect(db.getFile(r.id, folder.path)?.tree).toEqual([id(4), id(5)]);
    db.putFile(folder);
    expect(db.getFile(r.id, folder.path)?.tree).toBeNull();
    db.deleteFile(r.id, folder.path);
    db.putFile({ ...file, chunks: null, size: 0 });
    expect(db.getFile(r.id, file.path)?.chunks).toBeNull();
    db.putFile({ ...file, path: Buffer.from("a") });
    expect([...db.files(r.id)].map((f) => Buffer.from(f.path).toString("latin1"))).toEqual([
      "a",
      "x\xff",
    ]);
    db.deleteFile(r.id, Buffer.from("a"));
    expect([...db.files(r.id)]).toHaveLength(1);
    db.removeRoot(r.id);
    expect(db.getFile(r.id, file.path)).toBeNull();
    expect(db.listExcludes(null)).toHaveLength(2);
  });

  it("caches chunk locations, keeping the first copy, and forgets packs", () => {
    const { db } = openAt(tmp());
    db.putChunks(id(9), [loc(1, 0), loc(2, 1024)]);
    db.putChunks(id(8), [loc(1, 0)]);
    expect(db.getChunk(id(1))).toEqual({ ...loc(1, 0), pack: id(9) });
    // Only the first copy is kept: the second pack holds nothing the cache needs.
    expect(db.cachedPacks()).toEqual([id(9)]);
    db.forgetPacks([id(9)]);
    expect(db.getChunk(id(1))).toBeNull();
    expect(db.cachedPacks()).toEqual([]);
  });

  it("tracks runs, spooled packs and snapshots", () => {
    let t = 100;
    const { db } = openAt(tmp(), VAULT, () => t++);
    const run = db.startRun();
    db.addSpooledPack({ name: id(1), runId: run, spoolPath: "/spool/1", size: 1000 });
    db.addSpooledPack({ name: id(2), runId: run, spoolPath: "/spool/2", size: 2000 });
    db.markPackUploaded(id(1));
    expect(db.spooledPacks().map((p) => p.name)).toEqual([id(2)]);
    expect(db.getPack(id(1))).toMatchObject({ state: "uploaded", spoolPath: null, size: 1000 });
    expect(db.unfinishedRuns()).toEqual([run]);
    db.addSnapshot({ name: id(5), time: 10, device: id(7, 16), runId: run });
    db.addSnapshot({ name: id(6), time: 20, device: id(7, 16), runId: null });
    db.addSnapshot({ name: id(4), time: 30, device: id(8, 16), runId: null });
    db.finishRun(run, "done", id(6));
    expect(db.unfinishedRuns()).toEqual([]);
    expect(db.lastSnapshot(id(7, 16))?.name).toEqual(id(6));
    expect(db.lastSnapshot(id(9, 16))).toBeNull();
  });

  it("keeps an uploaded pack's chunks until it's indexed, and forgets trees when a pack is dropped", () => {
    const { db } = openAt(tmp());
    const run = db.startRun();
    db.addSpooledPack({ name: id(1), runId: run, spoolPath: "/spool/1", size: 1000 });
    db.addSpooledPack({ name: id(2), runId: run, spoolPath: "/spool/2", size: 2000 });
    db.packUploaded(id(1), [loc(10, 0), loc(11, 500)]);
    expect(db.unindexedPacks()).toEqual([{ name: id(1), chunks: [loc(10, 0), loc(11, 500)] }]);
    expect(db.spooledPacks().map((p) => p.name)).toEqual([id(2)]);
    db.packsIndexed([id(1)]);
    expect(db.unindexedPacks()).toEqual([]);
    expect(db.getPack(id(1))).toBeNull();
    // A later pack's pages may name a dropped pack's chunks: no folder's tree is trusted after.
    const r = db.addRoot(Buffer.from("/r"));
    const folder = {
      rootId: r.id,
      path: Buffer.from("d"),
      fileId: id(1, 16),
      kind: "dir" as const,
      size: 0,
      mode: 0o755,
      mtimeNs: 1n,
      ctimeNs: 1n,
      inode: "1",
      chunks: null,
      tree: [id(4)],
    };
    db.putFile(folder);
    db.dropPack(id(2));
    expect(db.spooledPacks()).toEqual([]);
    expect(db.getFile(r.id, folder.path)?.tree).toBeNull();
  });

  it("rolls back a failed transaction, including nested ones", () => {
    const { db } = openAt(tmp());
    expect(() =>
      db.transaction(() => {
        db.addRoot(Buffer.from("/x"));
        db.transaction(() => db.addRoot(Buffer.from("/y")));
        throw new Error("boom");
      }),
    ).toThrow("boom");
    expect(db.listRoots()).toEqual([]);
    db.transaction(() => {
      db.addRoot(Buffer.from("/x"));
      expect(() =>
        db.transaction(() => {
          db.addRoot(Buffer.from("/y"));
          throw new Error("inner");
        }),
      ).toThrow("inner");
    });
    expect(db.listRoots().map((r) => Buffer.from(r.path).toString())).toEqual(["/x"]);
  });

  it("replaces a corrupt file, keeping the old one aside", () => {
    const path = tmp();
    openAt(path).db.close();
    writeFileSync(path, Buffer.alloc(8192, 0x5a));
    const { db, status } = openAt(path, VAULT, () => 42);
    expect(status).toMatchObject({ movedTo: `${path}.broken-42` });
    expect(readFileSync(`${path}.broken-42`)).toEqual(Buffer.alloc(8192, 0x5a));
    expect(db.listRoots()).toEqual([]);
  });

  it("replaces a database of another vault", () => {
    const path = tmp();
    const a = openAt(path, OTHER).db;
    a.addRoot(Buffer.from("/other"));
    a.close();
    const { db, status } = openAt(path, VAULT, () => 7);
    expect(status).toEqual({
      replaced: "it belongs to another vault",
      movedTo: `${path}.broken-7`,
    });
    expect(db.listRoots()).toEqual([]);
  });

  it("refuses a database from a newer version, and leaves it alone", async () => {
    const path = tmp();
    openAt(path).db.close();
    const raw = new DatabaseSync(path);
    raw.exec(`PRAGMA user_version = ${STATE_SCHEMA_VERSION + 1}`);
    raw.close();
    expect(await errorName(() => openAt(path))).toBe("UnsupportedError");
    expect(existsSync(path)).toBe(true);
  });

  it("keeps the folder private, and only the newest broken copy", () => {
    const path = tmp();
    const a = openAt(path).db;
    a.addRoot(Buffer.from("/x")); // leaves -wal and -shm files while open
    a.close();
    writeFileSync(`${path}-wal`, "stale");
    writeFileSync(`${path}-shm`, "stale");
    writeFileSync(path, Buffer.alloc(4096, 1));
    openAt(path, VAULT, () => 1).db.close();
    expect(existsSync(`${path}.broken-1`)).toBe(true);
    writeFileSync(path, Buffer.alloc(4096, 2));
    openAt(path, VAULT, () => 2);
    const dir = dirname(path);
    const broken = readdirSync(dir).filter((f) => f.includes(".broken-"));
    expect(broken).toContain("state.db.broken-2");
    expect(broken.filter((f) => f.includes(".broken-1"))).toEqual([]);
    if (process.platform !== "win32") expect(statSync(dir).mode & 0o777).toBe(0o700);
  });

  it("finds files by OS identity, and iterates a root twice at once", () => {
    const { db } = openAt(tmp());
    const r = db.addRoot(Buffer.from("/r"));
    const f = (path: string, inode: string) => ({
      rootId: r.id,
      path: Buffer.from(path),
      fileId: id(path.charCodeAt(0), 16),
      kind: "file" as const,
      size: 1,
      mode: 0o600,
      mtimeNs: 1n,
      ctimeNs: 1n,
      inode,
      chunks: [],
    });
    db.putFile(f("a", "10"));
    db.putFile(f("b", "11"));
    db.putFile(f("c", "10")); // a hard link
    expect(db.findByInode(r.id, "10").map((x) => Buffer.from(x.path).toString())).toEqual([
      "a",
      "c",
    ]);
    const pairs: string[] = [];
    for (const x of db.files(r.id))
      for (const y of db.files(r.id))
        pairs.push(Buffer.from(x.path).toString() + Buffer.from(y.path).toString());
    expect(pairs).toHaveLength(9);
  });

  it("refuses IDs of the wrong size", async () => {
    const { db } = openAt(tmp());
    expect(await errorName(() => db.putChunks(id(1, 31), []))).toBe("FormatError");
    expect(await errorName(() => StateDb.open(tmp(), { vaultId: id(1, 15) }))).toBe("FormatError");
  });
});

describe("rebuildState", () => {
  const keys = deriveSubkeys(SecretKey.from(Buffer.alloc(32, 0x33)));
  const name = (b: number) => toHex(id(b));
  async function put(store: MemoryStore, key: string, type: EnvelopeType, payload: Buffer) {
    await store.putIfAbsent(
      key,
      sealEnvelope({ type, key: keys.meta, vaultId: VAULT, name: key, payload }),
    );
  }

  it("refills the chunk cache from live index files and lists snapshots", async () => {
    const store = new MemoryStore();
    // Index 1 is compacted into index 3; index 2 stands alone.
    await put(
      store,
      indexKey(name(1)),
      EnvelopeType.Index,
      encodeIndexFile({
        packs: [{ pack: id(0xa1), chunks: [loc(1, 0)] }],
      }),
    );
    await put(
      store,
      indexKey(name(2)),
      EnvelopeType.Index,
      encodeIndexFile({
        packs: [{ pack: id(0xa2), chunks: [loc(2, 0), loc(3, 1024)] }],
      }),
    );
    await put(
      store,
      indexKey(name(3)),
      EnvelopeType.Index,
      encodeIndexFile({
        packs: [{ pack: id(0xa3), chunks: [loc(1, 0)] }],
        supersedes: [id(1)],
      }),
    );
    // A damaged index file, and an object with a name that isn't an index's.
    await store.putIfAbsent(indexKey(name(4)), Buffer.alloc(100, 1));
    await store.putIfAbsent("index/not-a-name", Buffer.alloc(10));
    const snap = (time: number, device: number) =>
      encodeSnapshot({ time, device: id(device, 16), roots: [{ path: "/", tree: [id(1)] }] });
    await put(store, snapshotKey(name(5)), EnvelopeType.Snapshot, snap(10, 7));
    await put(store, snapshotKey(name(6)), EnvelopeType.Snapshot, snap(20, 7));
    await put(store, snapshotKey(name(7)), EnvelopeType.Snapshot, snap(30, 8));

    const { db } = openAt(tmp());
    const report = await rebuildState(db, { store, vaultId: VAULT, metaKey: keys.meta });
    expect(report).toMatchObject({ indexFiles: 2, chunks: 3, snapshots: 3 });
    expect(report.skipped.map((s) => s.key)).toEqual([indexKey(name(4))]);
    expect(db.getChunk(id(1))?.pack).toEqual(id(0xa3));
    expect(db.getChunk(id(3))).toMatchObject({ pack: id(0xa2), offset: 1024 });
    expect(db.lastSnapshot(id(7, 16))?.name).toEqual(id(6));
    expect(db.lastSnapshot(id(8, 16))?.time).toBe(30);
    expect(db.lastSnapshot(id(7, 16))?.runId).toBeNull();
    expect(db.rebuilt).toBe(true);
  });

  it("is marked rebuilt only when it finishes, so an interrupted rebuild runs again", async () => {
    const store = new MemoryStore();
    await put(
      store,
      indexKey(name(1)),
      EnvelopeType.Index,
      encodeIndexFile({
        packs: [{ pack: id(0xa1), chunks: [loc(1, 0)] }],
      }),
    );
    const path = tmp();
    const { db } = openAt(path);
    expect(db.rebuilt).toBe(false);
    // The network fails while listing snapshots.
    const failing: ObjectStore = {
      get: (k, o) => store.get(k, o),
      getRange: (k, r) => store.getRange(k, r),
      head: (k) => store.head(k),
      putIfAbsent: (k, b, o) => store.putIfAbsent(k, b, o),
      putIfMatch: (k, b, e, o) => store.putIfMatch(k, b, e, o),
      delete: (k) => store.delete(k),
      list: (prefix, o) => {
        if (prefix === "snapshots/") throw new Error("network down");
        return store.list(prefix, o);
      },
    };
    await expect(
      rebuildState(db, { store: failing, vaultId: VAULT, metaKey: keys.meta }),
    ).rejects.toThrow("network down");
    db.close();
    const again = openAt(path);
    expect(again.status).toBe("opened");
    expect(again.db.rebuilt).toBe(false);
    await rebuildState(again.db, { store, vaultId: VAULT, metaKey: keys.meta });
    expect(again.db.rebuilt).toBe(true);
    expect(again.db.getChunk(id(1))?.pack).toEqual(id(0xa1));
  });
});
