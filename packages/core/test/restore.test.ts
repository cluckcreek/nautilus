import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ARGON2_TEST_PARAMS,
  createVault,
  encodeChunkList,
  encodeIndexFile,
  encodeSnapshot,
  encodeTreePage,
  EnvelopeType,
  indexKey,
  listSnapshots,
  MemoryStore,
  PackWriter,
  randomBytes,
  randomObjectName,
  RestoreLimitError,
  restoreSnapshot,
  sealEnvelope,
  snapshotKey,
  uploadPack,
  type ChunkType,
  type ObjectStore,
  type RestoreOptions,
  type SpooledPack,
  type TreeEntry,
  type VaultAccess,
} from "../src/index.js";

const posix = process.platform !== "win32";
const tmp = (p: string) => mkdtempSync(join(tmpdir(), p));

interface Node {
  name: string | Uint8Array;
  mode?: number;
  mtime?: [number, number];
  /** Contents, stored in chunks of `chunk` bytes (default 1000). */
  file?: Buffer;
  chunk?: number;
  /** Store the chunk IDs in chunk lists of this many (spec §9.1). */
  lists?: number;
  /** Name the chunk lists this many times over, as a hostile tree might. */
  repeatLists?: number;
  link?: string;
  dir?: Node[];
  /** Reuse this already-written page as the folder's tree. */
  pages?: Uint8Array[];
}

const nb = (n: string | Uint8Array) => (typeof n === "string" ? Buffer.from(n) : Buffer.from(n));

/** Writes a vault with core: packs through PackWriter, one index file, snapshots. */
async function makeVault(packBytes = 1 << 30) {
  const store = new MemoryStore();
  const { vault } = await createVault({ store, passphrase: "pw", kdf: ARGON2_TEST_PARAMS });
  const v: VaultAccess = { store, keys: vault.keys, vaultId: vault.vaultId };
  const w = new PackWriter({
    keys: vault.keys,
    vaultId: vault.vaultId,
    spoolDir: tmp("nautilus-spool-"),
    targetBytes: packBytes,
    maxBytes: 1 << 30,
  });
  const closed: SpooledPack[] = [];
  const add = async (type: ChunkType, payload: Uint8Array) => {
    const r = await w.add(type, payload);
    closed.push(...r.closed);
    return r.id;
  };
  const page = async (nodes: Node[]): Promise<Uint8Array> => {
    const entries: TreeEntry[] = [];
    for (const n of [...nodes].sort((a, b) => Buffer.compare(nb(a.name), nb(b.name)))) {
      const base = {
        name: n.name,
        id: randomBytes(16),
        mode: n.mode ?? (n.dir || n.pages ? 0o755 : 0o644),
        mtime: n.mtime ?? ([1_700_000_000, 0] as [number, number]),
      };
      if (n.pages) entries.push({ ...base, kind: "dir", tree: n.pages });
      else if (n.dir) entries.push({ ...base, kind: "dir", tree: [await page(n.dir)] });
      else if (n.link !== undefined) entries.push({ ...base, kind: "symlink", target: n.link });
      else {
        const data = n.file!;
        const step = n.chunk ?? 1000;
        const ids: Uint8Array[] = [];
        for (let i = 0; i < data.length; i += step)
          ids.push(await add(EnvelopeType.DataChunk, data.subarray(i, i + step)));
        if (n.lists) {
          const lists: Uint8Array[] = [];
          for (let i = 0; i < ids.length; i += n.lists)
            lists.push(
              await add(
                EnvelopeType.ChunkList,
                encodeChunkList({ chunks: ids.slice(i, i + n.lists) }),
              ),
            );
          const all = Array.from({ length: n.repeatLists ?? 1 }, () => lists).flat();
          entries.push({ ...base, kind: "file", size: data.length, chunkLists: all });
        } else entries.push({ ...base, kind: "file", size: data.length, chunks: ids });
      }
    }
    return add(EnvelopeType.TreePage, encodeTreePage({ entries }));
  };
  const seal = async (k: string, type: EnvelopeType, payload: Uint8Array) =>
    store.putIfAbsent(
      k,
      sealEnvelope({ type, key: vault.keys.meta, vaultId: vault.vaultId, name: k, payload }),
    );
  /** Writes a snapshot of these roots (flushing packs and an index file); returns its name. */
  const snapshot = async (roots: { path: string; tree: Node[] }[]) => {
    const trees = [];
    for (const r of roots) trees.push({ path: r.path, tree: [await page(r.tree)] });
    const last = await w.finish();
    if (last) closed.push(last);
    const packs = closed.splice(0);
    for (const p of packs) await uploadPack(store, p);
    await seal(
      indexKey(randomObjectName()),
      EnvelopeType.Index,
      encodeIndexFile({
        packs: packs.map((p) => ({ pack: Buffer.from(p.name, "hex"), chunks: p.chunks })),
      }),
    );
    const name = randomObjectName();
    await seal(
      snapshotKey(name),
      EnvelopeType.Snapshot,
      encodeSnapshot({ time: Date.now(), device: randomBytes(16), roots: trees }),
    );
    return { name, packs };
  };
  return { v, store, page, snapshot };
}

const tree = (): Node[] => [
  { name: "a.txt", file: Buffer.from("hello world\n"), mode: 0o600, mtime: [1_600_000_000, 5e8] },
  { name: "big.bin", file: randomBytes(9000), lists: 4 },
  { name: "empty", file: Buffer.alloc(0) },
  { name: "run.sh", file: Buffer.from("#!/bin/sh\n"), mode: 0o755 },
  ...(posix ? [{ name: "link", link: "a.txt" }] : []),
  { name: "sub", mode: 0o750, dir: [{ name: "inner.txt", file: Buffer.from("inner") }] },
];

async function restore(v: VaultAccess, o: Omit<RestoreOptions, "into"> & { into?: string }) {
  const into = o.into ?? tmp("nautilus-restore-");
  const report = await restoreSnapshot(v, { ...o, into });
  return { into, report };
}

const leftovers = (dir: string): string[] =>
  readdirSync(dir, { recursive: true })
    .map(String)
    .filter((n) => n.includes("nautilus-restore"));

describe("restore (M1-11)", () => {
  it("restores every root with contents, modes, times, chunk lists and symlinks", async () => {
    const m = await makeVault();
    const t = tree();
    const s = await m.snapshot([
      { path: "/home/me/docs", tree: t },
      { path: "/srv/data", tree: [{ name: "x", file: Buffer.from("x") }] },
    ]);
    const listed = await listSnapshots(m.v);
    expect(listed.snapshots.map((x) => x.name)).toEqual([s.name]);
    const { into, report } = await restore(m.v, { snapshot: s.name });
    expect(report.failed).toEqual([]);
    expect(report.renamed).toEqual([]);
    expect(readdirSync(into).sort()).toEqual(["data", "docs"]);
    const d = join(into, "docs");
    expect(readFileSync(join(d, "a.txt"), "utf8")).toBe("hello world\n");
    expect(readFileSync(join(d, "big.bin"))).toEqual(t[1]!.file);
    expect(readFileSync(join(d, "empty")).length).toBe(0);
    expect(readFileSync(join(d, "sub/inner.txt"), "utf8")).toBe("inner");
    expect(statSync(join(d, "a.txt")).mtimeMs).toBe(1_600_000_000_500);
    if (posix) {
      expect(statSync(join(d, "a.txt")).mode & 0o777).toBe(0o600);
      expect(statSync(join(d, "run.sh")).mode & 0o777).toBe(0o755);
      expect(statSync(join(d, "sub")).mode & 0o777).toBe(0o750);
      expect(readlinkSync(join(d, "link"))).toBe("a.txt");
    }
    expect(report).toMatchObject({ files: 6, bytes: 12 + 9000 + 10 + 5 + 1 });
    expect(leftovers(into)).toEqual([]);
  });

  it("restores one root, one folder or one file", async () => {
    const m = await makeVault();
    const s = await m.snapshot([
      { path: "/a", tree: tree() },
      { path: "/b", tree: [{ name: "only", file: Buffer.from("b") }] },
    ]);
    const one = await restore(m.v, { snapshot: s.name, root: 1 });
    expect(readdirSync(one.into)).toEqual(["b"]);
    const sub = await restore(m.v, { snapshot: s.name, root: 0, path: ["sub"] });
    expect(readFileSync(join(sub.into, "sub/inner.txt"), "utf8")).toBe("inner");
    const file = await restore(m.v, { snapshot: s.name, root: 0, path: ["sub", "inner.txt"] });
    expect(readdirSync(file.into)).toEqual(["inner.txt"]);
    const missing = await restore(m.v, { snapshot: s.name, root: 0, path: ["nope"] });
    expect(missing.report.failed[0]!.path).toBe("/a/nope");
  });

  it("fetches small files' chunks together, in coalesced ranges (spec §12)", async () => {
    const m = await makeVault();
    const files = Array.from({ length: 60 }, (_, i) => ({
      name: `f${String(i).padStart(2, "0")}`,
      file: randomBytes(300 + i),
    }));
    const s = await m.snapshot([{ path: "/p", tree: files }]);
    let ranges = 0;
    const counting = new Proxy(m.store, {
      get(target, prop) {
        if (prop === "getRange")
          return ((k, r) => {
            if (k.startsWith("packs/")) ranges++;
            return target.getRange(k, r);
          }) as ObjectStore["getRange"];
        const v = Reflect.get(target, prop) as unknown;
        return typeof v === "function" ? (v as () => unknown).bind(target) : v;
      },
    });
    const { into, report } = await restore({ ...m.v, store: counting }, { snapshot: s.name });
    expect(report.failed).toEqual([]);
    for (const f of files) expect(readFileSync(join(into, "p", f.name))).toEqual(f.file);
    // One tree page and one batch of 60 files: a handful of requests, not one per file.
    expect(ranges).toBeLessThan(6);
  });

  it("finds chunks through the pack trailers when the index is gone or out of date", async () => {
    const m = await makeVault(16 * 1024);
    const t = tree();
    const s = await m.snapshot([{ path: "/p", tree: t }]);
    for await (const o of m.store.list("index/")) await m.store.delete(o.key);
    await m.store.putIfAbsent(indexKey(randomObjectName()), Buffer.from("not an index"));
    const { into, report } = await restore(m.v, { snapshot: s.name });
    expect(report.failed).toEqual([]);
    expect(report.unreadableIndexes).toHaveLength(1);
    expect(readFileSync(join(into, "p/big.bin"))).toEqual(t[1]!.file);
  });

  it("reports a damaged file, restores the rest, and leaves no temporary files", async () => {
    const m = await makeVault();
    const s = await m.snapshot([{ path: "/p", tree: tree() }]);
    const pack = s.packs[0]!;
    const key = pack.key;
    const bytes = Buffer.from((await m.store.get(key)).body);
    const first = pack.chunks.find((c) => c.type === EnvelopeType.DataChunk)!; // a.txt's
    bytes[first.offset + 40]! ^= 1;
    await m.store.delete(key);
    await m.store.putIfAbsent(key, bytes);
    const { into, report } = await restore(m.v, { snapshot: s.name });
    expect(report.failed.map((f) => f.path)).toEqual(["/p/a.txt"]);
    expect(existsSync(join(into, "p/a.txt"))).toBe(false);
    expect(readFileSync(join(into, "p/sub/inner.txt"), "utf8")).toBe("inner");
    expect(leftovers(into)).toEqual([]);
  });

  it("renames names the target can't hold or that collide there, and says so", async () => {
    const m = await makeVault();
    const s = await m.snapshot([
      {
        path: "C:\\Users\\me\\Docs",
        tree: [
          { name: "a:b?", file: Buffer.from("1") },
          { name: "COM1.txt", file: Buffer.from("2") },
          { name: "end. ", file: Buffer.from("3") },
          { name: "Readme", file: Buffer.from("4") },
          { name: "README", file: Buffer.from("5") },
          { name: new Uint8Array([0x62, 0xff]), file: Buffer.from("6") },
        ],
      },
    ]);
    const { into, report } = await restore(m.v, { snapshot: s.name, platform: "win32" });
    expect(report.failed).toEqual([]);
    const names = readdirSync(join(into, "Docs")).sort();
    expect(names).toEqual(["README", "Readme (2)", "_COM1.txt", "a_b_", "b\ufffd", "end__"].sort());
    expect(report.renamed.map((r) => r.as).sort()).toEqual(
      ["Readme (2)", "_COM1.txt", "a_b_", "b\ufffd", "end__"].sort(),
    );
  });

  it.runIf(posix)("never writes through symlinks, existing or restored", async () => {
    const m = await makeVault();
    const outside = tmp("nautilus-outside-");
    const s = await m.snapshot([
      {
        path: "/p",
        tree: [
          { name: "A", link: outside },
          { name: "a", dir: [{ name: "x", file: Buffer.from("in") }] },
          { name: "f", file: Buffer.from("new") },
        ],
      },
    ]);
    // Case-insensitive rules: "a" can't share a folder with "A".
    const r1 = await restore(m.v, { snapshot: s.name, platform: "darwin" });
    expect(readFileSync(join(r1.into, "p/a (2)/x"), "utf8")).toBe("in");
    expect(readdirSync(outside)).toEqual([]);
    // Links already in the target: a folder link is kept aside, a file link replaced, not followed.
    const into = tmp("nautilus-restore-");
    mkdirSync(join(into, "p"));
    writeFileSync(join(outside, "precious"), "keep");
    symlinkSync(outside, join(into, "p/a"));
    symlinkSync(join(outside, "precious"), join(into, "p/f"));
    const r2 = await restore(m.v, { snapshot: s.name, into, overwrite: true });
    expect(r2.report.failed).toEqual([]);
    expect(readFileSync(join(outside, "precious"), "utf8")).toBe("keep");
    expect(readdirSync(outside)).toEqual(["precious"]);
    expect(lstatSync(join(into, "p/f")).isFile()).toBe(true);
    // Where case doesn't tell names apart, "a" was already renamed beside the link "A".
    const a = process.platform === "darwin" ? "a (2)" : "a (restored)";
    expect(readFileSync(join(into, "p", a, "x"), "utf8")).toBe("in");
  });

  it("keeps existing files unless told to overwrite, and never overwrites its own", async () => {
    const m = await makeVault();
    const s = await m.snapshot([
      {
        path: "/p",
        tree: [
          { name: "a", file: Buffer.from("AAA") },
          { name: "a (restored)", file: Buffer.from("BBB") },
          { name: "k", file: Buffer.from("restored k") },
        ],
      },
    ]);
    const into = tmp("nautilus-restore-");
    mkdirSync(join(into, "p/a"), { recursive: true });
    writeFileSync(join(into, "p/k"), "mine");
    const kept = await restore(m.v, { snapshot: s.name, into });
    expect(readFileSync(join(into, "p/k"), "utf8")).toBe("mine");
    expect(readFileSync(join(into, "p/k (restored)"), "utf8")).toBe("restored k");
    expect(kept.report.renamed.some((r) => r.why === "kept the existing file")).toBe(true);
    const into2 = tmp("nautilus-restore-");
    mkdirSync(join(into2, "p/a"), { recursive: true });
    await restore(m.v, { snapshot: s.name, into: into2, overwrite: true });
    const contents = readdirSync(join(into2, "p"))
      .filter((n) => n !== "a" && n !== "k")
      .map((n) => readFileSync(join(into2, "p", n), "utf8"))
      .sort();
    expect(contents).toEqual(["AAA", "BBB"]);
  });

  it("stops at maxEntries rather than walking a tree that shares pages without end", async () => {
    const m = await makeVault();
    // Each level holds two entries pointing at the same page below: 2^20 paths from 20 pages.
    let pages = [await m.page([{ name: "leaf", file: Buffer.from("x") }])];
    for (let i = 0; i < 20; i++)
      pages = [
        await m.page([
          { name: "l", pages },
          { name: "r", pages },
        ]),
      ];
    const s = await m.snapshot([{ path: "/p", tree: [{ name: "top", pages }] }]);
    const into = tmp("nautilus-restore-");
    const err = (await restore(m.v, { snapshot: s.name, into, maxEntries: 500 }).catch(
      (e: unknown) => e,
    )) as RestoreLimitError;
    expect(err).toBeInstanceOf(RestoreLimitError);
    // What was done before it stopped is still reported.
    expect(err.report!.files).toBeGreaterThan(100);
    expect(leftovers(into)).toEqual([]);
  }, 30_000);

  it("writes a large file a window at a time, and stops early on chunk lists that repeat", async () => {
    const m = await makeVault();
    const large = randomBytes(3000 * 7);
    const s = await m.snapshot([
      {
        path: "/p",
        tree: [
          { name: "large", file: large, chunk: 7, lists: 500 },
          // 20 000 times the same list: far more chunks than its 70 bytes.
          { name: "loop", file: randomBytes(70), chunk: 7, lists: 10, repeatLists: 20_000 },
        ],
      },
    ]);
    const { into, report } = await restore(m.v, { snapshot: s.name });
    expect(readFileSync(join(into, "p/large"))).toEqual(large);
    expect(report.failed).toEqual([{ path: "/p/loop", error: "the file is longer than its size" }]);
    expect(leftovers(into)).toEqual([]);
  }, 30_000);

  it.runIf(posix)("sets a folder's mode and time after its contents, symlinks too", async () => {
    const m = await makeVault();
    const s = await m.snapshot([
      {
        path: "/p",
        tree: [
          {
            name: "ro",
            mode: 0o555,
            mtime: [1_500_000_000, 0],
            dir: [
              { name: "f", file: Buffer.from("f") },
              { name: "l", link: "f" },
              { name: "sub", mtime: [1_400_000_000, 0], dir: [{ name: "l2", link: "../f" }] },
            ],
          },
        ],
      },
    ]);
    const { into, report } = await restore(m.v, { snapshot: s.name });
    expect(report.failed).toEqual([]);
    expect(readlinkSync(join(into, "p/ro/l"))).toBe("f");
    expect(readlinkSync(join(into, "p/ro/sub/l2"))).toBe("../f");
    expect(statSync(join(into, "p/ro")).mode & 0o777).toBe(0o555);
    expect(statSync(join(into, "p/ro")).mtimeMs).toBe(1_500_000_000_000);
    expect(statSync(join(into, "p/ro/sub")).mtimeMs).toBe(1_400_000_000_000);
  });

  it("stops before writing anything if the store fails reading the index, and can retry", async () => {
    const m = await makeVault();
    const s = await m.snapshot([{ path: "/p", tree: tree() }]);
    let fail = true;
    const flaky = new Proxy(m.store, {
      get(target, prop) {
        if (prop === "list")
          return ((prefix: string) => {
            if (prefix === "index/" && fail) {
              fail = false;
              throw new Error("503 slow down");
            }
            return target.list(prefix);
          }) as ObjectStore["list"];
        const v = Reflect.get(target, prop) as unknown;
        return typeof v === "function" ? (v as () => unknown).bind(target) : v;
      },
    });
    const into = join(tmp("nautilus-restore-"), "out");
    await expect(restore({ ...m.v, store: flaky }, { snapshot: s.name, into })).rejects.toThrow(
      "503 slow down",
    );
    expect(existsSync(into)).toBe(false);
    const again = await restore({ ...m.v, store: flaky }, { snapshot: s.name, into });
    expect(again.report.failed).toEqual([]);
  });

  it("can be cancelled, leaving no temporary files", async () => {
    const m = await makeVault();
    const s = await m.snapshot([{ path: "/p", tree: tree() }]);
    const ac = new AbortController();
    const into = tmp("nautilus-restore-");
    await expect(
      restoreSnapshot(m.v, {
        snapshot: s.name,
        into,
        signal: ac.signal,
        onProgress: () => ac.abort(),
      }),
    ).rejects.toThrow();
    expect(leftovers(into)).toEqual([]);
  });

  it("names roots that have no usable last component", async () => {
    const m = await makeVault();
    const leaf = [{ name: "f", file: Buffer.from("x") }];
    const s = await m.snapshot([
      { path: "/home/..", tree: leaf },
      { path: "/", tree: leaf },
      { path: "/x/docs", tree: leaf },
      { path: "/y/docs", tree: leaf },
    ]);
    const { into, report } = await restore(m.v, { snapshot: s.name });
    expect(readdirSync(into).sort()).toEqual(["docs", "docs (2)", "root-0", "root-1"]);
    expect(report.renamed).toEqual([
      { path: "/y/docs", as: "docs (2)", why: "is the same name as another entry on this system" },
    ]);
  });
});
