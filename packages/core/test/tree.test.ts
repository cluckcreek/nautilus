import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  chunkId,
  EnvelopeType,
  fileChunkIds,
  parseTreePage,
  randomBytes,
  readDirectory,
  Scanner,
  SecretKey,
  StateDb,
  TreeBuilder,
  TreeReuseError,
  type FileContent,
  type ScannedDir,
  type ScannedEntry,
  type TreeBuilderOptions,
  type TreeEntry,
} from "../src/index.js";

const posix = process.platform !== "win32";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const latin1 = (b: Uint8Array) => Buffer.from(b).toString("latin1");

/** A content-addressed chunk store, as a vault is, counting what each build adds. */
function chunkStore() {
  const key = SecretKey.random();
  const chunks = new Map<string, { type: number; payload: Buffer }>();
  const stats = { puts: 0, added: 0, pagesPut: [] as string[] };
  const put = (type: number, payload: Uint8Array) => {
    const id = chunkId(key, type, payload);
    stats.puts++;
    if (type === EnvelopeType.TreePage) stats.pagesPut.push(hex(id));
    if (!chunks.has(hex(id))) {
      stats.added++;
      chunks.set(hex(id), { type, payload: Buffer.from(payload) });
    }
    return id;
  };
  const load = (id: Uint8Array, type: number) => {
    const c = chunks.get(hex(id));
    if (!c || c.type !== type) throw new Error(`no chunk ${hex(id)} of type ${type}`);
    return c.payload;
  };
  const reset = () => {
    stats.puts = 0;
    stats.added = 0;
    stats.pagesPut = [];
  };
  return { chunks, stats, put, load, reset };
}

type Store = ReturnType<typeof chunkStore>;

/** What a tree holds, read back: file contents, link targets, and folders, by name. */
type Read = { [name: string]: string | { link: string } | Read };

async function readBack(store: Store, tree: Uint8Array[], ancestors?: ReadonlySet<string>) {
  const out: Read = {};
  const dir = await readDirectory(tree, store.load, ancestors);
  for (const [i, e] of dir.entries.entries()) {
    const name = typeof e.name === "string" ? e.name : latin1(e.name);
    if (e.kind === "dir") out[name] = await readBack(store, e.tree!, dir.ancestorsFor(i));
    else if (e.kind === "symlink") out[name] = { link: String(e.target) };
    else {
      const ids = await fileChunkIds(e, store.load);
      const data = Buffer.concat(ids.map((id) => store.load(id, EnvelopeType.DataChunk)));
      expect(data.length).toBe(e.size);
      out[name] = data.toString("latin1");
    }
  }
  return out;
}

/** The same description, read from disk. */
function readDisk(path: string): Read {
  const out: Read = {};
  for (const d of readdirSync(path, { withFileTypes: true })) {
    const p = join(path, d.name);
    if (d.isSymbolicLink()) out[d.name] = { link: readlinkSync(p) };
    else if (d.isDirectory()) out[d.name] = readDisk(p);
    else out[d.name] = readFileSync(p).toString("latin1");
  }
  return out;
}

/** A backup folder, its state database, and a run that scans, builds and records the state. */
function setup() {
  const base = mkdtempSync(join(tmpdir(), "nautilus-tree-"));
  const dir = join(base, "root");
  mkdirSync(dir);
  const { db } = StateDb.open(join(base, "state.db"), { vaultId: randomBytes(16) });
  const r = db.addRoot(Buffer.from(dir));
  const store = chunkStore();

  const run = async (
    o: {
      changed?: Uint8Array[];
      record?: boolean;
      content?: (c: ScannedEntry) => FileContent | null;
    } & Omit<Partial<TreeBuilderOptions>, "content"> = {},
  ) => {
    const scanner = new Scanner({
      state: db,
      root: r,
      excludedPaths: [],
      ...(o.changed ? { changed: o.changed } : {}),
    });
    const contents = new Map<string, FileContent>();
    const trees = new Map<string, Uint8Array[]>();
    const dirs: ScannedDir[] = [];
    const builder = new TreeBuilder({
      put: async (type, payload) => store.put(type, payload),
      content: async (c) => {
        const got = o.content
          ? o.content(c)
          : // Fixed 5-byte chunks: the builder doesn't care how files are cut.
            (() => {
              const data = readFileSync(scanner.absolute(c.path));
              const chunks: Uint8Array[] = [];
              for (let i = 0; i < data.length; i += 5)
                chunks.push(store.put(EnvelopeType.DataChunk, data.subarray(i, i + 5)));
              return { chunks, size: data.length };
            })();
        if (got) contents.set(latin1(c.path), got);
        return got;
      },
      onDir: (d, tree) => {
        dirs.push(d);
        if (d.entry) trees.set(latin1(d.path), tree);
      },
      ...(o.testChunkLists ? { testChunkLists: o.testChunkLists } : {}),
      ...(o.testPageBytes ? { testPageBytes: o.testPageBytes } : {}),
    });
    const built = await builder.build(scanner.dirs());
    if (o.record !== false)
      // What the backup engine does once the snapshot commits.
      db.transaction(() => {
        for (const d of dirs) {
          for (const f of d.removed) db.deleteSubtree(r.id, f.path);
          for (const c of d.children) {
            if (c.status === "reused" || c.status === "unreadable") continue;
            const k = latin1(c.path);
            db.putFile({
              rootId: r.id,
              path: c.path,
              fileId: c.fileId,
              kind: c.kind,
              size: contents.get(k)?.size ?? c.size,
              mode: c.mode,
              mtimeNs: c.mtimeNs,
              ctimeNs: c.ctimeNs,
              inode: c.inode,
              chunks: c.kind === "file" ? (contents.get(k)?.chunks ?? c.chunks) : null,
              tree: c.kind === "dir" ? (trees.get(k) ?? null) : null,
            });
          }
        }
      });
    return built;
  };
  return { dir, db, r, store, run };
}

function sample(dir: string) {
  mkdirSync(join(dir, "a/deep/er"), { recursive: true });
  mkdirSync(join(dir, "b"));
  mkdirSync(join(dir, "empty"));
  writeFileSync(join(dir, "top.txt"), "hello, tree");
  writeFileSync(join(dir, "nothing"), "");
  writeFileSync(join(dir, "a/x"), "x".repeat(23));
  writeFileSync(join(dir, "a/deep/er/leaf"), "leaf");
  writeFileSync(join(dir, "b/y"), "why");
  if (posix) symlinkSync("../top.txt", join(dir, "a/link"));
}

/** A new scanned entry with nothing on disk behind it. */
function synthetic(name: string, kind: ScannedEntry["kind"]): ScannedEntry {
  return {
    name,
    nameBytes: Buffer.from(name),
    path: Buffer.from(name),
    kind,
    fileId: randomBytes(16),
    mode: 0o644,
    mtime: [1_700_000_000, 0],
    mtimeNs: 1_700_000_000_000_000_000n,
    ctimeNs: 0n,
    size: 0,
    inode: "1",
    status: "new",
    previous: null,
    chunks: null,
  };
}

describe("tree builder (M1-08)", () => {
  it("builds tree pages that read back as the folder, every reader rule holding", async () => {
    const t = setup();
    sample(t.dir);
    const built = await t.run();
    expect(await readBack(t.store, built.tree)).toEqual(readDisk(t.dir));
    expect(built).toMatchObject({ files: 5, bytes: 11 + 23 + 4 + 3, omitted: [] });
    // An empty folder is one empty page.
    const root = await readDirectory(built.tree, t.store.load);
    const empty = root.entries.find((e) => e.name === "empty")!;
    expect(empty.tree).toHaveLength(1);
    expect(parseTreePage(t.store.load(empty.tree![0]!, EnvelopeType.TreePage)).entries).toEqual([]);
  });

  it.runIf(process.platform === "linux")("keeps a name that isn't UTF-8 as bytes", async () => {
    const t = setup();
    const name = Buffer.from([0x66, 0xff]);
    writeFileSync(Buffer.concat([Buffer.from(t.dir + "/"), name]), "raw");
    const built = await t.run();
    const root = await readDirectory(built.tree, t.store.load);
    expect(root.entries[0]!.name).toEqual(new Uint8Array(name));
  });

  it("gives an unchanged folder the same page IDs, adding nothing to the vault", async () => {
    const t = setup();
    sample(t.dir);
    const first = await t.run();
    t.store.reset();
    const again = await t.run();
    expect(again.tree).toEqual(first.tree);
    expect(t.store.stats.added).toBe(0);
  });

  it("writes new pages only on the path to a change", async () => {
    const t = setup();
    sample(t.dir);
    const first = await t.run();
    const before = await readDirectory(first.tree, t.store.load);
    t.store.reset();
    writeFileSync(join(t.dir, "a/deep/er/leaf"), "a new leaf");
    const second = await t.run();
    expect(second.tree).not.toEqual(first.tree);
    // root, a, a/deep, a/deep/er: new pages; b and empty: the same IDs as before.
    const pages = t.store.stats.pagesPut.filter((id) => t.store.chunks.has(id));
    expect(new Set(pages).size).toBeGreaterThanOrEqual(4);
    const after = await readDirectory(second.tree, t.store.load);
    for (const name of ["b", "empty"]) {
      const was = before.entries.find((e) => e.name === name)!;
      const is = after.entries.find((e) => e.name === name)!;
      expect(is.tree).toEqual(was.tree);
    }
    expect(t.store.stats.added).toBe(4 + 2); // four pages, two 5-byte chunks of "a new leaf"
  });

  it("reuses the stored pages of a folder the scanner didn't walk", async () => {
    const t = setup();
    sample(t.dir);
    const first = await t.run();
    const root = await readDirectory(first.tree, t.store.load);
    const bTree = root.entries.find((e) => e.name === "b")!.tree!;
    t.store.reset();
    const again = await t.run({ changed: [Buffer.from("a")] });
    expect(again.tree).toEqual(first.tree);
    // b's page was neither encoded nor put again.
    expect(t.store.stats.pagesPut).not.toContain(hex(bTree[0]!));
    expect(t.store.stats.added).toBe(0);
  });

  it("walks a folder whose pages aren't stored, and never reuses one without them", async () => {
    const t = setup();
    sample(t.dir);
    const first = await t.run();
    // As after a database from before folders kept their pages: the folder is walked instead.
    const b = t.db.getFile(t.r.id, Buffer.from("b"))!;
    t.db.putFile({ ...b, tree: null });
    expect((await t.run({ changed: [Buffer.from("a")] })).tree).toEqual(first.tree);
    // Handed a reused folder without pages anyway, the builder refuses rather than guess.
    const entry = {
      ...synthetic("b", "dir"),
      status: "reused" as const,
      previous: { ...b, tree: null },
    };
    const builder = new TreeBuilder({
      put: async (ty, p) => t.store.put(ty, p),
      content: async () => null,
    });
    const err = await builder
      .build(
        (async function* () {
          yield { path: Buffer.alloc(0), entry: null, children: [entry], removed: [] };
        })(),
      )
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(TreeReuseError);
    expect((err as TreeReuseError).path.toString()).toBe("b");
  });

  it("uses chunk lists from 4097 chunks on, 65,536 IDs to a list, by default", async () => {
    const store = chunkStore();
    const ids = (n: number) => Array.from({ length: n }, (_, i) => Buffer.alloc(32, i % 251));
    const sizes = new Map([
      ["at", 4096],
      ["over", 4097],
      ["huge", 65_536 + 1],
    ]);
    const builder = new TreeBuilder({
      put: async (ty, p) => store.put(ty, p),
      content: async (c) => ({ chunks: ids(sizes.get(c.name as string)!), size: 1 }),
    });
    const built = await builder.build(
      (async function* () {
        const children = ["at", "huge", "over"].map((n) => synthetic(n, "file"));
        yield { path: Buffer.alloc(0), entry: null, children, removed: [] };
      })(),
    );
    const [at, huge, over] = (await readDirectory(built.tree, store.load)).entries;
    expect(at!.chunks).toHaveLength(4096);
    expect(over!.chunkLists).toHaveLength(1);
    expect(huge!.chunkLists).toHaveLength(2);
    expect(await fileChunkIds(huge!, store.load)).toHaveLength(65_537);
  });

  it("stores the chunk IDs of a file of many chunks in chunk lists (spec §9.1)", async () => {
    const t = setup();
    const data = randomBytes(7 * 5 + 2); // 8 chunks
    writeFileSync(join(t.dir, "big"), data);
    writeFileSync(join(t.dir, "small"), "12345678"); // 2 chunks
    const built = await t.run({ testChunkLists: { threshold: 3, size: 3 } });
    const root = await readDirectory(built.tree, t.store.load);
    const [big, small] = root.entries;
    expect(big!.chunks).toBeUndefined();
    expect(big!.chunkLists).toHaveLength(3);
    expect(small!.chunks).toHaveLength(2);
    expect(await readBack(t.store, built.tree)).toEqual(readDisk(t.dir));
  });

  it("starts a new page before one would pass the payload limit", async () => {
    const t = setup();
    for (let i = 0; i < 120; i++) writeFileSync(join(t.dir, `file-${i}`), `${i}`);
    const built = await t.run({ testPageBytes: 2048 });
    expect(built.tree.length).toBeGreaterThan(3);
    for (const id of built.tree)
      expect(t.store.load(id, EnvelopeType.TreePage).length).toBeLessThanOrEqual(2048);
    expect(await readBack(t.store, built.tree)).toEqual(readDisk(t.dir));
  });

  it("keeps a file it can't read at its stored version, and leaves out a new one", async () => {
    const t = setup();
    writeFileSync(join(t.dir, "kept"), "version 1");
    await t.run();
    writeFileSync(join(t.dir, "kept"), "version 2, longer");
    writeFileSync(join(t.dir, "new"), "never stored");
    utimesSync(join(t.dir, "kept"), 2_000_000_000, 2_000_000_000);
    const built = await t.run({ content: () => null, record: false });
    expect(await readBack(t.store, built.tree)).toEqual({ kept: "version 1" });
    // With the stored version's time, not the one on disk now.
    const kept = (await readDirectory(built.tree, t.store.load)).entries[0]!;
    expect(kept.mtime[0]).toBeLessThan(2_000_000_000);
    expect(built.omitted.map((o) => o.path.toString())).toEqual(["new"]);
  });
});

/** A synthetic folder for the property test. */
interface Spec {
  name: string;
  kind: "file" | "dir" | "symlink";
  chunks: number;
  children: Spec[];
}

const specs: fc.Arbitrary<Spec[]> = fc.letrec<{ list: Spec[]; node: Spec }>((tie) => ({
  list: fc
    .array(tie("node"), { maxLength: 12 })
    .map((l) => [...new Map(l.map((s) => [s.name, s])).values()]),
  node: fc.record({
    name: fc
      .string({ unit: "grapheme", minLength: 1, maxLength: 40 })
      .filter((s) => !/[/\0]/.test(s) && s !== "." && s !== ".."),
    kind: fc.constantFrom("file" as const, "dir" as const, "symlink" as const),
    chunks: fc.nat({ max: 20 }),
    children: fc
      .oneof({ depthSize: "small", withCrossShrink: true }, fc.constant([]), tie("list"))
      .map((l): Spec[] => [...(l as Spec[])]),
  }),
})).list;

describe("tree builder properties (M1-08)", () => {
  it("build → parse gives the same entries, sorted and within the page limit", async () => {
    await fc.assert(
      fc.asyncProperty(
        specs,
        fc.integer({ min: 1024, max: 8192 }),
        fc.integer({ min: 1, max: 8 }),
        async (tree, pageBytes, threshold) => {
          const store = chunkStore();
          const want = new Map<string, TreeEntry>(); // by path, what each entry should read as
          const dirs: ScannedDir[] = [];
          // Post-order, as the scanner yields folders.
          const walk = (list: Spec[], path: Buffer): ScannedEntry[] => {
            const sorted = [...list].sort((a, b) =>
              Buffer.compare(Buffer.from(a.name), Buffer.from(b.name)),
            );
            const children = sorted.map((s) => {
              const p = path.length
                ? Buffer.concat([path, Buffer.from("/" + s.name)])
                : Buffer.from(s.name);
              const e: ScannedEntry = {
                name: s.name,
                nameBytes: Buffer.from(s.name),
                path: p,
                kind: s.kind,
                fileId: randomBytes(16),
                mode: 0o644,
                mtime: [1_700_000_000, 5],
                mtimeNs: 0n,
                ctimeNs: 0n,
                size: s.chunks,
                inode: "1",
                status: "new",
                previous: null,
                chunks: null,
                ...(s.kind === "symlink" ? { target: `../${s.name}` } : {}),
              };
              if (s.kind === "dir") {
                const kids = walk(s.children, p);
                dirs.push({ path: p, entry: e, children: kids, removed: [] });
              }
              want.set(latin1(p), {
                name: s.name,
                kind: s.kind,
                id: new Uint8Array(e.fileId),
                mode: 0o644,
                mtime: [1_700_000_000, 5],
              });
              return e;
            });
            return children;
          };
          const top = walk(tree, Buffer.alloc(0));
          dirs.push({ path: Buffer.alloc(0), entry: null, children: top, removed: [] });
          const b = new TreeBuilder({
            put: async (type, payload) => store.put(type, payload),
            content: async (c) => ({
              chunks: Array.from({ length: c.size }, (_, i) =>
                store.put(EnvelopeType.DataChunk, Buffer.from(`${latin1(c.path)}#${i}`)),
              ),
              size: c.size,
            }),
            testChunkLists: { threshold, size: threshold },
            testPageBytes: pageBytes,
          });
          const built = await b.build(
            (async function* () {
              yield* dirs;
            })(),
          );
          // Read everything back through the reader, which checks order, cycles and fields.
          let seen = 0;
          const visit = async (ids: Uint8Array[], path: string, anc?: ReadonlySet<string>) => {
            for (const id of ids)
              expect(store.load(id, EnvelopeType.TreePage).length).toBeLessThanOrEqual(pageBytes);
            const d = await readDirectory(ids, store.load, anc);
            for (const [i, e] of d.entries.entries()) {
              const p = path ? `${path}/${e.name as string}` : (e.name as string);
              const w = want.get(latin1(Buffer.from(p)))!;
              expect(e).toMatchObject(w);
              seen++;
              if (e.kind === "dir") await visit(e.tree!, p, d.ancestorsFor(i));
              if (e.kind === "file") {
                const ids = await fileChunkIds(e, store.load);
                expect(ids.length).toBe(e.size);
                expect(e.chunks === undefined).toBe(e.size! > threshold);
              }
            }
          };
          await visit(built.tree, "");
          expect(seen).toBe(want.size);
        },
      ),
      { numRuns: 60 },
    );
  });
});
