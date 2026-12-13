import { execFileSync } from "node:child_process";
import {
  appendFileSync,
  chmodSync,
  mkdirSync,
  mkdtempSync,
  renameSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { setTimeout as delay } from "node:timers/promises";
import {
  compileExclude,
  randomBytes,
  Scanner,
  StateDb,
  type ScannedDir,
  type ScannedEntry,
  type ScanOptions,
} from "../src/index.js";

const posix = process.platform !== "win32";
const root = process.getuid?.() === 0;

function setup() {
  const base = mkdtempSync(join(tmpdir(), "nautilus-scan-"));
  const dir = join(base, "root");
  mkdirSync(dir);
  const { db } = StateDb.open(join(base, "state.db"), { vaultId: randomBytes(16) });
  const r = db.addRoot(Buffer.from(dir));
  return { base, dir, db, r };
}

async function scan(o: Omit<ScanOptions, "excludedPaths"> & { excludedPaths?: string[] }) {
  const s = new Scanner({ defaultExcludes: true, excludedPaths: [], ...o });
  const dirs: ScannedDir[] = [];
  for await (const d of s.dirs()) dirs.push(d);
  const all = new Map<string, ScannedEntry>();
  for (const d of dirs) for (const c of d.children) all.set(c.path.toString("latin1"), c);
  return { s, dirs, all };
}

/** Records a scan in the state database as a backup run would, with made-up chunk IDs. */
function record(db: StateDb, rootId: number, dirs: ScannedDir[]) {
  db.transaction(() => {
    for (const d of dirs) {
      for (const f of d.removed) db.deleteSubtree(rootId, f.path);
      for (const c of d.children) {
        if (c.status === "reused" || c.status === "unreadable") continue;
        db.putFile({
          rootId,
          path: c.path,
          fileId: c.fileId,
          kind: c.kind,
          size: c.size,
          mode: c.mode,
          mtimeNs: c.mtimeNs,
          ctimeNs: c.ctimeNs,
          inode: c.inode,
          chunks: c.kind === "file" && !c.racy ? (c.chunks ?? [randomBytes(32)]) : null,
          tree: c.kind === "dir" ? [randomBytes(32)] : null,
        });
      }
    }
  });
}

const names = (d: ScannedDir) => d.children.map((c) => c.nameBytes.toString("latin1"));

describe("scanner", () => {
  it.runIf(posix)(
    "walks a tree bottom-up, sorted, recording symlinks without following them",
    async () => {
      const { dir, db, r } = setup();
      mkdirSync(join(dir, "b/c"), { recursive: true });
      writeFileSync(join(dir, "b/c/deep.txt"), "deep");
      writeFileSync(join(dir, "a.txt"), "hello");
      writeFileSync(join(dir, "Z.txt"), "upper");
      symlinkSync("b", join(dir, "link-to-dir"));
      symlinkSync("/nowhere/at/all", join(dir, "dangling"));
      const { dirs, all, s } = await scan({ state: db, root: r });
      // Post-order: b/c, then b, then the root.
      expect(dirs.map((d) => d.path.toString())).toEqual(["b/c", "b", ""]);
      expect(names(dirs[2]!)).toEqual(["Z.txt", "a.txt", "b", "dangling", "link-to-dir"]);
      expect(dirs[1]!.entry!.kind).toBe("dir");
      const link = all.get("link-to-dir")!;
      expect(link).toMatchObject({ kind: "symlink", target: "b", status: "new" });
      expect(all.get("dangling")!.target).toBe("/nowhere/at/all");
      // The link wasn't followed: nothing under it.
      expect([...all.keys()].some((k) => k.startsWith("link-to-dir/"))).toBe(false);
      const a = all.get("a.txt")!;
      expect(a).toMatchObject({ kind: "file", size: 5, status: "new", chunks: null });
      expect(a.fileId).toHaveLength(16);
      expect(a.mtime[1]).toBeGreaterThanOrEqual(0);
      if (posix) expect(a.mode).toBe(0o666 & ~process.umask());
      expect(s.stats).toMatchObject({ files: 3, dirs: 2, symlinks: 2 });
    },
  );

  it("keeps stored chunk lists for unchanged files and notices every kind of change", async () => {
    const { dir, db, r } = setup();
    mkdirSync(join(dir, "d"));
    for (const n of ["same", "grown", "touched", "gone", "d/inner"])
      writeFileSync(join(dir, n), "0123456789");
    const first = await scan({ state: db, root: r });
    record(db, r.id, first.dirs);

    appendFileSync(join(dir, "grown"), "more");
    utimesSync(join(dir, "touched"), new Date(2001, 1, 1), new Date(2001, 1, 1)); // same size
    rmSync(join(dir, "gone"));
    writeFileSync(join(dir, "fresh"), "new");
    const second = await scan({ state: db, root: r });
    const st = (n: string) => second.all.get(n)!.status;
    expect(st("same")).toBe("unchanged");
    expect(st("d/inner")).toBe("unchanged");
    expect(st("grown")).toBe("changed");
    expect(st("touched")).toBe("changed");
    expect(st("fresh")).toBe("new");
    const same = second.all.get("same")!;
    expect(same.chunks).toEqual(db.getFile(r.id, Buffer.from("same"))!.chunks);
    // The same path keeps its ID; a new path gets a new one.
    for (const n of ["same", "grown", "touched", "d", "d/inner"])
      expect(Buffer.from(second.all.get(n)!.fileId)).toEqual(Buffer.from(first.all.get(n)!.fileId));
    const rootDir = second.dirs.at(-1)!;
    expect(rootDir.removed.map((f) => Buffer.from(f.path).toString())).toEqual(["gone"]);
    expect(second.s.stats.unchanged).toBe(2);
  });

  it("applies default, user and path excludes", async () => {
    const { base, dir, db, r } = setup();
    for (const d of ["node_modules/x", "src/node_modules", "build/out", "build/keep", "cache"])
      mkdirSync(join(dir, d), { recursive: true });
    for (const f of ["a.tmp", "src/b.tmp", "src/c.ts", "build/out/o", "build/keep/k", ".DS_Store"])
      writeFileSync(join(dir, f), "x");
    writeFileSync(join(dir, "logs"), "a file, not the logs/ folder pattern");
    db.setExcludes(null, ["*.tmp"]);
    db.setExcludes(r.id, ["/build/out", "logs/"]);
    const { all, s } = await scan({
      state: db,
      root: r,
      excludedPaths: [join(base, "root", "cache")],
    });
    expect([...all.keys()].sort()).toEqual(
      ["build", "build/keep", "build/keep/k", "logs", "src", "src/c.ts"].sort(),
    );
    expect(s.stats.excluded).toBe(7);
    // Without the defaults, node_modules is kept.
    const raw = await scan({ state: db, root: r, defaultExcludes: false, excludes: [] });
    expect(raw.all.has("node_modules/x")).toBe(true);
    // A newly excluded path is reported as removed, so its state goes.
    record(db, r.id, raw.dirs);
    const again = await scan({ state: db, root: r, excludedPaths: [join(base, "root", "cache")] });
    expect(
      again.dirs
        .at(-1)!
        .removed.map((f) => Buffer.from(f.path).toString())
        .sort(),
    ).toEqual([".DS_Store", "a.tmp", "cache", "node_modules"]);
  });

  it.runIf(posix)("skips sockets, FIFOs and devices and reports them", async () => {
    const { dir, db, r } = setup();
    writeFileSync(join(dir, "plain"), "x");
    execFileSync("mkfifo", [join(dir, "fifo")]);
    const server = createServer();
    await new Promise<void>((res) => server.listen(join(dir, "sock"), res));
    try {
      const { all, s } = await scan({ state: db, root: r });
      expect([...all.keys()]).toEqual(["plain"]);
      expect(s.issues.map((i) => [i.path.toString(), i.reason]).sort()).toEqual([
        ["fifo", "fifo"],
        ["sock", "socket"],
      ]);
    } finally {
      server.close();
    }
  });

  it.runIf(process.platform === "linux")("keeps names that aren't UTF-8 as bytes", async () => {
    const { dir, db, r } = setup();
    const bad = Buffer.from([0x66, 0xff, 0xfe, 0x2e, 0x74]); // "f\xff\xfe.t"
    writeFileSync(Buffer.concat([Buffer.from(dir + "/"), bad]), "x");
    writeFileSync(join(dir, "é.txt"), "x");
    const { all, dirs } = await scan({ state: db, root: r });
    const e = all.get(bad.toString("latin1"))!;
    expect(e.name).toBeInstanceOf(Uint8Array);
    expect(Buffer.from(e.name as Uint8Array)).toEqual(bad);
    expect(all.get(Buffer.from("é.txt").toString("latin1"))!.name).toBe("é.txt");
    // Sorted by bytes: "f\xff…" (0x66) before "é" (0xc3).
    expect(dirs[0]!.children[0]!.nameBytes).toEqual(bad);
  });

  it.runIf(posix && !root)("reports what it may not read and carries on", async () => {
    const { dir, db, r } = setup();
    mkdirSync(join(dir, "locked"));
    writeFileSync(join(dir, "locked/secret"), "x");
    writeFileSync(join(dir, "ok"), "x");
    writeFileSync(join(dir, "noread"), "x");
    const first = await scan({ state: db, root: r });
    record(db, r.id, first.dirs);
    chmodSync(join(dir, "locked"), 0o000);
    chmodSync(join(dir, "noread"), 0o000);
    try {
      const { all, s, dirs } = await scan({ state: db, root: r });
      expect(all.get("locked")!.status).toBe("unreadable");
      expect(all.get("ok")!.status).toBe("unchanged");
      expect(s.issues.map((i) => [i.path.toString(), i.reason])).toEqual([
        ["locked", "permission"],
      ]);
      // An unreadable folder is not a deleted one.
      expect(dirs.at(-1)!.removed).toEqual([]);
      const noread = all.get("noread")!;
      noread.status = "changed";
      expect(await s.readStable(noread, async () => 1)).toEqual({ ok: false });
      expect(noread.status).toBe("unreadable");
      expect(s.issues.at(-1)!.reason).toBe("permission");
    } finally {
      chmodSync(join(dir, "locked"), 0o755);
      chmodSync(join(dir, "noread"), 0o644);
    }
  });

  it("re-reads a file that changes while being read, then gives up", async () => {
    const { dir, db, r } = setup();
    writeFileSync(join(dir, "f"), "first");
    const { all, s } = await scan({ state: db, root: r });
    const f = all.get("f")!;
    let calls = 0;
    const read = async (data: AsyncIterable<Buffer>, changeUntil: number) => {
      const parts: Buffer[] = [];
      for await (const b of data) parts.push(b);
      if (++calls <= changeUntil) appendFileSync(join(dir, "f"), "!");
      return Buffer.concat(parts).toString();
    };
    const got = await s.readStable(f, (d) => read(d, 2));
    expect(got).toEqual({ ok: true, value: "first!!" });
    expect(calls).toBe(3);
    expect(f.size).toBe(7);

    calls = 0;
    expect(await s.readStable(f, (d) => read(d, 99))).toEqual({ ok: false });
    expect(calls).toBe(4); // the first read and 3 re-reads
    expect(f.status).toBe("unreadable");
    expect(s.issues.at(-1)).toMatchObject({ reason: "changed-while-reading" });
  });

  it.runIf(posix)("never reads through a symlink swapped in after the scan", async () => {
    const { dir, db, r } = setup();
    writeFileSync(join(dir, "f"), "x");
    writeFileSync(join(dir, "elsewhere"), "secret");
    const { all, s } = await scan({ state: db, root: r });
    rmSync(join(dir, "f"));
    symlinkSync(join(dir, "elsewhere"), join(dir, "f"));
    let read = false;
    expect(
      await s.readStable(all.get("f")!, async () => {
        read = true;
      }),
    ).toEqual({ ok: false });
    expect(read).toBe(false);
  });

  it.runIf(posix && !root)("keeps what it can't stat at its previous version", async () => {
    const { dir, db, r } = setup();
    mkdirSync(join(dir, "d"));
    writeFileSync(join(dir, "d/f"), "x");
    record(db, r.id, (await scan({ state: db, root: r })).dirs);
    chmodSync(join(dir, "d"), 0o444); // listable, but its entries can't be stat'ed
    try {
      const { all, dirs, s } = await scan({ state: db, root: r });
      const f = all.get("d/f")!;
      expect(f.status).toBe("unreadable");
      expect(f.chunks).toEqual(db.getFile(r.id, Buffer.from("d/f"))!.chunks);
      expect(dirs.find((d) => d.path.toString() === "d")!.removed).toEqual([]);
      expect(s.issues[0]).toMatchObject({ reason: "permission" });
    } finally {
      chmodSync(join(dir, "d"), 0o755);
    }
  });

  it("forgets everything under a folder that goes, so nothing comes back as unchanged", async () => {
    const { base, dir, db, r } = setup();
    mkdirSync(join(dir, "d/e"), { recursive: true });
    writeFileSync(join(dir, "d/e/f"), "x");
    record(db, r.id, (await scan({ state: db, root: r })).dirs);
    renameSync(join(dir, "d"), join(base, "away"));
    record(db, r.id, (await scan({ state: db, root: r })).dirs);
    expect(db.getFile(r.id, Buffer.from("d/e/f"))).toBeNull();
    renameSync(join(base, "away"), join(dir, "d"));
    const back = await scan({ state: db, root: r });
    expect(back.all.get("d/e/f")!.status).toBe("new");
  });

  it("reports a folder replaced by a file as removed, with its contents", async () => {
    const { dir, db, r } = setup();
    mkdirSync(join(dir, "x"));
    writeFileSync(join(dir, "x/inner"), "x");
    record(db, r.id, (await scan({ state: db, root: r })).dirs);
    rmSync(join(dir, "x"), { recursive: true });
    writeFileSync(join(dir, "x"), "now a file");
    const { all, dirs } = await scan({ state: db, root: r });
    expect(all.get("x")).toMatchObject({ kind: "file", status: "changed" });
    expect(dirs.at(-1)!.removed.map((f) => Buffer.from(f.path).toString())).toEqual(["x"]);
    record(db, r.id, dirs);
    expect(db.getFile(r.id, Buffer.from("x/inner"))).toBeNull();
    expect(db.getFile(r.id, Buffer.from("x"))!.kind).toBe("file");
  });

  it("never calls a walked folder unchanged: only reused means reuse", async () => {
    const { dir, db, r } = setup();
    mkdirSync(join(dir, "d"));
    writeFileSync(join(dir, "d/f"), "x");
    record(db, r.id, (await scan({ state: db, root: r })).dirs);
    writeFileSync(join(dir, "d/f"), "y"); // same size; the folder's times don't change
    const { all } = await scan({ state: db, root: r });
    expect(all.get("d")!.status).toBe("changed");
  });

  it.runIf(posix)("doesn't block on a FIFO swapped in after the scan", async () => {
    const { dir, db, r } = setup();
    writeFileSync(join(dir, "f"), "x");
    const { all, s } = await scan({ state: db, root: r });
    rmSync(join(dir, "f"));
    execFileSync("mkfifo", [join(dir, "f")]);
    const got = await Promise.race([
      s.readStable(all.get("f")!, async () => "read"),
      delay(2000).then(() => "hung"),
    ]);
    expect(got).toEqual({ ok: false });
  });

  it("flags a file modified too recently to trust its times next time", async () => {
    const { dir, db, r } = setup();
    writeFileSync(join(dir, "f"), "x");
    const old = new Date(2020, 0, 1);
    utimesSync(join(dir, "f"), old, old);
    let now = BigInt(Date.now()) * 1_000_000n;
    const { all, s } = await scan({ state: db, root: r, nowNs: () => now });
    const f = all.get("f")!;
    await s.readStable(f, async () => 0);
    // ctime is the time of the utimes call, just now.
    expect(f.racy).toBe(true);
    now += 10_000_000_000n;
    await s.readStable(f, async () => 0);
    expect(f.racy).toBe(false);
    // A racy file is recorded without chunks, so the next scan reads it again.
    f.racy = true;
    record(
      db,
      r.id,
      (await scan({ state: db, root: r, nowNs: () => now })).dirs.map((d) => ({
        ...d,
        children: d.children.map((c) => ({ ...c, racy: true })),
      })),
    );
    expect((await scan({ state: db, root: r })).all.get("f")!.status).toBe("changed");
  });

  it("copes with a changed path that no longer exists", async () => {
    const { dir, db, r } = setup();
    mkdirSync(join(dir, "gone"));
    mkdirSync(join(dir, "kept"));
    record(db, r.id, (await scan({ state: db, root: r })).dirs);
    rmSync(join(dir, "gone"), { recursive: true });
    const { all, dirs } = await scan({ state: db, root: r, changed: [Buffer.from("gone/x")] });
    expect(all.get("kept")!.status).toBe("reused");
    expect(dirs.at(-1)!.removed.map((f) => Buffer.from(f.path).toString())).toEqual(["gone"]);
  });

  it("walks only the changed subtrees when told which", async () => {
    const { dir, db, r } = setup();
    for (const d of ["a/b", "a/c", "z"]) mkdirSync(join(dir, d), { recursive: true });
    for (const f of ["a/b/1", "a/c/2", "z/3", "top"]) writeFileSync(join(dir, f), "x");
    record(db, r.id, (await scan({ state: db, root: r })).dirs);
    mkdirSync(join(dir, "new"));
    writeFileSync(join(dir, "a/b/4"), "x");
    const { all, dirs } = await scan({ state: db, root: r, changed: [Buffer.from("a/b")] });
    expect(dirs.map((d) => d.path.toString())).toEqual(["a/b", "a", "new", ""]);
    expect(all.get("a/c")!.status).toBe("reused");
    expect(all.get("z")!.status).toBe("reused");
    expect(all.get("a/b/4")!.status).toBe("new");
    expect(all.has("z/3")).toBe(false);
    // A folder the state doesn't know is walked anyway.
    expect(all.get("new")!.status).toBe("new");
    // An empty changed path means everything.
    const full = await scan({ state: db, root: r, changed: [Buffer.alloc(0)] });
    expect(full.all.has("z/3")).toBe(true);
  });

  it("refuses a root it can't see rather than report everything deleted", async () => {
    const { base, db } = setup();
    const gone = db.addRoot(Buffer.from(join(base, "missing")));
    await expect(scan({ state: db, root: gone })).rejects.toThrow();
    writeFileSync(join(base, "file-root"), "x");
    const file = db.addRoot(Buffer.from(join(base, "file-root")));
    await expect(scan({ state: db, root: file })).rejects.toThrow(/isn't a folder/);
  });
});

describe("exclude patterns", () => {
  const m = (p: string, rel: string, isDir = false) =>
    compileExclude(p)!.test(rel, rel.split("/").at(-1)!, isDir);
  it("matches names anywhere and paths from the root", () => {
    expect(m("*.tmp", "a/b/x.tmp")).toBe(true);
    expect(m("*.tmp", "a/b/x.tmpl")).toBe(false);
    expect(m("build/out", "build/out")).toBe(true);
    expect(m("build/out", "src/build/out")).toBe(false);
    expect(m("/build", "build")).toBe(true);
    expect(m("**/gen", "a/b/gen")).toBe(true);
    expect(m("**/gen", "gen")).toBe(true);
    expect(m("a/**", "a/x/y")).toBe(true);
    expect(m("a/**/z", "a/z")).toBe(true);
    expect(m("a/**/z", "a/q/r/z")).toBe(true);
    expect(m("file?.[ch]", "file1.c")).toBe(true);
    expect(m("file?.[!ch]", "file1.c")).toBe(false);
    expect(m("cache/", "cache", false)).toBe(false);
    expect(m("cache/", "cache", true)).toBe(true);
    expect(m("a.b", "axb")).toBe(false); // dots are literal
    expect(m("(x)+", "(x)+")).toBe(true);
  });
  it("never throws on odd syntax, and ignores case where the OS does", () => {
    expect(m("a]b", "a]b")).toBe(true);
    expect(m("[z-a]", "[z-a]")).toBe(true); // invalid range: matched literally
    expect(m("[z-a]", "q")).toBe(false);
    expect(m("x-y", "x-y")).toBe(true);
    expect(m("a/b-c", "a/b-c")).toBe(true);
    const ci = compileExclude("$RECYCLE.BIN/", { ignoreCase: true })!;
    expect(ci.test("$Recycle.Bin", "$Recycle.Bin", true)).toBe(true);
    expect(compileExclude("$RECYCLE.BIN/")!.test("$Recycle.Bin", "$Recycle.Bin", true)).toBe(false);
  });
  it("ignores blanks and comments", () => {
    expect(compileExclude("")).toBeUndefined();
    expect(compileExclude("  # note")).toBeUndefined();
    expect(compileExclude("/")).toBeUndefined();
  });
});

describe("state children", () => {
  it("lists only the direct children of a folder", () => {
    const { db, r } = setup();
    const put = (p: string) =>
      db.putFile({
        rootId: r.id,
        path: Buffer.from(p),
        fileId: randomBytes(16),
        kind: "file",
        size: 0,
        mode: 0,
        mtimeNs: 0n,
        ctimeNs: 0n,
        inode: "1",
        chunks: null,
      });
    for (const p of ["a", "a/b", "a/b/c", "a-x", "a/d", "a0", "b", "c/deep/only", "a.z"]) put(p);
    const kids = (d: string) =>
      db.children(r.id, Buffer.from(d)).map((f) => Buffer.from(f.path).toString());
    // "c" has no row of its own: its subtree is skipped, not listed.
    expect(kids("")).toEqual(["a", "a-x", "a.z", "a0", "b"]);
    expect(kids("a")).toEqual(["a/b", "a/d"]);
    expect(kids("a/b")).toEqual(["a/b/c"]);
    expect(kids("b")).toEqual([]);
    expect(kids("c")).toEqual([]);
    expect(kids("c/deep")).toEqual(["c/deep/only"]);
    db.deleteSubtree(r.id, Buffer.from("a"));
    expect(kids("")).toEqual(["a-x", "a.z", "a0", "b"]);
    expect(db.getFile(r.id, Buffer.from("a/b/c"))).toBeNull();
  });
});
