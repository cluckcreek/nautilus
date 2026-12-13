import { subscribe as parcelSubscribe } from "@parcel/watcher";
import { mkdirSync, mkdtempSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ChangeWatcher, type Subscribe, type WatchEvent } from "../src/core/watcher.js";

/** Absolute paths on this platform (C:\\home\\u\\Docs on Windows). */
const DOCS = resolve("/home/u/Docs");
const PICS = resolve("/home/u/Pics");
const DATA = resolve("/data");
const APP = resolve("/data/app");
/** A path under `base`, written with "/" here. */
const at = (base: string, rel: string) => join(base, ...rel.split("/"));

const text = (m: Map<number, Uint8Array[]>) =>
  new Map([...m].map(([k, v]) => [k, v.map((b) => Buffer.from(b).toString()).sort()]));

/** A subscribe the test drives: `emit` delivers events (or an error) to a folder's callback. */
function fakeWatch() {
  const subs = new Map<string, (err: Error | null, events: WatchEvent[]) => void>();
  const failing = new Set<string>();
  const subscribe: Subscribe = async (dir, fn) => {
    if (failing.has(dir)) throw new Error(`can't watch ${dir}`);
    subs.set(dir, fn);
    return { unsubscribe: async () => void subs.delete(dir) };
  };
  const emit = (dir: string, events: [WatchEvent["type"], string][] | Error) =>
    subs.get(dir)!(
      events instanceof Error ? events : null,
      events instanceof Error ? [] : events.map(([type, path]) => ({ type, path })),
    );
  return { subscribe, emit, subs, failing };
}

function setup(
  o: {
    maxPaths?: number;
    ignore?: string[];
    platform?: NodeJS.Platform;
    dirs?: Set<string>;
    identity?: Map<string, string>;
  } = {},
) {
  let now = 1_000_000;
  const w = fakeWatch();
  const timers: { f: () => void; ms: number }[] = [];
  let batches = 0;
  const cw = new ChangeWatcher({
    subscribe: w.subscribe,
    onBatch: () => batches++,
    ignore: o.ignore ?? [APP],
    debounceMs: 1000,
    ...(o.maxPaths !== undefined ? { maxPaths: o.maxPaths } : {}),
    setTimer: (f, ms) => (timers.push({ f, ms }), timers.length),
    clearTimer: () => {},
    now: () => now,
    ...(o.platform ? { platform: o.platform } : {}),
    hasSubdirs: (p) => o.dirs?.has(p) ?? false,
    identity: async (p) => o.identity?.get(p) ?? "same",
  });
  const fire = () => {
    const t = timers.shift();
    t?.f();
  };
  return { cw, w, timers, fire, batches: () => batches, wait: (ms: number) => (now += ms) };
}

const A = { id: 1, path: Buffer.from(DOCS) };
const B = { id: 2, path: Buffer.from(PICS) };

describe("ChangeWatcher", () => {
  it("a new watch needs a full scan; after that, runs walk only what changed", async () => {
    const { cw, w } = setup();
    await cw.watch([A, B]);
    expect(cw.watching(1) && cw.watching(2)).toBe(true);
    // Nothing is known of what changed before the watch began.
    expect((await cw.take()).changed.size).toBe(0);
    // Now a root with no changes reuses everything; one with changes walks those.
    w.emit(DOCS, [
      ["update", at(DOCS, "a/b.txt")],
      ["create", at(DOCS, "c")],
      ["update", at(DOCS, "a/b.txt")],
    ]);
    expect(text((await cw.take()).changed)).toEqual(
      new Map([
        [1, ["a/b.txt", "c"]],
        [2, []],
      ]),
    );
    expect(text((await cw.take()).changed)).toEqual(
      new Map([
        [1, []],
        [2, []],
      ]),
    );
  });

  it("rescan: a root whose excludes changed is walked whole next time, or every root", async () => {
    const { cw, w } = setup();
    await cw.watch([A, B]);
    await cw.take();
    w.emit(DOCS, [["update", at(DOCS, "a")]]);
    w.emit(PICS, [["update", at(PICS, "p")]]);
    cw.rescan(1);
    expect(text((await cw.take()).changed)).toEqual(new Map([[2, ["p"]]]));
    expect(text((await cw.take()).changed)).toEqual(
      new Map([
        [1, []],
        [2, []],
      ]),
    );
    cw.rescan();
    expect((await cw.take()).changed.size).toBe(0);
    // A run under way when the excludes changed doesn't undo it.
    const during = await cw.take();
    cw.rescan(2);
    during.putBack();
    expect([...(await cw.take()).changed.keys()]).toEqual([1]);
  });

  it("asks for one run per batch, when the batch's window ends", async () => {
    const { cw, w, timers, fire, batches } = setup();
    await cw.watch([A]);
    w.emit(DOCS, [["update", at(DOCS, "x")]]);
    w.emit(DOCS, [["update", at(DOCS, "y")]]);
    expect(timers).toHaveLength(1);
    expect(timers[0]!.ms).toBe(1000);
    expect(batches()).toBe(0);
    fire();
    expect(batches()).toBe(1);
    w.emit(DOCS, [["delete", at(DOCS, "z")]]);
    expect(timers).toHaveLength(1);
  });

  it("ignores the app's own folder, without asking for a run", async () => {
    const root = { id: 3, path: Buffer.from(DATA) };
    const { cw, w, timers } = setup();
    await cw.watch([root]);
    await cw.take();
    w.emit(DATA, [
      ["update", at(APP, "state/x.db")],
      ["create", APP],
    ]);
    expect(timers).toHaveLength(0);
    w.emit(DATA, [["create", at(DATA, "apple")]]); // not inside /data/app
    expect(text((await cw.take()).changed)).toEqual(new Map([[3, ["apple"]]]));
  });

  it("keeps what's above a name a string couldn't hold", async () => {
    const { cw, w } = setup();
    await cw.watch([A]);
    await cw.take();
    w.emit(DOCS, [["create", at(DOCS, "ok/bad�name/f")]]);
    expect(text((await cw.take()).changed)).toEqual(new Map([[1, ["ok"]]]));
    w.emit(DOCS, [["create", at(DOCS, "�")]]);
    expect((await cw.take()).changed.size).toBe(0);
  });

  it("a root whose path isn't UTF-8 is never watched, so always scanned in full", async () => {
    const { cw, w } = setup();
    await cw.watch([
      { id: 9, path: Buffer.concat([Buffer.from(DATA + sep), Buffer.from([0x66, 0xff])]) },
      A,
    ]);
    expect(w.subs.size).toBe(1);
    await cw.take();
    expect([...(await cw.take()).changed.keys()]).toEqual([1]);
  });

  it("a run that fails puts back what it took", async () => {
    const { cw, w } = setup();
    await cw.watch([A, B]);
    const first = await cw.take(); // both full
    first.putBack();
    expect((await cw.take()).changed.size).toBe(0); // still full
    w.emit(DOCS, [["update", at(DOCS, "a")]]);
    const t = await cw.take();
    w.emit(DOCS, [["update", at(DOCS, "b")]]); // during the run
    t.putBack();
    expect(text((await cw.take()).changed).get(1)).toEqual(["a", "b"]);
  });

  it("drops a watch after an error, walks the root whole, and watches it again", async () => {
    const { cw, w, timers } = setup();
    await cw.watch([A]);
    await cw.take();
    w.emit(DOCS, new Error("Events were dropped"));
    expect(cw.watching(1)).toBe(false);
    expect(w.subs.size).toBe(0);
    expect(timers).toHaveLength(1); // a run is due
    expect((await cw.take()).changed.size).toBe(0); // and it walks everything
    await cw.watch([A]); // after the run
    expect(cw.watching(1)).toBe(true);
    expect((await cw.take()).changed.size).toBe(0); // the new watch can't vouch for the gap
    expect((await cw.take()).changed.size).toBe(1);
  });

  it("drops a watch when the root itself changes, or is replaced under it", async () => {
    const identity = new Map([[DOCS, "dev:1"]]);
    const { cw, w } = setup({ identity });
    await cw.watch([A, B]);
    await cw.take();
    w.emit(PICS, [["delete", PICS]]);
    expect(cw.watching(2)).toBe(false);
    identity.set(DOCS, "dev:2"); // deleted and made again, or another volume mounted there
    const t = await cw.take();
    expect(cw.watching(1)).toBe(false);
    expect(t.changed.size).toBe(0);
  });

  it("too many paths, or a name that can't be represented, mean a full scan", async () => {
    const { cw, w } = setup({ maxPaths: 3 });
    await cw.watch([A, B]);
    await cw.take();
    w.emit(
      DOCS,
      ["1", "2", "3", "4"].map((n) => ["create", at(DOCS, n)] as [WatchEvent["type"], string]),
    );
    w.emit(PICS, [["create", at(PICS, "..hidden")]]); // a name, not the parent
    expect(text((await cw.take()).changed)).toEqual(new Map([[2, ["..hidden"]]]));
  });

  it("on Windows, cuts a path at a short name (LONGFO~1)", async () => {
    const { cw, w } = setup({ platform: "win32" });
    await cw.watch([A]);
    await cw.take();
    w.emit(DOCS, [["update", at(DOCS, "a/LONGFO~1/x.txt")]]);
    expect(text((await cw.take()).changed)).toEqual(new Map([[1, ["a"]]]));
  });

  it("on Linux, watches a root again after a folder comes into it", async () => {
    const dirs = new Set([at(DOCS, "proj")]);
    const { cw, w } = setup({ platform: "linux", dirs });
    await cw.watch([A]);
    await cw.take();
    const first = w.subs.get(DOCS);
    w.emit(DOCS, [
      ["create", at(DOCS, "proj")],
      ["create", at(DOCS, "file.txt")],
    ]);
    // The run that takes it walks the new folder...
    expect(text((await cw.take()).changed)).toEqual(new Map([[1, ["file.txt", "proj"]]]));
    // ...and then the watch starts again, so folders inside it are watched too.
    await cw.watch([A]);
    expect(w.subs.get(DOCS)).not.toBe(first);
    expect((await cw.take()).changed.size).toBe(0);
  });

  it("on Linux, a folder just made (nothing in it yet) doesn't restart the watch", async () => {
    const { cw, w } = setup({ platform: "linux", dirs: new Set() });
    await cw.watch([A]);
    await cw.take();
    const first = w.subs.get(DOCS);
    w.emit(DOCS, [["create", at(DOCS, "empty")]]);
    await cw.take();
    await cw.watch([A]);
    expect(w.subs.get(DOCS)).toBe(first);
    expect((await cw.take()).changed.size).toBe(1);
  });

  it("a root that doesn't say what it is in time (a network mount gone) is walked whole", async () => {
    let hang = false;
    const w = fakeWatch();
    const cw = new ChangeWatcher({
      subscribe: w.subscribe,
      onBatch: () => {},
      ignore: [],
      identity: (p) => (hang ? new Promise(() => {}) : Promise.resolve(p)),
    });
    await cw.watch([A]);
    await cw.take();
    expect((await cw.take()).changed.size).toBe(1);
    hang = true;
    expect((await cw.take()).changed.size).toBe(0);
    expect(cw.watching(1)).toBe(false);
  }, 10_000);

  it("changes to excluded entries don't count", async () => {
    const rule = (name: string, dirOnly: boolean) => ({
      test: (_rel: string, n: string, isDir: boolean) => n === name && (!dirOnly || isDir),
    });
    const { cw, w, timers } = setup();
    await cw.watch([{ ...A, excludes: [rule("node_modules", true), rule(".DS_Store", false)] }]);
    await cw.take();
    w.emit(DOCS, [
      ["update", at(DOCS, "app/node_modules/x/index.js")],
      ["create", at(DOCS, "a/.DS_Store")],
    ]);
    expect(timers).toHaveLength(0);
    w.emit(DOCS, [["update", at(DOCS, "app/node_modules")]]); // a file of that name
    expect(text((await cw.take()).changed)).toEqual(new Map([[1, ["app/node_modules"]]]));
  });

  it("a root that fails to watch is scanned in full, and tried again after a growing wait", async () => {
    const { cw, w, wait } = setup();
    w.failing.add(DOCS);
    await cw.watch([A]);
    expect(cw.watching(1)).toBe(false);
    await cw.take();
    expect((await cw.take()).changed.size).toBe(0);
    w.failing.clear();
    await cw.watch([A]);
    expect(cw.watching(1)).toBe(false); // not yet
    wait(60_000);
    await cw.watch([A]);
    expect(cw.watching(1)).toBe(true);
  });

  it("overlapping watch calls subscribe once", async () => {
    const w = fakeWatch();
    let calls = 0;
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const cw = new ChangeWatcher({
      subscribe: async (dir, fn, opts) => {
        calls++;
        await gate;
        return w.subscribe(dir, fn, opts);
      },
      onBatch: () => {},
      ignore: [],
      identity: async () => "same",
    });
    const one = cw.watch([A]);
    const two = cw.watch([A]);
    release();
    await Promise.all([one, two]);
    expect(calls).toBe(1);
  });

  it("a watch begun before stop doesn't outlive it", async () => {
    const w = fakeWatch();
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const cw = new ChangeWatcher({
      subscribe: async (dir, fn, opts) => {
        await gate;
        return w.subscribe(dir, fn, opts);
      },
      onBatch: () => {},
      ignore: [],
    });
    const p = cw.watch([A, B]);
    await cw.stop();
    release();
    await p;
    expect(w.subs.size).toBe(0);
    expect(cw.watching(1) || cw.watching(2)).toBe(false);
  });

  it("a root ID given to another folder is another root", async () => {
    const { cw, w } = setup();
    await cw.watch([A]);
    await cw.watch([{ id: 1, path: Buffer.from(PICS) }]);
    expect([...w.subs.keys()]).toEqual([PICS]);
    expect((await cw.take()).changed.size).toBe(0);
  });

  it("follows the list of roots, and stop forgets everything", async () => {
    const { cw, w } = setup();
    await cw.watch([A, B]);
    await cw.watch([B]);
    expect([...w.subs.keys()]).toEqual([PICS]);
    await cw.take();
    await cw.stop();
    expect(w.subs.size).toBe(0);
    expect((await cw.take()).changed.size).toBe(0);
    // Watching again starts afresh, with a full scan.
    await cw.watch([B]);
    expect((await cw.take()).changed.size).toBe(0);
  });
});

describe("ChangeWatcher with @parcel/watcher", () => {
  let dir = "";
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("sees files created, changed and deleted, as paths relative to the root", async () => {
    dir = realpathSync(mkdtempSync(join(tmpdir(), "nt-watch-")));
    const root = join(dir, "root");
    mkdirSync(join(root, "sub"), { recursive: true });
    writeFileSync(join(root, "sub", "old.txt"), "x");
    let batch!: () => void;
    const batched = new Promise<void>((r) => (batch = r));
    const cw = new ChangeWatcher({
      subscribe: parcelSubscribe,
      onBatch: () => batch(),
      ignore: [join(root, "ignored")],
      debounceMs: 300,
    });
    try {
      // FSEvents (macOS) can deliver the root's own creation late, which drops the watch.
      await new Promise((r) => setTimeout(r, 1000));
      await cw.watch([{ id: 1, path: Buffer.from(root) }]);
      await cw.take();
      mkdirSync(join(root, "ignored"));
      writeFileSync(join(root, "ignored", "f"), "x");
      writeFileSync(join(root, "sub", "new.txt"), "x");
      rmSync(join(root, "sub", "old.txt"));
      await batched;
      const got = text((await cw.take()).changed).get(1)!;
      expect(got).toContain("sub/new.txt");
      expect(got).toContain("sub/old.txt");
      expect(got.some((p) => p.startsWith("ignored"))).toBe(false);
    } finally {
      await cw.stop();
    }
  }, 20_000);

  it.runIf(process.platform === "linux")(
    "Linux: a folder tree moved in is watched in full once the watch starts again",
    async () => {
      dir = realpathSync(mkdtempSync(join(tmpdir(), "nt-watch-")));
      const root = join(dir, "root");
      const outsideTree = join(dir, "proj");
      mkdirSync(root);
      mkdirSync(join(outsideTree, "sub", "deep"), { recursive: true });
      let batches = 0;
      const cw = new ChangeWatcher({
        subscribe: parcelSubscribe,
        onBatch: () => batches++,
        ignore: [],
        debounceMs: 100,
      });
      const settle = () => new Promise((r) => setTimeout(r, 1000));
      try {
        const roots = [{ id: 1, path: Buffer.from(root) }];
        await cw.watch(roots);
        await cw.take();
        renameSync(outsideTree, join(root, "proj"));
        await settle();
        expect(text((await cw.take()).changed).get(1)).toEqual(["proj"]);
        await cw.watch(roots); // after that run: the watch starts again
        expect((await cw.take()).changed.size).toBe(0); // which needs one full scan
        writeFileSync(join(root, "proj", "sub", "deep", "g.txt"), "x");
        await settle();
        expect(text((await cw.take()).changed).get(1)).toContain("proj/sub/deep/g.txt");
      } finally {
        await cw.stop();
      }
    },
    20_000,
  );

  // Windows won't delete a folder that is being watched.
  it.skipIf(process.platform === "win32")(
    "a root deleted and made again is dropped, then watched afresh",
    async () => {
      dir = realpathSync(mkdtempSync(join(tmpdir(), "nt-watch-")));
      const root = join(dir, "root");
      mkdirSync(root);
      await new Promise((r) => setTimeout(r, 1000)); // see above
      const cw = new ChangeWatcher({
        subscribe: parcelSubscribe,
        onBatch: () => {},
        ignore: [],
        debounceMs: 100,
      });
      const settle = () => new Promise((r) => setTimeout(r, 1000));
      try {
        const roots = [{ id: 1, path: Buffer.from(root) }];
        await cw.watch(roots);
        await cw.take();
        rmSync(root, { recursive: true });
        mkdirSync(join(root, "sub"), { recursive: true });
        await settle();
        // Either an event for the root itself or its new identity says the watch is stale.
        expect((await cw.take()).changed.size).toBe(0);
        expect(cw.watching(1)).toBe(false);
        await new Promise((r) => setTimeout(r, 1000)); // see above
        await cw.watch(roots);
        expect(cw.watching(1)).toBe(true);
        await cw.take();
        writeFileSync(join(root, "sub", "f.txt"), "x");
        await settle();
        expect(text((await cw.take()).changed).get(1)).toContain("sub/f.txt");
      } finally {
        await cw.stop();
      }
    },
    20_000,
  );
});
