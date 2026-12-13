import { subscribe as parcelSubscribe } from "@parcel/watcher";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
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

function setup(o: { maxPaths?: number; ignore?: string[] } = {}) {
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
  });
  const fire = () => {
    const t = timers.shift();
    t?.f();
  };
  return { cw, w, timers, fire, batches: () => batches };
}

const A = { id: 1, path: Buffer.from(DOCS) };
const B = { id: 2, path: Buffer.from(PICS) };

describe("ChangeWatcher", () => {
  it("a new watch needs a full scan; after that, runs walk only what changed", async () => {
    const { cw, w } = setup();
    await cw.watch([A, B]);
    expect(cw.watching(1) && cw.watching(2)).toBe(true);
    // Nothing is known of what changed before the watch began.
    expect(cw.take().changed.size).toBe(0);
    // Now a root with no changes reuses everything; one with changes walks those.
    w.emit(DOCS, [
      ["update", at(DOCS, "a/b.txt")],
      ["create", at(DOCS, "c")],
      ["update", at(DOCS, "a/b.txt")],
    ]);
    expect(text(cw.take().changed)).toEqual(
      new Map([
        [1, ["a/b.txt", "c"]],
        [2, []],
      ]),
    );
    expect(text(cw.take().changed)).toEqual(
      new Map([
        [1, []],
        [2, []],
      ]),
    );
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
    cw.take();
    w.emit(DATA, [
      ["update", at(APP, "state/x.db")],
      ["create", APP],
    ]);
    expect(timers).toHaveLength(0);
    w.emit(DATA, [["create", at(DATA, "apple")]]); // not inside /data/app
    expect(text(cw.take().changed)).toEqual(new Map([[3, ["apple"]]]));
  });

  it("falls back to a full scan after an error, a change to the root, or too many paths", async () => {
    const { cw, w } = setup({ maxPaths: 3 });
    await cw.watch([A, B]);
    cw.take();
    w.emit(DOCS, new Error("Events were dropped"));
    w.emit(PICS, [["update", PICS]]);
    expect(cw.take().changed.size).toBe(0);

    w.emit(
      DOCS,
      ["1", "2", "3", "4"].map((n) => ["create", at(DOCS, n)] as [WatchEvent["type"], string]),
    );
    w.emit(PICS, [["create", at(PICS, "..hidden")]]); // a name, not the parent
    expect(text(cw.take().changed)).toEqual(new Map([[2, ["..hidden"]]]));
  });

  it("keeps what's above a name a string couldn't hold", async () => {
    const { cw, w } = setup();
    await cw.watch([A]);
    cw.take();
    w.emit(DOCS, [["create", at(DOCS, "ok/bad�name/f")]]);
    expect(text(cw.take().changed)).toEqual(new Map([[1, ["ok"]]]));
    w.emit(DOCS, [["create", at(DOCS, "�")]]);
    expect(cw.take().changed.size).toBe(0);
  });

  it("a root whose path isn't UTF-8 is never watched, so always scanned in full", async () => {
    const { cw, w } = setup();
    await cw.watch([
      { id: 9, path: Buffer.concat([Buffer.from(DATA + sep), Buffer.from([0x66, 0xff])]) },
      A,
    ]);
    expect(w.subs.size).toBe(1);
    cw.take();
    expect([...cw.take().changed.keys()]).toEqual([1]);
  });

  it("a run that fails puts back what it took", async () => {
    const { cw, w } = setup();
    await cw.watch([A, B]);
    const first = cw.take(); // both full
    first.putBack();
    expect(cw.take().changed.size).toBe(0); // still full
    w.emit(DOCS, [["update", at(DOCS, "a")]]);
    const t = cw.take();
    w.emit(DOCS, [["update", at(DOCS, "b")]]); // during the run
    t.putBack();
    expect(text(cw.take().changed).get(1)).toEqual(["a", "b"]);
  });

  it("a root that fails to watch is tried again, and scanned in full meanwhile", async () => {
    const { cw, w } = setup();
    w.failing.add(DOCS);
    await cw.watch([A]);
    expect(cw.watching(1)).toBe(false);
    cw.take();
    expect(cw.take().changed.size).toBe(0);
    w.failing.clear();
    await cw.watch([A]);
    expect(cw.watching(1)).toBe(true);
    cw.take();
    expect(cw.take().changed.size).toBe(1);
  });

  it("follows the list of roots, and stop forgets everything", async () => {
    const { cw, w } = setup();
    await cw.watch([A, B]);
    await cw.watch([B]);
    expect([...w.subs.keys()]).toEqual([PICS]);
    cw.take();
    await cw.stop();
    expect(w.subs.size).toBe(0);
    expect(cw.take().changed.size).toBe(0);
    // Watching again starts afresh, with a full scan.
    await cw.watch([B]);
    expect(cw.take().changed.size).toBe(0);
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
      await cw.watch([{ id: 1, path: Buffer.from(root) }]);
      cw.take();
      mkdirSync(join(root, "ignored"));
      writeFileSync(join(root, "ignored", "f"), "x");
      writeFileSync(join(root, "sub", "new.txt"), "x");
      rmSync(join(root, "sub", "old.txt"));
      await batched;
      const got = text(cw.take().changed).get(1)!;
      expect(got).toContain("sub/new.txt");
      expect(got).toContain("sub/old.txt");
      expect(got.some((p) => p.startsWith("ignored"))).toBe(false);
    } finally {
      await cw.stop();
    }
  }, 20_000);
});
