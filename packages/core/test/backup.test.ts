import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ARGON2_TEST_PARAMS,
  chunkId,
  createVault,
  DeviceRevokedError,
  EnvelopeType,
  MemoryStore,
  newDeviceId,
  openEnvelope,
  parseSnapshot,
  randomBytes,
  restoreSnapshot,
  runBackup,
  snapshotKey,
  StateDb,
  type BackupOptions,
  type ObjectStore,
} from "../src/index.js";

const posix = process.platform !== "win32";
const tmp = (p: string) => mkdtempSync(join(tmpdir(), p));

/** What a folder holds: file contents, link targets and subfolders, by name. */
type Tree = { [name: string]: string | { link: string } | Tree };
function readDisk(path: string): Tree {
  const out: Tree = {};
  for (const d of readdirSync(path, { withFileTypes: true })) {
    const p = join(path, d.name);
    if (d.isSymbolicLink()) out[d.name] = { link: readlinkSync(p) };
    else if (d.isDirectory()) out[d.name] = readDisk(p);
    else out[d.name] = readFileSync(p).toString("latin1");
  }
  return out;
}

async function keys(store: ObjectStore, prefix: string): Promise<string[]> {
  const out: string[] = [];
  for await (const o of store.list(prefix)) out.push(o.key);
  return out.sort();
}

/** A vault with this device registered, a state database, and a folder to back up. */
async function setup() {
  const store = new MemoryStore();
  const { vault } = await createVault({ store, passphrase: "pw", kdf: ARGON2_TEST_PARAMS });
  const device = newDeviceId();
  await vault.updateBody((b) => {
    b.devices.push({ id: device, name: "Laptop", pub: Buffer.alloc(32, 1), added: 1 });
  });
  const base = tmp("nautilus-backup-");
  const src = join(base, "Documents");
  mkdirSync(src);
  const spoolDir = join(base, "spool");
  mkdirSync(spoolDir);
  const { db } = StateDb.open(join(base, "state.db"), { vaultId: vault.vaultId });
  const root = db.addRoot(Buffer.from(src));
  const big = randomBytes(6 * 1024 * 1024 + 17);
  mkdirSync(join(src, "photos/2026"), { recursive: true });
  mkdirSync(join(src, "empty"));
  writeFileSync(join(src, "notes.txt"), "remember the milk\n");
  writeFileSync(join(src, "zero"), "");
  writeFileSync(join(src, "photos/2026/big.raw"), big);
  writeFileSync(join(src, "photos/copy.raw"), big); // the same chunks: stored once
  if (posix) symlinkSync("notes.txt", join(src, "link"));
  const run = (o: Partial<BackupOptions> = {}) =>
    runBackup(vault, store, db, [root], {
      device,
      spoolDir,
      excludedPaths: [join(base, "state.db"), spoolDir],
      test: { packTargetBytes: 1024 * 1024 },
      ...o,
    });
  const restore = async (snapshot: string) => {
    const into = tmp("nautilus-backup-restore-");
    const report = await restoreSnapshot(
      { store, keys: vault.keys, vaultId: vault.vaultId },
      { snapshot, into },
    );
    expect(report.failed).toEqual([]);
    return readDisk(join(into, "Documents"));
  };
  const snapshot = async (name: string) =>
    parseSnapshot(
      openEnvelope((await store.get(snapshotKey(name))).body, {
        expectedType: EnvelopeType.Snapshot,
        key: vault.keys.meta,
        vaultId: vault.vaultId,
        name: snapshotKey(name),
      }),
    );
  return { store, vault, device, base, src, spoolDir, db, root, big, run, restore, snapshot };
}

describe("backup engine (M1-09)", () => {
  it("backs up a folder into a snapshot that restores bit for bit", async () => {
    const t = await setup();
    const phases: string[] = [];
    const r = await t.run({ onProgress: (p) => void phases.push(p.phase) });
    expect(await t.restore(r.snapshot)).toEqual(readDisk(t.src));
    expect(r.issues).toEqual([]);
    expect(r.stats.files).toBe(4);
    expect(r.stats.bytes).toBe(18 + 2 * t.big.length);
    // The copy added no data: only the one big file's chunks, plus pages, are new.
    expect(r.stats.newBytes).toBeLessThan(t.big.length + 64 * 1024);
    expect(r.packs).toBeGreaterThan(1);
    const s = await t.snapshot(r.snapshot);
    expect(Buffer.from(s.device)).toEqual(t.device);
    expect(s.parent).toBeUndefined();
    expect(s.stats).toEqual(r.stats);
    expect(new Set(phases)).toEqual(
      new Set(["starting", "backing-up", "indexing", "committing", "done"]),
    );
    expect(await keys(t.store, "index/")).toHaveLength(1);
    expect(await keys(t.store, "locks/")).toEqual([]);
    expect(readdirSync(t.spoolDir)).toEqual([]);
  });

  it("adds nothing for an unchanged folder, and names the last snapshot as parent", async () => {
    const t = await setup();
    const first = await t.run();
    const second = await t.run();
    expect(second.parent).toBe(first.snapshot);
    expect(second.stats.newBytes).toBe(0);
    expect(second.packs).toBe(0);
    const [a, b] = [await t.snapshot(first.snapshot), await t.snapshot(second.snapshot)];
    expect(b.roots[0]!.tree).toEqual(a.roots[0]!.tree);
    expect(Buffer.from(b.parent!).toString("hex")).toBe(first.snapshot);
  });

  it("stores only the chunks an edit changed", async () => {
    const t = await setup();
    await t.run();
    const edited = Buffer.from(t.big);
    edited.write("an edit in the middle", 3_000_000);
    writeFileSync(join(t.src, "photos/2026/big.raw"), edited);
    const r = await t.run();
    expect(r.stats.newBytes).toBeGreaterThan(0);
    expect(r.stats.newBytes).toBeLessThan(t.big.length / 2);
    expect(await t.restore(r.snapshot)).toEqual(readDisk(t.src));
  });

  it("reads again what named a pack that's gone from the bucket", async () => {
    const t = await setup();
    await t.run();
    for (const k of await keys(t.store, "packs/")) await t.store.delete(k);
    const r = await t.run();
    expect(r.stats.newBytes).toBeGreaterThan(t.big.length);
    expect(await t.restore(r.snapshot)).toEqual(readDisk(t.src));
  });

  it("won't write for a device that was revoked, or isn't registered", async () => {
    const t = await setup();
    await expect(t.run({ device: newDeviceId() })).rejects.toBeInstanceOf(DeviceRevokedError);
    await t.vault.updateBody((b) => {
      b.devices[0]!.revoked = 2;
    });
    await expect(t.run()).rejects.toBeInstanceOf(DeviceRevokedError);
    expect(await keys(t.store, "snapshots/")).toEqual([]);
    expect(await keys(t.store, "packs/")).toEqual([]);
  });

  it("stops when vault.json, checked again during the run, says the device was revoked", async () => {
    const t = await setup();
    const err = await t
      .run({
        vaultCheckMs: 0,
        test: {
          packTargetBytes: 1024 * 1024,
          // Another device revokes this one while it uploads.
          hook: async (step) => {
            if (step === "uploaded")
              await t.vault.updateBody((b) => {
                b.devices[0]!.revoked = 2;
              });
          },
        },
      })
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DeviceRevokedError);
    expect(await keys(t.store, "snapshots/")).toEqual([]);
    expect(await keys(t.store, "locks/")).toEqual([]);
  });

  it("can be cancelled: nothing committed, no unfinished spool files, the lock released", async () => {
    const t = await setup();
    const ac = new AbortController();
    await expect(
      t.run({
        signal: ac.signal,
        onProgress: (p) => {
          if (p.files > 0) ac.abort();
        },
      }),
    ).rejects.toThrow();
    expect(await keys(t.store, "snapshots/")).toEqual([]);
    expect(await keys(t.store, "locks/")).toEqual([]);
    // Closed packs wait in the spool for the next run (M1-10); never a half-written one.
    expect(readdirSync(t.spoolDir).filter((n) => !/^[0-9a-f]{64}\.pack$/.test(n))).toEqual([]);
    // The next run uploads them and commits.
    const r = await t.run();
    expect(readdirSync(t.spoolDir)).toEqual([]);
    expect(await t.restore(r.snapshot)).toEqual(readDisk(t.src));
  });

  it("after losing its lock, takes a new one and commits if every pack is still there", async () => {
    const t = await setup();
    const loseLock = async () => {
      for (const k of await keys(t.store, "locks/")) await t.store.delete(k);
    };
    const r = await t.run({
      test: {
        packTargetBytes: 1024 * 1024,
        hook: async (step) => {
          if (step === "indexed") await loseLock();
        },
      },
    });
    expect(await t.restore(r.snapshot)).toEqual(readDisk(t.src));

    // A pack gone meanwhile (a prune ran): nothing is committed.
    const u = await setup();
    const err = await u
      .run({
        test: {
          packTargetBytes: 1024 * 1024,
          hook: async (step) => {
            if (step !== "indexed") return;
            for (const k of await keys(u.store, "locks/")) await u.store.delete(k);
            await u.store.delete((await keys(u.store, "packs/"))[0]!);
          },
        },
      })
      .catch((e: unknown) => e);
    expect(String(err)).toMatch(/went missing/);
    expect(await keys(u.store, "snapshots/")).toEqual([]);
  });

  it("reuses folders the watcher didn't report, and walks them if a pack has gone", async () => {
    const t = await setup();
    const first = await t.run();
    const changed = new Map([[t.root.id, [Buffer.from("empty")]]]);
    const reused = await t.run({ changed });
    expect(reused.stats.newBytes).toBe(0);
    expect((await t.snapshot(reused.snapshot)).roots).toEqual(
      (await t.snapshot(first.snapshot)).roots,
    );
    // One pack gone (a prune that stopped half way, say): nothing stored is trusted blindly.
    await t.store.delete((await keys(t.store, "packs/"))[0]!);
    const r = await t.run({ changed });
    expect(await t.restore(r.snapshot)).toEqual(readDisk(t.src));
  });

  it.runIf(posix && process.getuid?.() !== 0)(
    "keeps an unreadable file's stored version only if it's still in the vault",
    async () => {
      const t = await setup();
      await t.run();
      // Just written, the file was "racy" and stored without chunks; as if read a while later:
      const row = t.db.getFile(t.root.id, Buffer.from("notes.txt"))!;
      const id = chunkId(
        t.vault.keys.chunkId,
        EnvelopeType.DataChunk,
        readFileSync(join(t.src, "notes.txt")),
      );
      t.db.putFile({ ...row, chunks: [id] });
      chmodSync(join(t.src, "notes.txt"), 0);
      try {
        // Still there: the snapshot keeps the stored version.
        const kept = await t.run();
        const restored = await t.restore(kept.snapshot);
        expect(restored["notes.txt"]).toBe("remember the milk\n");
        // Gone with its pack: left out and reported, never named.
        for (const k of await keys(t.store, "packs/")) await t.store.delete(k);
        const r = await t.run();
        const after = await t.restore(r.snapshot);
        expect(after["notes.txt"]).toBeUndefined();
        expect(
          r.issues.some((i) => i.reason === "omitted" && i.path.toString() === "notes.txt"),
        ).toBe(true);
      } finally {
        chmodSync(join(t.src, "notes.txt"), 0o644);
      }
    },
  );

  it("checks vault.json between the chunks of one large file", async () => {
    const t = await setup();
    let packs = 0;
    // Another device revokes this one as its first pack lands.
    const store = new Proxy(t.store, {
      get(target, prop) {
        const v = Reflect.get(target, prop) as unknown;
        if (typeof v !== "function") return v;
        if (prop !== "putIfAbsent") return (v as () => unknown).bind(target);
        return async (...args: unknown[]) => {
          const out = await (v as (...a: unknown[]) => unknown).apply(target, args);
          if (prop === "putIfAbsent" && String(args[0]).startsWith("packs/") && ++packs === 1)
            await t.vault.updateBody((b) => {
              b.devices[0]!.revoked = 2;
            });
          return out;
        };
      },
    });
    const err = await runBackup(t.vault, store, t.db, [t.root], {
      device: t.device,
      spoolDir: t.spoolDir,
      excludedPaths: [],
      vaultCheckMs: 0,
      uploads: 1,
      test: { packTargetBytes: 512 * 1024 },
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DeviceRevokedError);
    // Stopped within the big file, not after it: 6 MiB would have made a dozen packs.
    expect(packs).toBeLessThan(4);
    expect(await keys(t.store, "snapshots/")).toEqual([]);
  });

  it("never lets a failed run's out-of-order uploads make a folder look stored", async () => {
    const t = await setup();
    mkdirSync(join(t.src, "A/F"), { recursive: true });
    for (let i = 0; i < 20; i++) writeFileSync(join(t.src, `A/F/f${i}`), `small file ${i}`);
    let first = true;
    // The first pack's upload is slow and then fails; later ones land (and get indexed) first.
    const store = new Proxy(t.store, {
      get(target, prop) {
        const v = Reflect.get(target, prop) as unknown;
        if (typeof v !== "function") return v;
        if (prop !== "putIfAbsent") return (v as () => unknown).bind(target);
        return async (...args: unknown[]) => {
          if (String(args[0]).startsWith("packs/") && first) {
            first = false;
            await new Promise((r) => setTimeout(r, 300));
            throw new Error("upload failed");
          }
          return (v as (...a: unknown[]) => unknown).apply(target, args);
        };
      },
    });
    const opts = {
      device: t.device,
      spoolDir: t.spoolDir,
      excludedPaths: [],
      uploads: 2,
      test: { packTargetBytes: 1, indexEveryPacks: 1 },
    };
    await expect(runBackup(t.vault, store, t.db, [t.root], opts)).rejects.toThrow("upload failed");
    // The watcher reports only some other folder: A must not be reused on trust.
    const r = await t.run({ changed: new Map([[t.root.id, [Buffer.from("empty")]]]) });
    expect(await t.restore(r.snapshot)).toEqual(readDisk(t.src));
  });

  it("writes chunk lists for files of many chunks, with the test threshold", async () => {
    const t = await setup();
    const r = await t.run({
      test: { packTargetBytes: 1024 * 1024, chunkLists: { threshold: 2, size: 2 } },
    });
    expect(await t.restore(r.snapshot)).toEqual(readDisk(t.src));
  });
});
