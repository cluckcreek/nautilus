/**
 * Crash scenarios for the backup engine (M1-17). Each client backs up its own folder with its own
 * state database and spool, as a device would, into one vault; faults land on any store
 * operation, and in process mode the client is killed there.
 *
 * After every run the check:
 * - finds vault.json byte for byte as it was (a backup never writes it);
 * - reruns each backing-up client without faults, later (every stale lock expired): the rerun
 *   must commit, whatever the crash left in the bucket, the state database and the spool;
 * - restores every snapshot in the bucket and compares it, bit for bit with modes, times and
 *   links, to the folder as it was when that run started (each run saves that description,
 *   under the run's tag, before it begins);
 * - walks every snapshot and requires each tree page, chunk list and data chunk it names to be
 *   placed by a live index file in a pack that exists;
 * - requires a snapshot for every run that reported success, and at most one per run.
 */
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import {
  acquireLock,
  ARGON2_TEST_PARAMS,
  createVault,
  EnvelopeType,
  fileChunkIds,
  indexKey,
  liveIndexNames,
  LockedError,
  MemoryStore,
  openEnvelope,
  openVault,
  packKey,
  parseIndexFile,
  readDirectory,
  restoreSnapshot,
  runBackup,
  StateDb,
  toHex,
  VAULT_JSON_KEY,
  VaultCatalog,
  type BackupOptions,
  type IndexFile,
  type LoadTreeChunk,
  type ObjectStore,
  type Snapshot,
  type UnlockedVault,
  type VaultAccess,
} from "@nautilus/core";
import { compareTrees, describeTree, type Described } from "./corpus.js";
import { expect, InvariantViolation } from "./invariant.js";
import { pick, rng } from "./rng.js";
import type { CheckApi, Ctx, Scenario } from "./scenarios.js";

const PASS = "backup passphrase";
const MINUTE = 60_000;
const posix = process.platform !== "win32";
/** One registered device per client. */
const DEVICES = [0, 1, 2].map((i) => Buffer.alloc(16, 0xa0 + i));
const NAME = /^[0-9a-f]{64}$/;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

// ---- setup ----

/** vault.json with every client's device registered, made once per process: Argon2 is slow. */
let base: Promise<Buffer> | undefined;
async function backupVault(store: ObjectStore): Promise<string> {
  base ??= (async () => {
    const s = new MemoryStore();
    const { vault } = await createVault({ store: s, passphrase: PASS, kdf: ARGON2_TEST_PARAMS });
    await vault.updateBody((b) => {
      for (const [i, id] of DEVICES.entries())
        b.devices.push({ id, name: `device ${i}`, pub: Buffer.alloc(32, i + 1), added: 1 });
    });
    vault.lock();
    return (await s.get(VAULT_JSON_KEY)).body;
  })();
  const body = await base;
  await store.putIfAbsent(VAULT_JSON_KEY, body, { contentType: "application/json" });
  return sha256(body);
}

/** Seeded bytes. */
function bytes(r: () => number, n: number): Buffer {
  const out = Buffer.alloc(n);
  const seed = Buffer.from(String(r()));
  for (let i = 0, ctr = 0; i < n; i += 32, ctr++)
    createHash("sha256").update(seed).update(String(ctr)).digest().copy(out, i);
  return out;
}

/** A small folder: a few notes, a file of several chunks (stored with chunk lists), a link. */
function writeSource(dir: string, seed: number): void {
  const r = rng(seed);
  mkdirSync(join(dir, "docs", "deeper"), { recursive: true });
  mkdirSync(join(dir, "empty"));
  writeFileSync(join(dir, "zero"), "");
  for (let i = 0; i < 5; i++)
    writeFileSync(join(dir, "docs", `note-${i}.txt`), `note ${i} of ${seed}: ${r()}\n`);
  const big = bytes(r, 700 * 1024 + pick(r, 100_000));
  writeFileSync(join(dir, "docs", "deeper", "big.bin"), big);
  writeFileSync(join(dir, "docs", "copy.bin"), big); // the same chunks again
  if (posix) symlinkSync("docs/note-0.txt", join(dir, "link"));
}

/** Changes between two runs: an edit in the middle of the big file, a change, a delete, an add. */
function mutateSource(dir: string, step: number): void {
  const p = join(dir, "docs", "deeper", "big.bin");
  const b = readFileSync(p);
  b.write(`edit ${step}`, b.length >> 1);
  writeFileSync(p, b);
  writeFileSync(join(dir, "docs", "note-1.txt"), `changed at step ${step}\n`);
  rmSync(join(dir, "docs", "note-2.txt"), { force: true });
  writeFileSync(join(dir, `added-${step}.txt`), `added at step ${step}\n`);
}

/** A temporary folder per run, with a source folder, a state database and a spool per client. */
async function setupBackup(store: ObjectStore, clients: number, seed = 1): Promise<Ctx> {
  const vaultHash = await backupVault(store);
  const dir = mkdtempSync(join(tmpdir(), "nautilus-crash-"));
  const ctx: Ctx = { dir, vaultHash };
  for (let c = 0; c < clients; c++) {
    const src = join(dir, `Data${c}`);
    mkdirSync(src);
    writeSource(src, seed * 10 + c);
    mkdirSync(join(dir, `spool${c}`));
    ctx[`src${c}`] = src;
  }
  return ctx;
}

const teardown = (ctx: Ctx) => rmSync(ctx.dir as string, { recursive: true, force: true });

// ---- one backup, as a device runs it ----

/** The described folder, saved as JSON (mtimes as strings). */
function saveTree(path: string, t: Map<string, Described>): void {
  writeFileSync(
    path,
    JSON.stringify([...t].map(([k, v]) => [k, { ...v, mtimeNs: v.mtimeNs.toString() }])),
  );
}
function loadTree(path: string): Map<string, Described> {
  const raw = JSON.parse(readFileSync(path, "utf8")) as [string, Described & { mtimeNs: string }][];
  return new Map(raw.map(([k, v]) => [k, { ...v, mtimeNs: BigInt(v.mtimeNs) }]));
}
const expectedPath = (ctx: Ctx, tag: string) =>
  join(ctx.dir as string, `expected-${tag.replace(":", "-")}.json`);

/**
 * Client `client` backs up its folder, tagging the snapshot `tag`. Records what the folder holds
 * first, for the check. Returns once the snapshot is committed.
 */
async function backUp(
  store: ObjectStore,
  ctx: Ctx,
  client: number,
  tag: string,
  extra: Partial<BackupOptions> = {},
): Promise<void> {
  const v = await (await openVault(store)).unlockWithPassphrase(PASS);
  const src = ctx[`src${client}`] as string;
  const { db } = StateDb.open(join(ctx.dir as string, `state${client}.db`), {
    vaultId: v.vaultId,
  });
  try {
    const root = db.listRoots()[0] ?? db.addRoot(Buffer.from(src));
    saveTree(expectedPath(ctx, tag), describeTree(src));
    await runBackup(v, store, db, [root], {
      device: DEVICES[client]!,
      spoolDir: join(ctx.dir as string, `spool${client}`),
      excludedPaths: [],
      tags: [tag],
      lock: { attempts: 8, backoffMs: 1, maxBackoffMs: 20 },
      ...extra,
      test: {
        packTargetBytes: 128 * 1024,
        indexEveryPacks: 2,
        chunkLists: { threshold: 1, size: 2 },
        ...extra.test,
      },
    });
  } finally {
    db.close();
    v.lock();
  }
}

// ---- reading the vault back ----

const access = (store: ObjectStore, v: UnlockedVault): VaultAccess => ({
  store,
  keys: v.keys,
  vaultId: v.vaultId,
});

/** "type:id" to the packs the live index files place it in. */
async function liveIndex(store: ObjectStore, v: UnlockedVault): Promise<Map<string, string[]>> {
  const files = new Map<string, IndexFile>();
  for await (const o of store.list("index/")) {
    const name = o.key.slice("index/".length);
    if (!NAME.test(name)) continue;
    const { body } = await store.get(o.key);
    const payload = openEnvelope(body, {
      expectedType: EnvelopeType.Index,
      key: v.keys.meta,
      vaultId: v.vaultId,
      name: o.key,
    });
    files.set(name, parseIndexFile(payload));
  }
  const out = new Map<string, string[]>();
  for (const name of liveIndexNames(files))
    for (const p of files.get(name)!.packs)
      for (const loc of p.chunks) {
        const k = `${loc.type}:${toHex(loc.id)}`;
        const at = out.get(k) ?? [];
        at.push(toHex(p.pack));
        out.set(k, at);
      }
  return out;
}

async function packNames(store: ObjectStore): Promise<Set<string>> {
  const out = new Set<string>();
  for await (const o of store.list("packs/")) {
    const m = /^packs\/([0-9a-f]{2})\/([0-9a-f]{64})$/.exec(o.key);
    if (m && m[2]!.startsWith(m[1]!)) out.add(m[2]!);
  }
  return out;
}

/**
 * Calls `found` with the existing packs that place each tree page, chunk list and data chunk of
 * `snap`; throws InvariantViolation for one that no live index file places in an existing pack.
 */
async function walkSnapshot(
  catalog: VaultCatalog,
  snap: Snapshot,
  index: Map<string, string[]>,
  packs: Set<string>,
  label: string,
  found: (packs: string[]) => void,
): Promise<void> {
  const placed = (type: number, id: Uint8Array) => {
    const at = (index.get(`${type}:${toHex(id)}`) ?? []).filter((p) => packs.has(p));
    if (!at.length)
      throw new InvariantViolation(
        `${label}: chunk ${toHex(id)} (type 0x${type.toString(16)}) is in no live index entry of an existing pack`,
      );
    found(at);
  };
  const load: LoadTreeChunk = (id, type) => {
    placed(type, id);
    return catalog.chunk(id, type);
  };
  const walk = async (pages: readonly Uint8Array[], ancestors: ReadonlySet<string>) => {
    const d = await readDirectory(pages, load, ancestors);
    for (const [i, e] of d.entries.entries()) {
      if (e.kind === "dir") await walk(e.tree!, d.ancestorsFor(i));
      else if (e.kind === "file")
        for (const id of await fileChunkIds(e, load)) placed(EnvelopeType.DataChunk, id);
    }
  };
  for (const r of snap.roots) await walk(r.tree, new Set());
}

// ---- a simulated prune ----

/**
 * What a prune does to the bucket, under an exclusive lock: deletes every pack no snapshot needs,
 * then every index file that names only packs that are gone. Returns how many packs it deleted,
 * or null if another lock kept it out.
 */
async function prune(
  store: ObjectStore,
  v: UnlockedVault,
  device: Uint8Array,
  now: () => number,
  /** Runs once the exclusive lock is held, before anything is deleted. */
  held?: () => Promise<void>,
): Promise<number | null> {
  let lock;
  try {
    lock = await acquireLock(
      { store, meta: v.keys.meta, vaultId: v.vaultId, device, now },
      "exclusive",
      "prune",
      { attempts: 6, backoffMs: 2, maxBackoffMs: 20 },
    );
  } catch (e) {
    if (e instanceof LockedError) return null;
    throw e;
  }
  // A delete that failed may still land later: then the lock stays, to expire, rather than let a
  // backup in while the outcome is open.
  let unsure = false;
  try {
    await held?.();
    const catalog = new VaultCatalog(access(store, v));
    const index = await liveIndex(store, v);
    const packs = await packNames(store);
    const keep = new Set<string>();
    for (const { name, snapshot } of (await catalog.snapshots()).snapshots)
      await walkSnapshot(catalog, snapshot, index, packs, `snapshot ${name}`, (at) =>
        at.forEach((p) => keep.add(p)),
      );
    let deleted = 0;
    for (const p of packs) {
      if (keep.has(p)) continue;
      await lock.verifyHeld();
      unsure = true;
      await store.delete(packKey(p));
      unsure = false;
      deleted++;
    }
    const left = await packNames(store);
    for await (const o of store.list("index/")) {
      const name = o.key.slice("index/".length);
      if (!NAME.test(name)) continue;
      const file = parseIndexFile(
        openEnvelope((await store.get(o.key)).body, {
          expectedType: EnvelopeType.Index,
          key: v.keys.meta,
          vaultId: v.vaultId,
          name: o.key,
        }),
      );
      if (file.packs.every((p) => !left.has(toHex(p.pack)))) {
        await lock.verifyHeld();
        unsure = true;
        await store.delete(indexKey(name));
        unsure = false;
      }
    }
    return deleted;
  } finally {
    if (!unsure) await lock.release().catch(() => {});
  }
}

// ---- the check ----

/**
 * The invariants in the module comment. `reruns` are the clients that back up; `tags` maps each
 * client to the tags of the runs it reported committed.
 */
async function checkBackups(c: CheckApi, reruns: number[]): Promise<void> {
  const { store, ctx } = c;
  expect(
    sha256((await store.get(VAULT_JSON_KEY)).body) === ctx.vaultHash,
    "vault.json changed during a backup",
  );
  // Later, when every lock left by a crash has expired, each device backs up again.
  const later = () => Date.now() + 2 * 60 * MINUTE;
  for (const client of reruns) {
    try {
      await backUp(store, ctx, client, `c${client}:rerun`, { now: later });
    } catch (e) {
      throw new InvariantViolation(
        `client ${client}'s rerun failed: ${(e as Error).name}: ${(e as Error).message}`,
      );
    }
  }

  const v = await (await openVault(store)).unlockWithPassphrase(PASS);
  try {
    const catalog = new VaultCatalog(access(store, v));
    const listing = await catalog.snapshots();
    expect(
      listing.unreadable.length === 0,
      `unreadable snapshots: ${listing.unreadable.map((u) => `${u.name}: ${u.error.message}`).join("; ")}`,
    );
    const index = await liveIndex(store, v);
    const packs = await packNames(store);
    const seen = new Map<string, number>();
    for (const { name, snapshot } of listing.snapshots) {
      const tag = snapshot.tags?.[0];
      expect(tag, `snapshot ${name} has no tag`);
      seen.set(tag, (seen.get(tag) ?? 0) + 1);
      await walkSnapshot(catalog, snapshot, index, packs, `snapshot ${tag}`, () => {});
      const into = mkdtempSync(join(tmpdir(), "nautilus-crash-restore-"));
      try {
        const report = await restoreSnapshot(access(store, v), { snapshot: name, into });
        expect(
          report.failed.length === 0,
          `snapshot ${tag} doesn't restore: ${report.failed.map((f) => `${f.path}: ${f.error}`).join("; ")}`,
        );
        const client = Number(/^c(\d+):/.exec(tag)![1]);
        const src = ctx[`src${client}`] as string;
        const diffs = compareTrees(
          loadTree(expectedPath(ctx, tag)),
          describeTree(join(into, basename(src))),
        );
        expect(diffs.length === 0, `snapshot ${tag} differs from its source: ${diffs.join("; ")}`);
      } finally {
        rmSync(into, { recursive: true, force: true });
      }
    }
    for (const [tag, n] of seen) expect(n === 1, `${n} snapshots for run ${tag}`);
    for (const o of c.outcomes)
      for (const r of o.reports)
        if (typeof r.committed === "string")
          expect(seen.has(r.committed), `run ${r.committed} reported committed, has no snapshot`);
    for (const client of reruns)
      expect(seen.has(`c${client}:rerun`), `client ${client}'s rerun committed no snapshot`);
  } finally {
    v.lock();
  }
}

/** Runs a backup and reports it committed. */
async function committedBackup(
  store: ObjectStore,
  ctx: Ctx,
  client: number,
  tag: string,
  report: (d: Ctx) => void,
  extra?: Partial<BackupOptions>,
): Promise<void> {
  await backUp(store, ctx, client, tag, extra);
  report({ committed: tag });
}

// ---- scenarios ----

/** Coordination between clients, through files: the store's operations are the ones under test. */
const mark = (ctx: Ctx, name: string) => writeFileSync(join(ctx.dir as string, `mark-${name}`), "");
const marked = (ctx: Ctx, name: string) => existsSync(join(ctx.dir as string, `mark-${name}`));
/** Waits up to `ms` for any of `names`; true if one appeared. */
async function waitFor(ctx: Ctx, names: string[], ms: number): Promise<boolean> {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(5))
    if (names.some((n) => marked(ctx, n))) return true;
  return false;
}

export const backupScenarios: Record<string, Scenario> = {
  "backup-run": {
    name: "backup-run",
    description: "One device backs up a folder.",
    clients: 1,
    setup: (store) => setupBackup(store, 1),
    teardown,
    async run({ store, ctx, client, report }) {
      await committedBackup(store, ctx, client, `c${client}:run`, report);
    },
    check: (c) => checkBackups(c, [0]),
  },

  "backup-resume": {
    name: "backup-resume",
    description: "One device backs up, changes its folder and backs up again; then reruns.",
    clients: 1,
    setup: (store) => setupBackup(store, 1),
    teardown,
    async run({ store, ctx, client, report }) {
      await committedBackup(store, ctx, client, `c${client}:r1`, report);
      mutateSource(ctx[`src${client}`] as string, 1);
      await committedBackup(store, ctx, client, `c${client}:r2`, report);
    },
    check: (c) => checkBackups(c, [0]),
  },

  "backup-concurrent": {
    name: "backup-concurrent",
    description: "Two devices back up into one vault at once, twice each.",
    clients: 2,
    setup: (store) => setupBackup(store, 2),
    teardown,
    async run({ store, ctx, client, report }) {
      await committedBackup(store, ctx, client, `c${client}:r1`, report);
      mutateSource(ctx[`src${client}`] as string, 1);
      await committedBackup(store, ctx, client, `c${client}:r2`, report);
    },
    check: (c) => checkBackups(c, [0, 1]),
  },

  "backup-lock-expiry": {
    name: "backup-lock-expiry",
    description:
      "A device is paused past its lock's expiry after uploading; meanwhile a prune deletes its packs.",
    clients: 2,
    // The backup must notice its packs went while its lock was lost, and stop.
    allowedErrors: ["NautilusError", "LockLostError", "LockedError"],
    setup: (store) => setupBackup(store, 1),
    teardown,
    async run({ store, ctx, client, report }) {
      if (client === 0) {
        // Its clock jumps 45 minutes at the pause: the lock (30 minutes) has expired, by its own
        // clock and, with clock slack (10 minutes), by everyone else's.
        let shift = 0;
        try {
          await committedBackup(store, ctx, 0, "c0:run", report, {
            now: () => Date.now() + shift,
            test: {
              hook: async (step) => {
                if (step !== "uploaded") return;
                shift = 45 * MINUTE;
                mark(ctx, "paused");
                // Asleep until the prune is done (or failed), or long enough for it to have been.
                await waitFor(ctx, ["pruned", "pruner-gone"], 10_000);
              },
            },
          });
        } finally {
          mark(ctx, "backup-gone"); // in-process; a killed process writes nothing
        }
        return;
      }
      // The prune runs on a device whose clock agrees with the sleeper's after the pause.
      try {
        const v = await (await openVault(store)).unlockWithPassphrase(PASS);
        try {
          await waitFor(ctx, ["paused", "backup-gone"], 5_000);
          if (!marked(ctx, "paused")) return;
          const deleted = await prune(store, v, DEVICES[1]!, () => Date.now() + 45 * MINUTE);
          report({ pruned: deleted ?? -1 });
          mark(ctx, "pruned");
        } finally {
          v.lock();
        }
      } finally {
        mark(ctx, "pruner-gone");
      }
    },
    check: (c) => checkBackups(c, [0]),
  },

  "backup-under-exclusive": {
    name: "backup-under-exclusive",
    description:
      "A prune holds the exclusive lock, with packs and index files of an earlier failed run in the bucket: a backup is kept out, then backs up once the prune is done.",
    clients: 2,
    allowedErrors: ["LockedError"],
    async setup(store) {
      const ctx = await setupBackup(store, 1);
      try {
        // An earlier run of this device that stopped after its index files: packs no snapshot
        // names, which its state database knows as stored.
        await backUp(store, ctx, 0, "c0:failed", {
          test: {
            hook: (step) => {
              if (step === "indexed") throw new Error("stopped after indexing");
            },
          },
        }).then(
          () => {
            throw new Error("the setup run committed");
          },
          (e: Error) => {
            if (e.message !== "stopped after indexing") throw e;
          },
        );
        return ctx;
      } catch (e) {
        teardown(ctx);
        throw e;
      }
    },
    teardown,
    async run({ store, ctx, client, report }) {
      if (client === 0) {
        await waitFor(ctx, ["locked", "pruner-gone"], 10_000);
        // While the prune holds its lock: kept out (unless the prune already stopped).
        try {
          await committedBackup(store, ctx, 0, "c0:first", report, {
            lock: { attempts: 2, backoffMs: 1, maxBackoffMs: 1 },
          });
        } catch (e) {
          if ((e as Error).name !== "LockedError") throw e;
          report({ keptOut: true });
        } finally {
          mark(ctx, "tried");
        }
        // Once the prune is done, against a bucket without the packs the state database knows.
        await waitFor(ctx, ["pruned", "pruner-gone"], 10_000);
        await committedBackup(store, ctx, 0, "c0:run", report);
        return;
      }
      try {
        const v = await (await openVault(store)).unlockWithPassphrase(PASS);
        try {
          const deleted = await prune(store, v, DEVICES[1]!, Date.now, async () => {
            mark(ctx, "locked");
            // Holds the lock while the backup tries for it.
            await waitFor(ctx, ["tried"], 2_000);
          });
          report({ pruned: deleted ?? -1 });
          mark(ctx, "pruned");
        } finally {
          v.lock();
        }
      } finally {
        mark(ctx, "pruner-gone");
      }
    },
    check: (c) => checkBackups(c, [0]),
  },
};
