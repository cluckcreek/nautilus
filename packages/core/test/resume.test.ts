/**
 * M1-10: transient storage errors are retried (a lost network pauses a run), a run that stops
 * leaves its closed packs for the next to upload and index, and a wake from sleep checks the lock.
 */
import type { S3Client } from "@aws-sdk/client-s3";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir, uptime } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ARGON2_TEST_PARAMS,
  ConflictError,
  createVault,
  MemoryStore,
  NautilusError,
  newDeviceId,
  randomBytes,
  RequestRefusedError,
  restoreSnapshot,
  RetryingStore,
  runBackup,
  S3Store,
  StateDb,
  TransientError,
  type BackupOptions,
  type BackupPhase,
  type ObjectStore,
} from "../src/index.js";

const tmp = (p: string) => mkdtempSync(join(tmpdir(), p));
const noSleep = { sleep: async () => {}, random: () => 0 };

/** `store` with a hook in front of every call: it may throw instead of letting the call through. */
function intercept(
  store: ObjectStore,
  before: (op: string, key: string) => void | Promise<void>,
  after?: (op: string, key: string) => void | Promise<void>,
): ObjectStore {
  const wrap =
    <A extends unknown[], R>(op: string, f: (key: string, ...a: A) => Promise<R>) =>
    async (key: string, ...a: A): Promise<R> => {
      await before(op, key);
      const r = await f(key, ...a);
      await after?.(op, key);
      return r;
    };
  return {
    get: wrap("get", (k, o) => store.get(k, o)),
    getRange: wrap("getRange", (k, r: Parameters<ObjectStore["getRange"]>[1]) =>
      store.getRange(k, r),
    ),
    head: wrap("head", (k) => store.head(k)),
    putIfAbsent: wrap("putIfAbsent", (k, b: Uint8Array, o) => store.putIfAbsent(k, b, o)),
    putIfMatch: wrap("putIfMatch", (k, b: Uint8Array, e: string, o) =>
      store.putIfMatch(k, b, e, o),
    ),
    list: (prefix, o) =>
      (async function* () {
        await before("list", prefix);
        yield* store.list(prefix, o);
      })(),
    delete: wrap("delete", (k) => store.delete(k)),
  };
}

describe("RetryingStore", () => {
  it("tries again after transient errors, with growing jittered waits, and says so", async () => {
    const store = new MemoryStore();
    await store.putIfAbsent("k", Buffer.from("v"));
    let fail = 3;
    const flaky = intercept(store, () => {
      if (fail-- > 0) throw new TransientError("network down");
    });
    const waits: number[] = [];
    let recovered = 0;
    const r = new RetryingStore(flaky, {
      baseMs: 100,
      maxMs: 300,
      sleep: async (ms) => void waits.push(ms),
      random: () => 0.5,
      onRecovered: () => recovered++,
    });
    expect((await r.get("k")).body.toString()).toBe("v");
    // 100, 200, 300 (capped), each between half and all of it.
    expect(waits).toEqual([75, 150, 225]);
    expect(recovered).toBe(1);
  });

  it("passes other errors through at once, and stops at `attempts`", async () => {
    let calls = 0;
    const refused = intercept(new MemoryStore(), () => {
      calls++;
      throw new RequestRefusedError("403");
    });
    await expect(new RetryingStore(refused, noSleep).get("k")).rejects.toThrow(RequestRefusedError);
    expect(calls).toBe(1);
    calls = 0;
    const down = intercept(new MemoryStore(), () => {
      calls++;
      throw new TransientError("down");
    });
    await expect(new RetryingStore(down, { ...noSleep, attempts: 4 }).head("k")).rejects.toThrow(
      TransientError,
    );
    expect(calls).toBe(4);
  });

  it("stops waiting when cancelled", async () => {
    const down = intercept(new MemoryStore(), () => {
      throw new TransientError("down");
    });
    const ac = new AbortController();
    const r = new RetryingStore(down, { signal: ac.signal, baseMs: 60_000 });
    const p = r.head("k");
    setTimeout(() => ac.abort(new Error("cancelled")), 10);
    await expect(p).rejects.toThrow("cancelled");
  });

  it("counts a creation whose response was lost as done if the same bytes are there", async () => {
    const store = new MemoryStore();
    let lose = true;
    const lossy = intercept(
      store,
      () => {},
      (op) => {
        if (op === "putIfAbsent" && lose) {
          lose = false;
          throw new TransientError("connection reset after the request was sent");
        }
      },
    );
    const r = new RetryingStore(lossy, noSleep);
    await r.putIfAbsent("a", Buffer.from("mine"));
    expect((await store.get("a")).body.toString()).toBe("mine");
    // Someone else's bytes there: still a conflict.
    await store.putIfAbsent("b", Buffer.from("theirs"));
    lose = true;
    const lossy2 = intercept(store, () => {
      if (lose) {
        lose = false;
        throw new TransientError("timeout");
      }
    });
    await expect(
      new RetryingStore(lossy2, noSleep).putIfAbsent("b", Buffer.from("mine")),
    ).rejects.toThrow(ConflictError);
    // Without an earlier failure a conflict is just a conflict.
    await expect(
      new RetryingStore(store, noSleep).putIfAbsent("a", Buffer.from("mine")),
    ).rejects.toThrow(ConflictError);
  });

  it("tries a creation again when an earlier try is still in progress (409, nothing there yet)", async () => {
    const store = new MemoryStore();
    let n = 0;
    const s = intercept(store, (op) => {
      if (op !== "putIfAbsent") return;
      n++;
      if (n === 1) throw new TransientError("timeout");
      if (n === 2) throw new ConflictError("ConditionalRequestConflict");
    });
    await new RetryingStore(s, noSleep).putIfAbsent("k", Buffer.from("v"));
    expect((await store.get("k")).body.toString()).toBe("v");
    expect(n).toBe(3);
  });

  it("resumes a listing that fails part way, without repeating or skipping keys", async () => {
    const store = new MemoryStore();
    const keys = Array.from({ length: 2500 }, (_, i) => `x/${String(i).padStart(5, "0")}`);
    for (const k of keys) await store.putIfAbsent(k, Buffer.from(k));
    let n = 0;
    const flaky: ObjectStore = {
      ...store,
      get: (k, o) => store.get(k, o),
      getRange: (k, r) => store.getRange(k, r),
      head: (k) => store.head(k),
      putIfAbsent: (k, b, o) => store.putIfAbsent(k, b, o),
      putIfMatch: (k, b, e, o) => store.putIfMatch(k, b, e, o),
      delete: (k) => store.delete(k),
      list: (p, o) =>
        (async function* () {
          for await (const i of store.list(p, o)) {
            if (++n % 700 === 0) throw new TransientError("connection reset mid-listing");
            yield i;
          }
        })(),
    };
    const got: string[] = [];
    for await (const i of new RetryingStore(flaky, noSleep).list("x/")) got.push(i.key);
    expect(got).toEqual(keys);
  });
});

describe("S3Store errors", () => {
  const failing = (e: object) =>
    new S3Store({
      bucket: "b",
      region: "us-east-1",
      client: {
        send: async () => {
          throw Object.assign(new Error("x"), e);
        },
      } as unknown as S3Client,
    });
  it("are transient without an answer, on 5xx, 408 and 429", async () => {
    for (const e of [
      { name: "TimeoutError", $metadata: {} },
      { name: "ECONNRESET" },
      { name: "InternalError", $metadata: { httpStatusCode: 500, attempts: 3 } },
      { name: "SlowDown", $metadata: { httpStatusCode: 503, attempts: 3 } },
      { name: "RequestTimeout", $metadata: { httpStatusCode: 408, attempts: 1 } },
      { name: "TooManyRequests", $metadata: { httpStatusCode: 429, attempts: 1 } },
    ])
      await expect(failing(e).head("k"), e.name).rejects.toThrow(TransientError);
  });
  it("are not transient when no request was sent (credentials)", async () => {
    const err = await failing({ name: "CredentialsProviderError" })
      .head("k")
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NautilusError);
    expect(err).not.toBeInstanceOf(TransientError);
  });
  it("are not transient for a refusal", async () => {
    const err = await failing({
      name: "AccessDenied",
      $metadata: { httpStatusCode: 403, attempts: 1 },
    })
      .head("k")
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(RequestRefusedError);
    const later = await failing({
      name: "AccessDenied",
      $metadata: { httpStatusCode: 403, attempts: 2 },
    })
      .head("k")
      .catch((e: unknown) => e);
    expect(later).toBeInstanceOf(NautilusError);
    expect(later).not.toBeInstanceOf(TransientError);
  });
});

/** A vault, a device, a state database and a folder of a few packs' worth. */
async function setup() {
  const store = new MemoryStore();
  const { vault } = await createVault({ store, passphrase: "pw", kdf: ARGON2_TEST_PARAMS });
  const device = newDeviceId();
  await vault.updateBody((b) => {
    b.devices.push({ id: device, name: "Laptop", pub: Buffer.alloc(32, 1), added: 1 });
  });
  const base = tmp("nautilus-resume-");
  const src = join(base, "Documents");
  mkdirSync(join(src, "a"), { recursive: true });
  mkdirSync(join(src, "b"));
  const spoolDir = join(base, "spool");
  mkdirSync(spoolDir);
  for (let i = 0; i < 6; i++)
    writeFileSync(join(src, i < 3 ? "a" : "b", `f${i}`), randomBytes(700_000));
  const dbPath = join(base, "state.db");
  const { db } = StateDb.open(dbPath, { vaultId: vault.vaultId });
  const root = db.addRoot(Buffer.from(src));
  const run = (o: Partial<BackupOptions> & { store?: ObjectStore } = {}) =>
    runBackup(vault, o.store ?? store, db, [root], {
      device,
      spoolDir,
      excludedPaths: [],
      retry: { baseMs: 1, maxMs: 2 },
      ...o,
      test: { packTargetBytes: 512 * 1024, ...o.test },
    });
  const restored = async (snapshot: string) => {
    const into = tmp("nautilus-resume-restore-");
    const report = await restoreSnapshot(
      { store, keys: vault.keys, vaultId: vault.vaultId },
      { snapshot, into },
    );
    expect(report.failed).toEqual([]);
    const out: Record<string, string> = {};
    for (const d of ["a", "b"])
      for (const f of readdirSync(join(into, "Documents", d)))
        out[`${d}/${f}`] = readFileSync(join(into, "Documents", d, f)).toString("base64");
    return out;
  };
  const source = () => {
    const out: Record<string, string> = {};
    for (const d of ["a", "b"])
      for (const f of readdirSync(join(src, d)))
        out[`${d}/${f}`] = readFileSync(join(src, d, f)).toString("base64");
    return out;
  };
  /** Keys written under `prefix` while `f` runs. */
  const puts = (prefix: string) => {
    const seen: string[] = [];
    const s = intercept(store, (op, key) => {
      if (op === "putIfAbsent" && key.startsWith(prefix)) seen.push(key);
    });
    return { store: s, seen };
  };
  return { store, vault, db, dbPath, spoolDir, src, run, restored, source, puts };
}

describe("resumable runs (M1-10)", () => {
  it("indexes the packs a stopped run uploaded, and doesn't read or upload those files again", async () => {
    const t = await setup();
    await expect(
      t.run({
        test: {
          hook: (step) => {
            if (step === "uploaded") throw new Error("quit before indexing");
          },
        },
      }),
    ).rejects.toThrow("quit before indexing");
    expect(t.db.unindexedPacks().length).toBeGreaterThan(0);
    const packs = t.puts("packs/");
    const r = await t.run({ store: packs.store });
    expect(t.db.unindexedPacks()).toEqual([]);
    // The data packs were there; at most the tree pages are new.
    expect(packs.seen.length).toBeLessThanOrEqual(1);
    expect(r.stats.newBytes).toBeLessThan(100_000);
    expect(await t.restored(r.snapshot)).toEqual(t.source());
  });

  it("uploads the packs a stopped run left in the spool, from the spool", async () => {
    const t = await setup();
    // Uploads fail (not transiently) after the first pack: the rest stay in the spool.
    let packsUp = 0;
    const failing = intercept(t.store, (op, key) => {
      if (op === "putIfAbsent" && key.startsWith("packs/") && ++packsUp > 1)
        throw new RequestRefusedError("403: quota");
    });
    await expect(t.run({ store: failing })).rejects.toThrow("quota");
    const left = readdirSync(t.spoolDir).filter((n) => n.endsWith(".pack"));
    expect(left.length).toBeGreaterThan(0);
    expect(t.db.spooledPacks().map((p) => p.spoolPath)).toEqual(
      expect.arrayContaining(left.map((n) => join(t.spoolDir, n))),
    );

    const packs = t.puts("packs/");
    const r = await t.run({ store: packs.store });
    // Every spooled pack went up as it was; nothing new had to be made for the data.
    for (const n of left) expect(packs.seen).toContain(`packs/${n.slice(0, 2)}/${n.slice(0, 64)}`);
    expect(readdirSync(t.spoolDir)).toEqual([]);
    expect(t.db.spooledPacks()).toEqual([]);
    expect(await t.restored(r.snapshot)).toEqual(t.source());
  });

  it("deletes unfinished and damaged spool files, and keeps nothing it can't use", async () => {
    const t = await setup();
    const name = "ab".repeat(32);
    writeFileSync(join(t.spoolDir, `${name}.pack.partial`), "half a pack");
    writeFileSync(join(t.spoolDir, `${"cd".repeat(32)}.pack`), "not a pack at all");
    writeFileSync(join(t.spoolDir, "notes.txt"), "not ours to delete");
    const r = await t.run();
    expect(readdirSync(t.spoolDir)).toEqual(["notes.txt"]);
    expect(await t.restored(r.snapshot)).toEqual(t.source());
  });

  it("runs one at a time per spool folder, taking over from a process that ended", async () => {
    const t = await setup();
    // A run in progress elsewhere (this process stands in for it).
    const booted = Math.round((Date.now() - uptime() * 1000) / 60_000);
    writeFileSync(join(t.spoolDir, "nautilus-run.lock"), `${process.pid} ${booted}`);
    await expect(t.run()).rejects.toThrow(/another backup run/);
    // From before a restart: whoever has that process ID now, taken over.
    writeFileSync(join(t.spoolDir, "nautilus-run.lock"), `${process.pid} ${booted - 600}`);
    await t.run();
    // Left by a process that has ended: taken over.
    writeFileSync(join(t.spoolDir, "nautilus-run.lock"), `999999999 ${booted}`);
    const r = await t.run();
    expect(readdirSync(t.spoolDir)).toEqual([]);
    expect(await t.restored(r.snapshot)).toEqual(t.source());
  });

  it("pauses while storage can't be reached, and carries on when it can", async () => {
    const t = await setup();
    let down = 0;
    let calls = 0;
    // The network goes away for a while in the middle of the run.
    const outage = intercept(t.store, () => {
      if (++calls === 15) down = 25;
      if (down > 0) {
        down--;
        throw new TransientError("getaddrinfo ENOTFOUND");
      }
    });
    const phases: BackupPhase[] = [];
    const r = await t.run({
      store: outage,
      onProgress: (p) => {
        if (phases.at(-1) !== p.phase) phases.push(p.phase);
      },
    });
    expect(phases).toContain("paused");
    expect(phases.indexOf("paused")).toBeLessThan(phases.lastIndexOf("done"));
    expect(phases.at(-1)).toBe("done");
    expect(await t.restored(r.snapshot)).toEqual(t.source());
  });

  it("can be cancelled while paused", async () => {
    const t = await setup();
    const down = intercept(t.store, (op) => {
      if (op !== "get" && op !== "head") throw new TransientError("down");
    });
    const ac = new AbortController();
    await expect(
      t.run({
        store: down,
        signal: ac.signal,
        retry: { baseMs: 5, maxMs: 5 },
        onProgress: (p) => {
          if (p.phase === "paused" && p.retry!.failures >= 3) ac.abort(new Error("user cancelled"));
        },
      }),
    ).rejects.toThrow("user cancelled");
  });

  it("stops a pack upload under way when cancelled, and leaves the pack for the next run", async () => {
    const t = await setup();
    const ac = new AbortController();
    const reason = new Error("metered");
    let started = 0;
    // Pack uploads that would take forever (a slow, capped link) unless their signal stops them.
    const slow: ObjectStore = {
      get: (k, o) => t.store.get(k, o),
      getRange: (k, r) => t.store.getRange(k, r),
      head: (k) => t.store.head(k),
      putIfMatch: (k, b, e, o) => t.store.putIfMatch(k, b, e, o),
      list: (p, o) => t.store.list(p, o),
      delete: (k) => t.store.delete(k),
      putIfAbsent: (k, b, o) => {
        if (!k.startsWith("packs/")) return t.store.putIfAbsent(k, b, o);
        started++;
        queueMicrotask(() => ac.abort(reason));
        return new Promise((_, reject) => {
          const s = o?.signal;
          if (!s) return; // not stoppable: the test times out
          if (s.aborted) reject(s.reason as Error);
          s.addEventListener("abort", () => reject(s.reason as Error), { once: true });
        });
      },
    };
    await expect(t.run({ store: slow, signal: ac.signal })).rejects.toBe(reason);
    expect(started).toBeGreaterThan(0);
    expect(t.db.spooledPacks().length).toBeGreaterThan(0);

    const r = await t.run();
    expect(t.db.spooledPacks()).toEqual([]);
    expect(await t.restored(r.snapshot)).toEqual(t.source());
  }, 20_000);

  it("checks the lock after a wake from sleep, before the next write", async () => {
    const t = await setup();
    const wake = new EventTarget();
    let packs = 0;
    let lockWrites = 0;
    // After the first pack: the computer sleeps, its lock expires and is cleaned away.
    const s = intercept(
      t.store,
      (op, key) => {
        if (op === "putIfAbsent" && key.startsWith("locks/")) lockWrites++;
      },
      async (op, key) => {
        if (op === "putIfAbsent" && key.startsWith("packs/") && ++packs === 1) {
          for await (const l of t.store.list("locks/")) await t.store.delete(l.key);
          wake.dispatchEvent(new Event("wake"));
        }
      },
    );
    const r = await t.run({ store: s, wake });
    expect(lockWrites).toBe(2); // the first lock, and the one taken after the wake
    expect(await t.restored(r.snapshot)).toEqual(t.source());

    // A pack gone while asleep (a prune ran): the run stops at once, before writing more.
    const u = await setup();
    const wake2 = new EventTarget();
    let first: string | undefined;
    let after = 0;
    const s2 = intercept(
      u.store,
      (op, key) => {
        if (first && op === "putIfAbsent" && key.startsWith("packs/")) after++;
      },
      async (op, key) => {
        if (op === "putIfAbsent" && key.startsWith("packs/") && !first) {
          first = key;
          for await (const l of u.store.list("locks/")) await u.store.delete(l.key);
          await u.store.delete(key);
          wake2.dispatchEvent(new Event("wake"));
        }
      },
    );
    await expect(u.run({ store: s2, wake: wake2, uploads: 1 })).rejects.toThrow(/went missing/);
    expect(after).toBeLessThanOrEqual(1); // at most the upload already under way
  });
});
