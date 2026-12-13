import { afterEach, describe, expect, it, vi } from "vitest";
import {
  acquireLock,
  cborEncode,
  EnvelopeType,
  HeldLock,
  sealEnvelope,
  deriveSubkeys,
  listLocks,
  LOCK_CLOCK_SLACK_MS,
  LOCK_TTL_MS,
  LockedError,
  MemoryStore,
  randomBytes,
  SecretKey,
  type LockOptions,
} from "../src/index.js";
import { errorName } from "./helpers.js";

const { meta } = deriveSubkeys(SecretKey.random());
const vaultId = randomBytes(16);

/** Options for one device sharing `store` and a clock. */
function device(store: MemoryStore, clock: { t: number }, extra: Partial<LockOptions> = {}) {
  const waits: number[] = [];
  const o: LockOptions = {
    store,
    meta,
    vaultId,
    device: randomBytes(16),
    now: () => clock.t,
    sleep: async (ms) => {
      waits.push(ms);
    },
    random: () => 0,
    ...extra,
  };
  return { o, waits };
}

async function lockKeys(store: MemoryStore) {
  const keys: string[] = [];
  for await (const i of store.list("locks/")) keys.push(i.key);
  return keys;
}

afterEach(() => {
  vi.useRealTimers();
});

describe("locks (spec §11.4)", () => {
  it("is lost, not renewed, when a refresh's write lands after the lock expired", async () => {
    // The write waits out a network outage longer than the lock lasts (a retrying store).
    const store = new MemoryStore();
    const clock = { t: 0 };
    const held = await acquireLock(device(store, clock).o, "shared", "backup");
    const put = store.putIfAbsent.bind(store);
    store.putIfAbsent = async (k, b, o) => {
      clock.t += LOCK_TTL_MS + 1;
      return put(k, b, o);
    };
    await expect(held.refresh()).rejects.toThrow(/expired while it was being refreshed/);
    expect(held.lost).toBe(true);
    store.putIfAbsent = put;
    await held.release().catch(() => {});
  });

  it("lets backups share, and keeps prune out while one runs", async () => {
    const store = new MemoryStore();
    const clock = { t: 1_000_000 };
    const a = device(store, clock);
    const b = device(store, clock);
    const c = device(store, clock);
    const l1 = await acquireLock(a.o, "shared", "backup");
    const l2 = await acquireLock(b.o, "shared", "backup");
    expect(await lockKeys(store)).toHaveLength(2);
    const e = await acquireLock(c.o, "exclusive", "prune", { attempts: 3 }).catch((x) => x);
    expect(e).toBeInstanceOf(LockedError);
    expect((e as LockedError).holders).toHaveLength(2);
    expect((e as Error).message).toMatch(
      /shared lock locks\/[0-9a-f]{64} for backup by device [0-9a-f]{32}, until /,
    );
    // It removed its own object each time and backed off, doubling.
    expect(await lockKeys(store)).toHaveLength(2);
    expect(c.waits).toEqual([5_000, 10_000]);
    await l1.release();
    await l2.release();
    const x = await acquireLock(c.o, "exclusive", "prune");
    // And while prune holds its lock, backups wait.
    expect(await errorName(() => acquireLock(a.o, "shared", "backup", { attempts: 1 }))).toBe(
      "LockedError",
    );
    await x.release();
    expect(await lockKeys(store)).toEqual([]);
  });

  it("takes the lock once the holder lets go during the backoff", async () => {
    const store = new MemoryStore();
    const clock = { t: 0 };
    const prune = await acquireLock(device(store, clock).o, "exclusive", "prune");
    const b = device(store, clock, {
      sleep: async () => {
        await prune.release();
      },
    });
    const held = await acquireLock(b.o, "shared", "backup");
    expect(await lockKeys(store)).toEqual([held.key]);
  });

  it("counts another device's lock until it expires plus the clock slack", async () => {
    const store = new MemoryStore();
    const clock = { t: 0 };
    await acquireLock(device(store, clock).o, "shared", "backup"); // never released: a crash
    const prune = device(store, clock);
    clock.t = LOCK_TTL_MS + LOCK_CLOCK_SLACK_MS - 1;
    expect(await errorName(() => acquireLock(prune.o, "exclusive", "prune", { attempts: 1 }))).toBe(
      "LockedError",
    );
    clock.t = LOCK_TTL_MS + LOCK_CLOCK_SLACK_MS;
    await acquireLock(prune.o, "exclusive", "prune");
  });

  it("treats a lock it can't read as a held exclusive lock", async () => {
    const store = new MemoryStore();
    const clock = { t: 0 };
    await store.putIfAbsent(`locks/${"ab".repeat(32)}`, randomBytes(100));
    for (const kind of ["shared", "exclusive"] as const) {
      const e = await acquireLock(device(store, clock).o, kind, "backup", { attempts: 1 }).catch(
        (x: Error) => x,
      );
      expect(e).toBeInstanceOf(LockedError);
      expect((e as Error).message).toMatch(/unreadable lock locks\/abab/);
    }
    // Even long after: nothing says when it would expire.
    clock.t = 10 * LOCK_TTL_MS;
    expect(
      await errorName(() =>
        acquireLock(device(store, clock).o, "shared", "backup", { attempts: 1 }),
      ),
    ).toBe("LockedError");
    // A lock from another vault (sealed under other keys) counts the same.
    const other = new MemoryStore();
    const foreign = device(other, clock, { meta: deriveSubkeys(SecretKey.random()).meta });
    const f = await acquireLock(foreign.o, "shared", "backup");
    await store.putIfAbsent(f.key, other.peek(f.key)!);
    const found = await listLocks(device(store, clock).o);
    expect(found.filter((h) => !h.lock)).toHaveLength(2);
  });

  it("refreshes by writing a new lock before deleting the old one", async () => {
    const store = new MemoryStore();
    const clock = { t: 0 };
    const d = device(store, clock);
    const held = await acquireLock(d.o, "shared", "backup");
    const first = held.key;
    const deletes: string[] = [];
    const del = store.delete.bind(store);
    store.delete = async (k) => {
      // When the old object goes, the new one is already there.
      expect((await lockKeys(store)).length).toBe(2);
      deletes.push(k);
      return del(k);
    };
    clock.t = 5 * 60_000;
    await held.refresh();
    expect(deletes).toEqual([first]);
    expect(held.key).not.toBe(first);
    expect(held.lock.expires).toBe(clock.t + LOCK_TTL_MS);
    expect(await lockKeys(store)).toEqual([held.key]);
    store.delete = del;
    // Two refreshes at once write one new object, not two.
    await Promise.all([held.refresh(), held.refresh()]);
    expect(await lockKeys(store)).toHaveLength(1);
  });

  it("refreshes on a timer until released", async () => {
    vi.useFakeTimers();
    const store = new MemoryStore();
    const clock = { t: 0 };
    const held = await acquireLock(device(store, clock).o, "shared", "backup");
    const first = held.key;
    held.startRefreshing();
    await vi.advanceTimersByTimeAsync(5 * 60_000);
    expect(held.key).not.toBe(first);
    expect(held.refreshError).toBeUndefined();
    await held.release();
    await vi.advanceTimersByTimeAsync(20 * 60_000);
    expect(await lockKeys(store)).toEqual([]);
  });

  it("verifyHeld fails once the object is gone or expired by our own clock", async () => {
    const store = new MemoryStore();
    const clock = { t: 0 };
    const held = await acquireLock(device(store, clock).o, "shared", "backup");
    await held.verifyHeld();
    clock.t = LOCK_TTL_MS; // our own clock: no slack for ourselves
    expect(await errorName(() => held.verifyHeld())).toBe("LockLostError");
    expect(await errorName(() => held.refresh())).toBe("LockLostError");
    clock.t = 0;
    await store.delete(held.key); // prune decided our lock had expired, and took over
    expect(await errorName(() => held.verifyHeld())).toBe("LockLostError");
    await held.release();
    expect(await errorName(() => held.verifyHeld())).toBe("LockLostError");
  });

  it("never lets an exclusive lock hold alongside another lock, whatever the interleaving", async () => {
    for (let run = 0; run < 40; run++) {
      const store = new MemoryStore();
      const clock = { t: 0 };
      // Random delays reorder the two processes' writes and listings.
      const jitter = () => new Promise<void>((r) => setTimeout(r, Math.floor(Math.random() * 3)));
      const wrap = (s: MemoryStore): MemoryStore =>
        new Proxy(s, {
          get(target, prop, recv) {
            const v = Reflect.get(target, prop, recv) as unknown;
            if (typeof v !== "function") return v;
            if (prop === "list")
              return (...args: unknown[]) =>
                (async function* () {
                  await jitter();
                  yield* (v as (...a: unknown[]) => AsyncIterable<unknown>).apply(target, args);
                })();
            return async (...args: unknown[]) => {
              await jitter();
              return (v as (...a: unknown[]) => unknown).apply(target, args);
            };
          },
        });
      const p = acquireLock(device(wrap(store), clock).o, "exclusive", "prune", { attempts: 1 });
      const b = acquireLock(device(wrap(store), clock).o, "shared", "backup", { attempts: 1 });
      const [rp, rb] = await Promise.allSettled([p, b]);
      expect(rp.status === "fulfilled" && rb.status === "fulfilled").toBe(false);
    }
  });
  it("only objects it can't read count as unreadable; failed requests propagate", async () => {
    const store = new MemoryStore();
    const clock = { t: 0 };
    await acquireLock(device(store, clock).o, "shared", "backup");
    const get = store.get.bind(store);
    store.get = async () => {
      throw new Error("socket hang up");
    };
    const b = device(store, clock);
    await expect(acquireLock(b.o, "shared", "backup")).rejects.toThrow(/socket hang up/);
    store.get = get;
    expect(await lockKeys(store)).toHaveLength(1); // it removed its own object
  });

  it("honours the expiry of a lock from a newer client", async () => {
    const store = new MemoryStore();
    const clock = { t: 0 };
    const key = `locks/${"cd".repeat(32)}`;
    const payload = cborEncode({ v: 1, kind: "shared-ish", expires: LOCK_TTL_MS, future: true });
    await store.putIfAbsent(
      key,
      sealEnvelope({ type: EnvelopeType.Lock, key: meta, vaultId, name: key, payload }),
    );
    const [h] = await listLocks(device(store, clock).o);
    expect(h).toMatchObject({ key, expires: LOCK_TTL_MS });
    const e = await acquireLock(device(store, clock).o, "shared", "backup", { attempts: 1 }).catch(
      (x: Error) => x,
    );
    expect((e as Error).message).toMatch(/from a newer client, until/);
    clock.t = LOCK_TTL_MS + LOCK_CLOCK_SLACK_MS;
    await acquireLock(device(store, clock).o, "exclusive", "prune");
  });

  it("says an unreadable lock is safe to delete when no newer client runs", async () => {
    const store = new MemoryStore();
    await store.putIfAbsent(`locks/${"ef".repeat(32)}`, randomBytes(100));
    const e = await acquireLock(device(store, { t: 0 }).o, "shared", "backup", {
      attempts: 1,
    }).catch((x: Error) => x);
    expect((e as Error).message).toMatch(/never expires: if no newer .* safe to delete/);
  });

  it("cleans up a lock write whose outcome is unknown", async () => {
    const store = new MemoryStore();
    const put = store.putIfAbsent.bind(store);
    store.putIfAbsent = async (k, b) => {
      await put(k, b); // it happened, but the reply was lost
      throw new Error("timeout");
    };
    await expect(acquireLock(device(store, { t: 0 }).o, "shared", "backup")).rejects.toThrow(
      /timeout/,
    );
    expect(await lockKeys(store)).toEqual([]);
  });

  it("keeps backing off if it can't delete its own object after a conflict", async () => {
    const store = new MemoryStore();
    const clock = { t: 0 };
    await acquireLock(device(store, clock).o, "exclusive", "prune");
    const del = store.delete.bind(store);
    store.delete = async () => {
      throw new Error("throttled");
    };
    const b = device(store, clock);
    expect(await errorName(() => acquireLock(b.o, "shared", "backup", { attempts: 3 }))).toBe(
      "LockedError",
    );
    expect(b.waits).toHaveLength(2);
    store.delete = del;
  });

  it("release waits for a refresh in flight and leaves no object behind", async () => {
    const store = new MemoryStore();
    const clock = { t: 0 };
    const held = await acquireLock(device(store, clock).o, "shared", "backup");
    const put = store.putIfAbsent.bind(store);
    let go!: () => void;
    const gate = new Promise<void>((r) => (go = r));
    let entered!: () => void;
    const inPut = new Promise<void>((r) => (entered = r));
    store.putIfAbsent = async (k, b) => {
      entered();
      await gate;
      return put(k, b);
    };
    const r = held.refresh().catch((x: Error) => x);
    await inPut;
    const rel = held.release();
    go();
    await rel;
    expect(await r).toBeInstanceOf(Error);
    expect(((await r) as Error).name).toBe("LockLostError");
    expect(await lockKeys(store)).toEqual([]);
  });

  it("verifyHeld during a refresh checks the new object", async () => {
    const store = new MemoryStore();
    const clock = { t: 0 };
    const held = await acquireLock(device(store, clock).o, "shared", "backup");
    const r = held.refresh();
    await held.verifyHeld();
    await r;
    await held.verifyHeld();
    expect(held.lost).toBe(false);
  });

  it("a refresh that finds the old object gone gives up the lock", async () => {
    const store = new MemoryStore();
    const clock = { t: 0 };
    const held = await acquireLock(device(store, clock).o, "shared", "backup");
    const old = held.key;
    const put = store.putIfAbsent.bind(store);
    store.putIfAbsent = async (k, b) => {
      await store.delete(old); // deleted by someone else between the check and the write
      return put(k, b);
    };
    expect(await errorName(() => held.refresh())).toBe("LockLostError");
    expect(held.lost).toBe(true);
    expect(await lockKeys(store)).toEqual([]);
  });

  it("retries deleting an old object a refresh couldn't remove", async () => {
    const store = new MemoryStore();
    const clock = { t: 0 };
    const held = await acquireLock(device(store, clock).o, "shared", "backup");
    const del = store.delete.bind(store);
    let fail = true;
    store.delete = async (k) => {
      if (fail) throw new Error("throttled");
      return del(k);
    };
    await held.refresh(); // the lock is fine: not a refresh failure
    expect(await lockKeys(store)).toHaveLength(2);
    fail = false;
    await held.refresh();
    expect(await lockKeys(store)).toEqual([held.key]);
    fail = true;
    await held.refresh();
    // A release that can't delete can be retried.
    await expect(held.release()).rejects.toThrow(/throttled/);
    fail = false;
    await held.release();
    expect(await lockKeys(store)).toEqual([]);
  });

  it("stops the timer once the lock is lost", async () => {
    vi.useFakeTimers();
    const store = new MemoryStore();
    const clock = { t: 0 };
    const held = await acquireLock(device(store, clock).o, "shared", "backup");
    held.startRefreshing();
    await store.delete(held.key);
    await vi.advanceTimersByTimeAsync(5 * 60_000);
    expect(held.lost).toBe(true);
    expect(held.refreshError?.name).toBe("LockLostError");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("can't be constructed outside acquireLock", () => {
    const Ctor = HeldLock as unknown as new (...a: unknown[]) => unknown;
    expect(() => new Ctor(Symbol("HeldLock"), {}, "k", {})).toThrow(/acquireLock/);
  });

  it("lets exactly one of two exclusive acquirers in, and ends with only its lock", async () => {
    for (let run = 0; run < 15; run++) {
      const store = new MemoryStore();
      const clock = { t: 0 };
      const jitter = () => new Promise<void>((r) => setTimeout(r, Math.floor(Math.random() * 3)));
      const wrap = (s: MemoryStore): MemoryStore =>
        new Proxy(s, {
          get(target, prop, recv) {
            const v = Reflect.get(target, prop, recv) as unknown;
            if (typeof v !== "function") return v;
            if (prop === "list")
              return (...args: unknown[]) =>
                (async function* () {
                  await jitter();
                  yield* (v as (...a: unknown[]) => AsyncIterable<unknown>).apply(target, args);
                })();
            return async (...args: unknown[]) => {
              await jitter();
              return (v as (...a: unknown[]) => unknown).apply(target, args);
            };
          },
        });
      // Backoff longer than a round trip, as in use: tighter, two acquirers can keep colliding,
      // and on a loaded runner (macOS CI) twelve tries of at most 40 ms once all collided. The
      // loser retries until it gives up, so its schedule (about 1.5 s here) sets each run's time.
      const opts = { attempts: 15, backoffMs: 5, maxBackoffMs: 100 };
      const mk = () =>
        device(wrap(store), clock, {
          random: Math.random,
          sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
        }).o;
      const results = await Promise.allSettled([
        acquireLock(mk(), "exclusive", "prune", opts),
        acquireLock(mk(), "exclusive", "repack", opts),
      ]);
      const won = results.filter((r) => r.status === "fulfilled");
      // Safety: never both. Liveness: with backoff and jitter, one gets in.
      expect(won).toHaveLength(1);
      const held = won.map((r) => (r as PromiseFulfilledResult<HeldLock>).value);
      expect(await lockKeys(store)).toEqual(held.map((h) => h.key));
      for (const h of held) await h.release();
    }
  }, 120_000);
});
