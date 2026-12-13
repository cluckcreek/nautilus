/**
 * The lock protocol (spec §11.4). Backups take a shared lock, prune and repack an exclusive one.
 * A process writes its own lock object, lists `locks/`, and keeps the lock only if nothing it
 * conflicts with is there; otherwise it removes its object and tries again after a backoff.
 * A holder refreshes every 5 minutes, and checks the lock is still its own right before it
 * commits a snapshot or deletes anything.
 */
import type { SecretKey } from "../crypto/secret.js";
import {
  AuthError,
  ConflictError,
  FormatError,
  NautilusError,
  NotFoundError,
  RequestRefusedError,
  UnsupportedError,
} from "../errors.js";
import { cborDecode, isMap } from "../format/cbor.js";
import { toHex } from "../format/encoding.js";
import { EnvelopeType, openEnvelope, sealEnvelope } from "../format/envelope.js";
import { encodeLock, parseLock, type Lock, type LockKind } from "../format/lock.js";
import { lockKey, randomObjectName } from "../format/names.js";
import type { ObjectStore } from "../store/object-store.js";

const MINUTE = 60_000;
/** Locks last 30 minutes (spec §11.4). */
export const LOCK_TTL_MS = 30 * MINUTE;
/** A holder writes a new lock this often. */
export const LOCK_REFRESH_MS = 5 * MINUTE;
/** Clocks disagree: another device's lock counts until `expires` plus this. */
export const LOCK_CLOCK_SLACK_MS = 10 * MINUTE;
/** verifyHeld wants at least this much of the lock left, so the step it guards can finish. */
export const LOCK_VERIFY_MARGIN_MS = MINUTE;
/** A lock object is tiny; anything bigger isn't one. */
const MAX_LOCK_OBJECT = 64 * 1024;
/** Lock objects read at once. */
const LIST_CONCURRENCY = 8;
/** One lock that never expires already blocks everything: stop reading after this many. */
const MAX_UNREADABLE = 16;

/** Another process holds a lock that conflicts with the one wanted. */
export class LockedError extends NautilusError {
  constructor(
    message: string,
    /** What stood in the way, as found on the last attempt. */
    readonly holders: readonly LockHolder[],
  ) {
    super(message);
  }
}

/** Our lock is gone, or expired by our own clock: whatever it protected must be redone. */
export class LockLostError extends NautilusError {}

/** A lock found in `locks/`. `lock` is undefined when the object couldn't be read. */
export interface LockHolder {
  key: string;
  lock?: Lock;
  /** Why an unreadable lock couldn't be read. */
  error?: string;
  /**
   * For a lock that opens but doesn't parse (a newer client's), its `expires` if readable: it
   * counts as exclusive until then. Absent, an unreadable lock never expires.
   */
  expires?: number;
}

export interface LockOptions {
  store: ObjectStore;
  /** Locks are envelopes under the meta key (spec §6.3). */
  meta: SecretKey;
  vaultId: Uint8Array;
  /** This device's ID, 16 bytes. */
  device: Uint8Array;
  /** Milliseconds since the epoch. */
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  /** In [0, 1), for backoff jitter. */
  random?: () => number;
}

export interface AcquireOptions {
  /** Attempts before giving up with LockedError. */
  attempts?: number;
  /** The first backoff; each later one doubles, up to `maxBackoffMs`, plus up to 50% jitter. */
  backoffMs?: number;
  maxBackoffMs?: number;
}

/** True if `other` stops a lock of `kind` from holding (spec §11.4). */
export function conflicts(kind: LockKind, other: LockHolder, now: number): boolean {
  if (!other.lock) {
    // A lock we can't read might be a future exclusive lock: count it as one. If even its expiry
    // is unreadable, it never expires.
    return other.expires === undefined || other.expires + LOCK_CLOCK_SLACK_MS > now;
  }
  if (other.lock.expires + LOCK_CLOCK_SLACK_MS <= now) return false;
  return kind === "exclusive" || other.lock.kind === "exclusive";
}

/** Errors that mean the object isn't a lock this client can read, rather than a failed request. */
const isUnreadable = (e: unknown) =>
  e instanceof FormatError || e instanceof AuthError || e instanceof UnsupportedError;

async function readLock(o: LockOptions, key: string): Promise<LockHolder | undefined> {
  let body: Uint8Array;
  try {
    ({ body } = await o.store.get(key, { maxBytes: MAX_LOCK_OBJECT }));
  } catch (e) {
    // Released between the listing and the read: not a holder any more.
    if (e instanceof NotFoundError) return undefined;
    if (isUnreadable(e)) return { key, error: (e as Error).message };
    throw e; // a failed request says nothing about the lock
  }
  let payload: Uint8Array;
  try {
    payload = openEnvelope(body, {
      expectedType: EnvelopeType.Lock,
      key: o.meta,
      vaultId: o.vaultId,
      name: key,
    });
  } catch (e) {
    return { key, error: (e as Error).message };
  }
  try {
    return { key, lock: parseLock(payload) };
  } catch (e) {
    // Ours to read, but not a lock this version understands: honour its expiry if it has one.
    let expires: number | undefined;
    try {
      const m = cborDecode(payload);
      if (isMap(m) && Number.isSafeInteger(m.expires) && (m.expires as number) >= 0)
        expires = m.expires as number;
    } catch {
      // no expiry, then
    }
    return { key, error: (e as Error).message, ...(expires !== undefined && { expires }) };
  }
}

/**
 * Reads every lock object, a few at a time. Objects that aren't locks this client can read are
 * returned with `error`; a failed request throws. Stops early after many unreadable objects.
 */
export async function listLocks(o: LockOptions): Promise<LockHolder[]> {
  const out: LockHolder[] = [];
  let batch: string[] = [];
  let unreadable = 0;
  const flush = async () => {
    const got = await Promise.all(batch.map((k) => readLock(o, k)));
    batch = [];
    for (const h of got) {
      if (!h) continue;
      out.push(h);
      if (!h.lock && h.expires === undefined) unreadable++;
    }
  };
  for await (const info of o.store.list("locks/")) {
    batch.push(info.key);
    if (batch.length >= LIST_CONCURRENCY) await flush();
    if (unreadable >= MAX_UNREADABLE) return out;
  }
  await flush();
  return out;
}

const defaults = (o: LockOptions) => ({
  now: o.now ?? Date.now,
  sleep: o.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))),
  random: o.random ?? Math.random,
});

/**
 * Writes a new lock object and returns its key and contents. A write that may have happened
 * despite the error is deleted, best effort, so it doesn't linger as a lock nobody holds.
 */
async function writeLock(o: LockOptions, kind: LockKind, purpose: string, now: number) {
  const key = lockKey(randomObjectName());
  const lock: Lock = {
    v: 1,
    device: o.device,
    kind,
    purpose,
    time: now,
    expires: now + LOCK_TTL_MS,
  };
  const envelope = sealEnvelope({
    type: EnvelopeType.Lock,
    key: o.meta,
    vaultId: o.vaultId,
    name: key,
    payload: encodeLock(lock),
  });
  try {
    await o.store.putIfAbsent(key, envelope);
  } catch (e) {
    if (!(e instanceof ConflictError) && !(e instanceof RequestRefusedError))
      await o.store.delete(key).catch(() => {});
    throw e;
  }
  return { key, lock };
}

function describeHolder(h: LockHolder): string {
  if (h.lock) {
    const until = new Date(h.lock.expires + LOCK_CLOCK_SLACK_MS).toISOString();
    return `${h.lock.kind} lock ${h.key} for ${h.lock.purpose} by device ${toHex(h.lock.device)}, until ${until} at the latest`;
  }
  if (h.expires !== undefined) {
    const until = new Date(h.expires + LOCK_CLOCK_SLACK_MS).toISOString();
    return `lock ${h.key} from a newer client, until ${until} at the latest (${h.error ?? "?"})`;
  }
  return (
    `unreadable lock ${h.key} (${h.error ?? "?"}), which never expires: ` +
    `if no newer Nautilus client is using this vault, it is safe to delete`
  );
}

/**
 * Takes a lock of `kind` for `purpose`, retrying with backoff while another process holds a
 * conflicting one. Throws LockedError after `attempts` tries.
 */
export async function acquireLock(
  o: LockOptions,
  kind: LockKind,
  purpose: string,
  a: AcquireOptions = {},
): Promise<HeldLock> {
  const { now, sleep, random } = defaults(o);
  const attempts = a.attempts ?? 6;
  const base = a.backoffMs ?? 5_000;
  const cap = a.maxBackoffMs ?? 5 * MINUTE;
  let holders: LockHolder[] = [];
  for (let i = 0; i < attempts; i++) {
    const mine = await writeLock(o, kind, purpose, now());
    let blocking: LockHolder[];
    try {
      const t = now();
      holders = (await listLocks(o)).filter((h) => h.key !== mine.key);
      blocking = holders.filter((h) => conflicts(kind, h, t));
    } catch (e) {
      await o.store.delete(mine.key).catch(() => {});
      throw e;
    }
    if (blocking.length === 0) return new HeldLock(TOKEN, o, mine.key, mine.lock);
    holders = blocking;
    // If this fails, our object expires like any other; the next attempt writes a new one.
    await o.store.delete(mine.key).catch(() => {});
    if (i < attempts - 1) {
      const wait = Math.min(cap, base * 2 ** i);
      await sleep(wait + Math.floor(wait * 0.5 * random()));
    }
  }
  throw new LockedError(
    `can't take ${kind === "exclusive" ? "an" : "a"} ${kind} lock: ${holders.map(describeHolder).join("; ")}`,
    holders,
  );
}

const TOKEN = Symbol("HeldLock");

/** A lock this process holds. Made only by acquireLock. */
export class HeldLock {
  readonly #o: LockOptions;
  #key: string;
  #lock: Lock;
  #timer: ReturnType<typeof setInterval> | undefined;
  #released = false;
  #lost = false;
  #refreshing: Promise<void> | undefined;
  /** Old lock objects a refresh couldn't delete; retried on the next refresh and on release. */
  #stale: string[] = [];
  /** The last error of an automatic refresh, if it failed. */
  refreshError: Error | undefined;

  /** @internal */
  constructor(token: typeof TOKEN, o: LockOptions, key: string, lock: Lock) {
    if (token !== TOKEN) throw new TypeError("use acquireLock");
    this.#o = o;
    this.#key = key;
    this.#lock = lock;
  }

  get key(): string {
    return this.#key;
  }
  get lock(): Readonly<Lock> {
    return this.#lock;
  }
  /** True once a refresh or check found the lock lost: stop work early, and take a new lock. */
  get lost(): boolean {
    return this.#lost;
  }

  /**
   * Writes a new lock object, then deletes the old one, so the lock is never absent (spec §11.4).
   * Refuses if the lock has already been lost: a lost lock is taken again with acquireLock.
   */
  refresh(): Promise<void> {
    // One refresh at a time: the timer and a caller must not both replace the same object.
    return (this.#refreshing ??= this.#refresh().finally(() => (this.#refreshing = undefined)));
  }

  async #refresh(): Promise<void> {
    if (this.#released) throw new LockLostError("lock already released");
    await this.#verify();
    const { now } = defaults(this.#o);
    const next = await writeLock(this.#o, this.#lock.kind, this.#lock.purpose, now());
    const old = this.#key;
    const drop = async (why: string) => {
      await this.#o.store.delete(next.key).catch(() => this.#stale.push(next.key));
      throw this.#markLost(why);
    };
    // Released while we wrote: the new object is nobody's.
    if (this.#released) await drop("lock released during a refresh");
    // If the old object vanished before the new one existed, an exclusive acquirer may have
    // listed in between and found nothing of ours. If it's still there, none could have.
    let oldThere: boolean;
    try {
      oldThere = !!(await this.#o.store.head(old));
    } catch (e) {
      await this.#o.store.delete(next.key).catch(() => this.#stale.push(next.key));
      throw e;
    }
    if (!oldThere) await drop(`lock ${old} vanished during a refresh`);
    // A write that waited out a long outage lands after the old lock expired: there was no lock
    // meanwhile, and a prune may have run. Lost, not renewed.
    if (this.#lock.expires - now() < LOCK_VERIFY_MARGIN_MS)
      await drop("the lock expired while it was being refreshed");
    this.#key = next.key;
    this.#lock = next.lock;
    this.#stale.push(old);
    await this.#sweep();
  }

  /** Deletes old lock objects; any that fail stay for next time. */
  async #sweep(onError?: (e: unknown) => void): Promise<void> {
    const stale = this.#stale;
    this.#stale = [];
    for (const k of stale) {
      await this.#o.store.delete(k).catch((e: unknown) => {
        this.#stale.push(k);
        onError?.(e);
      });
    }
  }

  #markLost(why: string): LockLostError {
    this.#lost = true;
    this.#stopTimer();
    return new LockLostError(why);
  }

  #stopTimer(): void {
    if (this.#timer) clearInterval(this.#timer);
    this.#timer = undefined;
  }

  /**
   * Refreshes every 5 minutes until released or lost. Failures are kept in `refreshError`; a lost
   * lock also sets `lost` and stops the timer.
   */
  startRefreshing(intervalMs = LOCK_REFRESH_MS): void {
    if (this.#timer || this.#released || this.#lost) return;
    this.#timer = setInterval(() => {
      this.refresh().then(
        () => (this.refreshError = undefined),
        (e: Error) => (this.refreshError = e),
      );
    }, intervalMs);
    this.#timer.unref?.();
  }

  /**
   * Checks, right before a commit or a batch of deletions, that our lock object still exists and
   * has at least a minute left by our own clock (spec §11.4). Throws LockLostError if not.
   */
  async verifyHeld(): Promise<void> {
    // A refresh in flight moves the lock to a new key: check whichever it ends on.
    await this.#refreshing?.catch(() => {});
    await this.#verify();
  }

  async #verify(): Promise<void> {
    if (this.#released) throw new LockLostError("lock released");
    if (this.#lost) throw new LockLostError("lock lost");
    const { now } = defaults(this.#o);
    if (this.#lock.expires - now() < LOCK_VERIFY_MARGIN_MS)
      throw this.#markLost("lock expired by this device's clock");
    const key = this.#key;
    // A refresh that started after verifyHeld's wait may have moved the lock: check the new key.
    if (
      !(await this.#o.store.head(key)) &&
      (key === this.#key || !(await this.#o.store.head(this.#key)))
    )
      throw this.#markLost(`lock ${this.#key} is gone`);
  }

  /** Stops refreshing and deletes the lock object, waiting for a refresh in flight. */
  async release(): Promise<void> {
    this.#stopTimer();
    if (this.#released && this.#stale.length === 0) return;
    if (!this.#released) {
      this.#released = true;
      await this.#refreshing?.catch(() => {});
      this.#stale.push(this.#key);
    }
    // Failed deletes stay in #stale, so calling release again retries them.
    let failed: unknown;
    await this.#sweep((e) => (failed ??= e));
    if (failed !== undefined) throw failed;
  }
}
