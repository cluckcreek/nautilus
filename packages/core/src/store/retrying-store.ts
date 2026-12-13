import { ConflictError, TransientError } from "../errors.js";
import { sha256Base64 } from "./checksum.js";
import type {
  ByteRange,
  GetOptions,
  ListOptions,
  ObjectInfo,
  ObjectStore,
  PutOptions,
  RangeResult,
  StoredObject,
} from "./object-store.js";

export interface RetryOptions {
  /**
   * Stops the waiting: an operation that fails transiently then throws the signal's reason. A
   * first try is still made, so a cancelled caller can tidy up (release its lock).
   */
  signal?: AbortSignal;
  /** The first wait; each later one doubles, up to `maxMs`. Default 1 s. */
  baseMs?: number;
  /** The longest wait between tries. Default 60 s. */
  maxMs?: number;
  /** Tries before giving up with the last error. Default: no limit (the network may be down). */
  attempts?: number;
  /**
   * Called before each wait, with how many tries have failed in a row: the run shows it is
   * paused; `onRecovered` is called on the first success after a wait.
   */
  onWait?: (w: { failures: number; error: TransientError; waitMs: number }) => void;
  onRecovered?: () => void;
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  /** In [0, 1), for jitter. */
  random?: () => number;
}

const abortable = (ms: number, signal?: AbortSignal) =>
  new Promise<void>((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason as Error);
    const t = setTimeout(() => {
      signal?.removeEventListener("abort", stop);
      resolve();
    }, ms);
    const stop = () => {
      clearTimeout(t);
      reject(signal!.reason as Error);
    };
    signal?.addEventListener("abort", stop, { once: true });
  });

/** Runs `op`, trying again with jittered exponential backoff while it fails with a TransientError. */
export async function withRetry<T>(op: () => Promise<T>, o: RetryOptions = {}): Promise<T> {
  for (let failures = 0; ;) {
    try {
      const r = await op();
      if (failures) o.onRecovered?.();
      return r;
    } catch (e) {
      await waitAfter(e, ++failures, o);
    }
  }
}

/** Rethrows `e` unless it's transient and tries remain; else waits the backoff for `failures`. */
async function waitAfter(e: unknown, failures: number, o: RetryOptions): Promise<void> {
  if (!(e instanceof TransientError)) throw e;
  if (o.attempts !== undefined && failures >= o.attempts) throw e;
  // Cancelled: no more waiting. (The first try always goes ahead, so a cancelled run still
  // releases its lock.)
  o.signal?.throwIfAborted();
  const base = o.baseMs ?? 1_000;
  const cap = o.maxMs ?? 60_000;
  // "Equal jitter": between half the backoff and all of it, so waits never collapse to 0.
  const backoff = Math.min(cap, base * 2 ** Math.min(failures - 1, 30));
  const waitMs = Math.floor(backoff / 2 + (backoff / 2) * (o.random ?? Math.random)());
  o.onWait?.({ failures, error: e, waitMs });
  await (o.sleep ?? abortable)(waitMs, o.signal);
}

/**
 * Tries each operation again, with jittered exponential backoff, while it fails with a
 * TransientError: a lost network pauses the caller instead of failing it. Other errors pass
 * through at once.
 *
 * A write whose response was lost may have landed, so a creation retried after a transient failure
 * that then finds the key taken counts as done if the object there is byte-identical (same SHA-256,
 * as in putImmutable). Conditional replacements (`putIfMatch`) are not retried: whether one landed
 * is the caller's to find out (spec §7.4).
 */
export class RetryingStore implements ObjectStore {
  readonly #store: ObjectStore;
  readonly #o: RetryOptions;

  constructor(store: ObjectStore, o: RetryOptions = {}) {
    this.#store = store;
    this.#o = o;
  }

  #retry<T>(op: () => Promise<T>): Promise<T> {
    return withRetry(op, this.#o);
  }

  get(key: string, opts?: GetOptions): Promise<StoredObject> {
    return this.#retry(() => this.#store.get(key, opts));
  }

  getRange(key: string, range: ByteRange): Promise<RangeResult> {
    return this.#retry(() => this.#store.getRange(key, range));
  }

  head(key: string): Promise<ObjectInfo | null> {
    return this.#retry(() => this.#store.head(key));
  }

  async putIfAbsent(key: string, body: Uint8Array, opts?: PutOptions): Promise<{ etag: string }> {
    let failed = false;
    return this.#retry(async () => {
      try {
        return await this.#store.putIfAbsent(key, body, opts);
      } catch (e) {
        if (e instanceof TransientError) failed = true;
        if (!(e instanceof ConflictError) || !failed) throw e;
        // An earlier try may have landed: ours if the bytes are.
        const there = await this.#store.head(key);
        if (there && there.checksumSha256 === sha256Base64(body)) return { etag: there.etag };
        // Nothing there yet: an earlier try still in progress (S3's 409); ask again.
        if (!there) throw new TransientError(`${key}: an earlier write is still in progress`);
        throw e;
      }
    });
  }

  putIfMatch(
    key: string,
    body: Uint8Array,
    etag: string,
    opts?: PutOptions,
  ): Promise<{ etag: string }> {
    return this.#store.putIfMatch(key, body, etag, opts);
  }

  /** A listing that fails part way resumes after the last key it yielded. */
  async *list(prefix: string, opts?: ListOptions): AsyncIterable<ObjectInfo> {
    let after = opts?.startAfter;
    for (let failures = 0; ;) {
      try {
        const from: ListOptions = { ...opts };
        if (after !== undefined) from.startAfter = after;
        for await (const i of this.#store.list(prefix, from)) {
          if (failures) {
            failures = 0;
            this.#o.onRecovered?.();
          }
          after = i.key;
          yield i;
        }
        if (failures) this.#o.onRecovered?.();
        return;
      } catch (e) {
        // Progress since the last failure starts the count again (`failures` was reset).
        await waitAfter(e, ++failures, this.#o);
      }
    }
  }

  delete(key: string): Promise<void> {
    return this.#retry(() => this.#store.delete(key));
  }
}
