import {
  ConflictError,
  NautilusError,
  type ByteRange,
  type GetOptions,
  type ListOptions,
  type ObjectInfo,
  type ObjectStore,
  type PutOptions,
  type RangeResult,
  type StoredObject,
} from "@nautilus/core";

/**
 * What can go wrong with one store operation.
 *
 * - `crash-before` / `crash-after`: the client dies just before the request reaches storage,
 *   or just after storage applied it but before the client learned. Nothing that client does
 *   afterwards reaches storage.
 * - `fail-before` / `fail-after`: a network error, before or after the request was applied.
 *   The client sees an error and carries on.
 * - `fail-late`: a network error, and the request is applied only `ms` later, if its condition
 *   still holds by then. This is a timeout on a request that is still on its way.
 * - `conflict-after`: the write is applied, but the client is told it lost the race. This is
 *   what an SDK retry looks like when the first attempt's response was lost: the retry's
 *   condition fails against the client's own write.
 * - `truncate-read`: a get or getRange returns a prefix of what was asked for (a corrupted read).
 * - `delay`: the operation completes after `ms`, shuffling concurrent clients.
 */
export type FaultKind =
  | "crash-before"
  | "crash-after"
  | "fail-before"
  | "fail-after"
  | "fail-late"
  | "conflict-after"
  | "truncate-read"
  | "delay";

export interface Fault {
  kind: FaultKind;
  /** For `delay` and `fail-late`. */
  ms?: number;
  /** For `truncate-read`: fraction of the body kept, in [0, 1). */
  keep?: number;
}

export type OpName = "get" | "getRange" | "head" | "putIfAbsent" | "putIfMatch" | "list" | "delete";
export const WRITE_OPS: readonly OpName[] = ["putIfAbsent", "putIfMatch", "delete"];

export interface StoreOp {
  /** Position of this operation among all clients' operations, from 0. */
  seq: number;
  client: number;
  op: OpName;
  key: string;
}

/** Decides the fault, if any, for each operation. */
export type FaultPlan = (op: StoreOp) => Fault | undefined;

/**
 * The client died. Deliberately not a NautilusError, so engine code can't mistake it for a
 * storage error and carry on; the injector also refuses every later operation from that client.
 */
export class CrashError extends Error {
  override name = "CrashError";
}

/** An injected network failure, as S3Store would report one. */
export class InjectedFailure extends NautilusError {}

export interface InjectedFault extends StoreOp {
  fault: Fault;
}

/**
 * Wraps one shared ObjectStore and hands out a per-client view of it, applying a FaultPlan
 * to every operation from every client.
 */
export class FaultInjector {
  #seq = 0;
  readonly #dead = new Set<number>();
  readonly #late: Promise<void>[] = [];
  /** Every operation, in the order it reached storage. */
  readonly log: StoreOp[] = [];
  readonly faults: InjectedFault[] = [];

  constructor(
    readonly inner: ObjectStore,
    readonly plan: FaultPlan = () => undefined,
  ) {}

  /** The store as `client` sees it. */
  storeFor(client: number): ObjectStore {
    return new FaultyStore(this, client);
  }

  /** Resolves once no request is still on its way. */
  async settled(): Promise<void> {
    await Promise.all(this.#late);
  }

  isDead(client: number): boolean {
    return this.#dead.has(client);
  }

  faultedClients(): Set<number> {
    return new Set(this.faults.map((f) => f.client));
  }

  /** Runs one operation under the plan. `apply` performs it on the inner store. */
  async run<T>(
    client: number,
    op: OpName,
    key: string,
    apply: () => Promise<T>,
    truncate?: (value: T, keep: number) => T,
  ): Promise<T> {
    if (this.#dead.has(client)) throw new CrashError(`client ${client} already crashed`);
    const o: StoreOp = { seq: this.#seq++, client, op, key };
    this.log.push(o);
    const fault = this.plan(o);
    if (!fault) return apply();
    this.faults.push({ ...o, fault });
    switch (fault.kind) {
      case "crash-before":
        this.#dead.add(client);
        throw new CrashError(`client ${client} crashed before ${op} ${key}`);
      case "crash-after":
        await apply().catch(() => {});
        this.#dead.add(client);
        throw new CrashError(`client ${client} crashed after ${op} ${key}`);
      case "fail-before":
        throw new InjectedFailure(`injected failure before ${op} ${key}`);
      case "fail-after":
        await apply().catch(() => {});
        throw new InjectedFailure(`injected failure after ${op} ${key}`);
      case "fail-late":
        this.#late.push(
          new Promise((r) => setTimeout(r, fault.ms ?? 5)).then(apply).then(
            () => {},
            () => {},
          ),
        );
        throw new InjectedFailure(`injected timeout of ${op} ${key}`);
      case "conflict-after":
        if (op !== "putIfAbsent" && op !== "putIfMatch") return apply();
        await apply().catch(() => {});
        throw new ConflictError(`injected conflict after ${op} ${key}`);
      case "truncate-read": {
        const value = await apply();
        return truncate ? truncate(value, fault.keep ?? 0.5) : value;
      }
      case "delay":
        await new Promise((r) => setTimeout(r, fault.ms ?? 5));
        return apply();
    }
  }
}

class FaultyStore implements ObjectStore {
  constructor(
    readonly injector: FaultInjector,
    readonly client: number,
  ) {}

  get(key: string, opts?: GetOptions): Promise<StoredObject> {
    return this.injector.run(
      this.client,
      "get",
      key,
      () => this.injector.inner.get(key, opts),
      (v, keep) => ({ ...v, body: v.body.subarray(0, Math.floor(v.body.length * keep)) }),
    );
  }

  getRange(key: string, range: ByteRange): Promise<RangeResult> {
    return this.injector.run(
      this.client,
      "getRange",
      key,
      () => this.injector.inner.getRange(key, range),
      (v, keep) => ({ ...v, body: v.body.subarray(0, Math.floor(v.body.length * keep)) }),
    );
  }

  head(key: string): Promise<ObjectInfo | null> {
    return this.injector.run(this.client, "head", key, () => this.injector.inner.head(key));
  }

  putIfAbsent(key: string, body: Uint8Array, opts?: PutOptions): Promise<{ etag: string }> {
    const copy = Buffer.from(body);
    return this.injector.run(this.client, "putIfAbsent", key, () =>
      this.injector.inner.putIfAbsent(key, copy, opts),
    );
  }

  putIfMatch(
    key: string,
    body: Uint8Array,
    etag: string,
    opts?: PutOptions,
  ): Promise<{ etag: string }> {
    const copy = Buffer.from(body);
    return this.injector.run(this.client, "putIfMatch", key, () =>
      this.injector.inner.putIfMatch(key, copy, etag, opts),
    );
  }

  async *list(prefix: string, opts?: ListOptions): AsyncIterable<ObjectInfo> {
    const items = await this.injector.run(this.client, "list", prefix, async () => {
      const out: ObjectInfo[] = [];
      for await (const i of this.injector.inner.list(prefix, opts)) out.push(i);
      return out;
    });
    yield* items;
  }

  delete(key: string): Promise<void> {
    return this.injector.run(this.client, "delete", key, () => this.injector.inner.delete(key));
  }
}
