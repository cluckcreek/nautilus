/**
 * The protocol between the crash harness (parent) and a client process (child). The parent
 * owns the store; the child's store is a proxy whose every operation is a message. The parent
 * can kill the child with SIGKILL at any operation, before or after applying it, which is
 * exactly what a device losing power looks like to S3: each request either landed or didn't,
 * and the client may never hear which.
 */
import {
  ConflictError,
  FormatError,
  NautilusError,
  NotFoundError,
  type ByteRange,
  type GetOptions,
  type ListOptions,
  type ObjectInfo,
  type ObjectStore,
  type PutOptions,
  type RangeResult,
  type StoredObject,
} from "@nautilus/core";
import type { Ctx } from "./scenarios.js";
import type { OpName } from "./faulty-store.js";

export interface OpRequest {
  type: "op";
  id: number;
  op: OpName;
  key: string;
  body?: Uint8Array;
  etag?: string;
  range?: ByteRange;
  opts?: GetOptions | PutOptions | ListOptions;
}

export type ParentMessage =
  | { type: "start"; scenario: string; ctx: Ctx; client: number }
  | { type: "result"; id: number; value?: unknown; error?: { name: string; message: string } };

export type ChildMessage =
  | OpRequest
  | { type: "report"; data: Ctx }
  | { type: "done"; ok: boolean; error?: { name: string; message: string } };

const errorTypes: Record<string, new (msg: string) => Error> = {
  ConflictError,
  FormatError,
  NotFoundError,
  RangeError,
};

/** Child side: an ObjectStore that forwards each operation to the parent. */
export class IpcStore implements ObjectStore {
  #next = 0;
  readonly #pending = new Map<number, { resolve(v: unknown): void; reject(e: Error): void }>();

  constructor(private readonly send: (m: ChildMessage) => void) {}

  /** Feed parent messages here. */
  receive(m: ParentMessage): void {
    if (m.type !== "result") return;
    const p = this.#pending.get(m.id);
    if (!p) return;
    this.#pending.delete(m.id);
    if (m.error) {
      const E = errorTypes[m.error.name] ?? NautilusError;
      p.reject(new E(m.error.message));
    } else p.resolve(m.value);
  }

  #call<T>(req: Omit<OpRequest, "type" | "id">): Promise<T> {
    const id = this.#next++;
    return new Promise<T>((resolve, reject) => {
      this.#pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
      this.send({ type: "op", id, ...req });
    });
  }

  async get(key: string, opts?: GetOptions): Promise<StoredObject> {
    const v = await this.#call<StoredObject>({ op: "get", key, ...(opts ? { opts } : {}) });
    return { body: Buffer.from(v.body), etag: v.etag };
  }
  async getRange(key: string, range: ByteRange): Promise<RangeResult> {
    const v = await this.#call<RangeResult>({ op: "getRange", key, range });
    return { ...v, body: Buffer.from(v.body) };
  }
  head(key: string): Promise<ObjectInfo | null> {
    return this.#call({ op: "head", key });
  }
  putIfAbsent(key: string, body: Uint8Array, opts?: PutOptions): Promise<{ etag: string }> {
    return this.#call({ op: "putIfAbsent", key, body, ...(opts ? { opts } : {}) });
  }
  putIfMatch(
    key: string,
    body: Uint8Array,
    etag: string,
    opts?: PutOptions,
  ): Promise<{ etag: string }> {
    return this.#call({ op: "putIfMatch", key, body, etag, ...(opts ? { opts } : {}) });
  }
  async *list(prefix: string, opts?: ListOptions): AsyncIterable<ObjectInfo> {
    yield* await this.#call<ObjectInfo[]>({ op: "list", key: prefix, ...(opts ? { opts } : {}) });
  }
  delete(key: string): Promise<void> {
    return this.#call({ op: "delete", key });
  }
}

/** Parent side: performs a child's request on `store`. */
export async function serve(store: ObjectStore, r: OpRequest): Promise<unknown> {
  switch (r.op) {
    case "get":
      return store.get(r.key, r.opts as GetOptions);
    case "getRange":
      return store.getRange(r.key, r.range!);
    case "head":
      return store.head(r.key);
    case "putIfAbsent":
      return store.putIfAbsent(r.key, r.body!, r.opts as PutOptions);
    case "putIfMatch":
      return store.putIfMatch(r.key, r.body!, r.etag!, r.opts as PutOptions);
    case "list": {
      const out: ObjectInfo[] = [];
      for await (const i of store.list(r.key, r.opts as ListOptions)) out.push(i);
      return out;
    }
    case "delete":
      return store.delete(r.key);
  }
}
