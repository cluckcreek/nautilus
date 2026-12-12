import { describe, expect, it } from "vitest";
import { ConflictError, MemoryStore, NotFoundError } from "@nautilus/core";
import { storeContract } from "../../core/test/store.contract.js";
import { CrashError, FaultInjector, InjectedFailure, type Fault } from "../src/index.js";
import { IpcStore, serve } from "../src/ipc.js";

// With no faults planned, a client's view is just the store.
storeContract("FaultInjector with no faults", () =>
  new FaultInjector(new MemoryStore()).storeFor(0),
);

// The crash harness's child-side proxy, looped back through structuredClone as a process
// channel would copy each message.
storeContract("IpcStore over a loopback channel", () => {
  const inner = new MemoryStore();
  const child: IpcStore = new IpcStore((m) => {
    if (m.type !== "op") return;
    const req = structuredClone(m);
    serve(inner, req).then(
      (value) => child.receive(structuredClone({ type: "result", id: req.id, value })),
      (e: Error) =>
        child.receive({ type: "result", id: req.id, error: { name: e.name, message: e.message } }),
    );
  });
  return child;
});

/** A store whose first operation from client 0 gets `fault`. */
function faultOnce(fault: Fault) {
  const inner = new MemoryStore();
  const injector = new FaultInjector(inner, (o) => (o.seq === 0 ? fault : undefined));
  return { inner, injector, store: injector.storeFor(0) };
}
const put = (s: { putIfAbsent: MemoryStore["putIfAbsent"] }) =>
  s.putIfAbsent("k", Buffer.from("v"));

describe("FaultInjector", () => {
  it("crash-before: nothing lands, and the client can do nothing more", async () => {
    const { inner, injector, store } = faultOnce({ kind: "crash-before" });
    await expect(put(store)).rejects.toBeInstanceOf(CrashError);
    expect(await inner.head("k")).toBeNull();
    await expect(store.head("k")).rejects.toBeInstanceOf(CrashError);
    expect(injector.isDead(0)).toBe(true);
    // Other clients are unaffected.
    await put(injector.storeFor(1));
  });

  it("crash-after: the write lands, the client never learns", async () => {
    const { inner, store } = faultOnce({ kind: "crash-after" });
    await expect(put(store)).rejects.toBeInstanceOf(CrashError);
    expect((await inner.get("k")).body.toString()).toBe("v");
  });

  it("fail-before / fail-after: a network error, with and without the write landing", async () => {
    for (const [kind, lands] of [
      ["fail-before", false],
      ["fail-after", true],
    ] as const) {
      const { inner, store } = faultOnce({ kind });
      await expect(put(store)).rejects.toBeInstanceOf(InjectedFailure);
      expect(!!(await inner.head("k"))).toBe(lands);
      await store.head("k"); // the client is still alive
    }
  });

  it("conflict-after: the write lands but the client is told it lost", async () => {
    const { inner, store } = faultOnce({ kind: "conflict-after" });
    await expect(put(store)).rejects.toBeInstanceOf(ConflictError);
    expect((await inner.get("k")).body.toString()).toBe("v");
  });

  it("truncate-read: a get returns a prefix", async () => {
    const inner = new MemoryStore();
    await inner.putIfAbsent("k", Buffer.from("0123456789"));
    const store = new FaultInjector(inner, () => ({ kind: "truncate-read", keep: 0.3 })).storeFor(
      0,
    );
    expect((await store.get("k")).body.toString()).toBe("012");
    await expect(store.get("missing")).rejects.toBeInstanceOf(NotFoundError);
    const r = await store.getRange("k", { start: 2, end: 9 });
    expect(r.body.toString()).toBe("23");
    expect(r.size).toBe(10);
    await expect(store.getRange("missing", { suffix: 1 })).rejects.toBeInstanceOf(NotFoundError);
  });

  it("injects faults into getRange like any other read", async () => {
    const { injector, store } = faultOnce({ kind: "fail-before" });
    await injector.inner.putIfAbsent("k", Buffer.from("0123456789"));
    await expect(store.getRange("k", { suffix: 3 })).rejects.toBeInstanceOf(InjectedFailure);
    expect((await store.getRange("k", { suffix: 3 })).body.toString()).toBe("789");
    expect(injector.faults.map((f) => [f.op, f.fault.kind])).toEqual([["getRange", "fail-before"]]);
  });

  it("logs every operation and every fault", async () => {
    const { injector, store } = faultOnce({ kind: "delay", ms: 1 });
    await put(store);
    await store.get("k");
    expect(injector.log.map((o) => `${o.seq}:${o.op}`)).toEqual(["0:putIfAbsent", "1:get"]);
    expect(injector.faults).toHaveLength(1);
    expect([...injector.faultedClients()]).toEqual([0]);
  });
});
