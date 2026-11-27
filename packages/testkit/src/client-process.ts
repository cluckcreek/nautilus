/**
 * Entry point of a crash-harness client process. Waits for "start", runs its part of the
 * scenario against an IpcStore, reports "done", and exits. The parent may SIGKILL it at any
 * store operation.
 */
import { IpcStore, type ChildMessage, type ParentMessage } from "./ipc.js";
import { scenarios } from "./scenarios.js";

const send = (m: ChildMessage, then?: () => void) => process.send!(m, undefined, {}, then);
const store = new IpcStore(send);

process.on("message", (m: ParentMessage) => {
  if (m.type === "result") return store.receive(m);
  if (m.type !== "start") return;
  const scenario = scenarios[m.scenario];
  if (!scenario) throw new Error(`unknown scenario ${m.scenario}`);
  scenario
    .run({ store, ctx: m.ctx, client: m.client, report: (data) => send({ type: "report", data }) })
    .then(
      () => ({ type: "done", ok: true }) as const,
      (e: Error) =>
        ({ type: "done", ok: false, error: { name: e.name, message: e.message } }) as const,
    )
    // Disconnect once "done" is sent, so the process exits on its own.
    .then((done) => send(done, () => process.disconnect()));
});
