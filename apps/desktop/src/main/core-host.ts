import { utilityProcess, type UtilityProcess } from "electron";
import type { DocumentId, VaultAnchor } from "@nautilus/core";
import type { ErrorInfo } from "../shared/api.js";
import type {
  CoreCalls,
  CoreEvent,
  CoreMethod,
  CoreResponse,
  CoreResults,
  StorageConfig,
} from "../shared/core-protocol.js";

export class CoreError extends Error {
  constructor(
    info: ErrorInfo,
    /** With a RollbackError: the vault.json that was refused. */
    readonly refused?: DocumentId,
  ) {
    super(info.message);
    this.name = info.name;
  }
}

/**
 * Starts and talks to the core utility process. If it dies, every pending call fails and the
 * vault is locked (its keys died with it); the next call starts a new process.
 */
export class CoreHost {
  #child: UtilityProcess | null = null;
  #next = 1;
  #pending = new Map<number, { resolve(v: unknown): void; reject(e: Error): void }>();
  #config: StorageConfig | null = null;

  constructor(
    readonly entry: string,
    /** Saves the anchor that came with a reply. It runs before the caller gets the reply. */
    readonly saveAnchor: (a: VaultAnchor, bucket: string) => Promise<void>,
    /** Command-line arguments for the core process. */
    readonly args: readonly string[] = [],
    /** Events the core process sends unasked. */
    readonly onEvent: (e: CoreEvent) => void = () => {},
  ) {}

  async #receive(m: CoreResponse | CoreEvent): Promise<void> {
    if ("event" in m) return this.onEvent(m);
    const p = this.#pending.get(m.id);
    if (!p) return;
    this.#pending.delete(m.id);
    let saveError: Error | undefined;
    if (m.anchor && m.bucket)
      await this.saveAnchor(m.anchor, m.bucket).catch((e: Error) => (saveError = e));
    if (!m.ok) p.reject(new CoreError(m.error, m.refused));
    else if (saveError) p.reject(saveError);
    else p.resolve(m.value);
  }

  #start(): UtilityProcess {
    if (this.#child) return this.#child;
    const child = utilityProcess.fork(this.entry, [...this.args], { serviceName: "Nautilus core" });
    child.on("message", (m: CoreResponse | CoreEvent) => void this.#receive(m));
    child.on("exit", (code) => {
      this.#child = null;
      for (const p of this.#pending.values())
        p.reject(
          new CoreError({ name: "CoreExited", message: `the core process exited (${code})` }),
        );
      this.#pending.clear();
    });
    this.#child = child;
    // A fresh process knows nothing: give it the bucket again.
    if (this.#config) this.#send("configure", [this.#config]).catch(() => {});
    return child;
  }

  #send<M extends CoreMethod>(method: M, args: CoreCalls[M]): Promise<CoreResults[M]> {
    const child = this.#start();
    const id = this.#next++;
    return new Promise((resolve, reject) => {
      this.#pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
      child.postMessage({ id, method, args });
    });
  }

  call<M extends CoreMethod>(method: M, ...args: CoreCalls[M]): Promise<CoreResults[M]> {
    if (method === "configure") this.#config = (args as CoreCalls["configure"])[0];
    return this.#send(method, args);
  }

  stop(): void {
    this.#child?.kill();
  }
}
