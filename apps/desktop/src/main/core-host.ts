import { utilityProcess, type UtilityProcess } from "electron";
import type { ErrorInfo } from "../shared/api.js";
import type {
  CoreCalls,
  CoreMethod,
  CoreResponse,
  CoreResults,
  StorageConfig,
} from "../shared/core-protocol.js";

export class CoreError extends Error {
  constructor(info: ErrorInfo) {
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

  constructor(readonly entry: string) {}

  #start(): UtilityProcess {
    if (this.#child) return this.#child;
    const child = utilityProcess.fork(this.entry, [], { serviceName: "Nautilus core" });
    child.on("message", (m: CoreResponse) => {
      const p = this.#pending.get(m.id);
      if (!p) return;
      this.#pending.delete(m.id);
      if (m.ok) p.resolve(m.value);
      else p.reject(new CoreError(m.error));
    });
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
