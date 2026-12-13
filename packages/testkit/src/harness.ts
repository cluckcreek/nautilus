import { fork } from "node:child_process";
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MemoryStore } from "@nautilus/core";
import {
  CrashError,
  FaultInjector,
  type Fault,
  type FaultKind,
  type FaultPlan,
  type InjectedFault,
  type StoreOp,
} from "./faulty-store.js";
import { serve, type ChildMessage, type ParentMessage } from "./ipc.js";
import { pick, rng } from "./rng.js";
import { scenarios, type Ctx, type Outcome, type Scenario } from "./scenarios.js";

/**
 * - `in-process`: clients are concurrent async tasks; a crash is simulated by the injector
 *   refusing every later operation. Fast, and covers every fault kind.
 * - `process`: each client is a child process, killed with SIGKILL at its crash point. Slower;
 *   proves nothing in the engine depends on in-process cleanup.
 */
export type Mode = "in-process" | "process";

export interface RunResult {
  scenario: string;
  seed: number;
  mode: Mode;
  /** The fault schedule, in words. */
  plan: string;
  faults: InjectedFault[];
  outcomes: Outcome[];
  /** Every store operation, in order. */
  log: StoreOp[];
  /** Set if an invariant failed: the run found a bug. */
  violation?: string;
}

const CRASHES: FaultKind[] = ["crash-before", "crash-after"];
const OTHERS: FaultKind[] = [
  "fail-before",
  "fail-after",
  "fail-late",
  "conflict-after",
  "truncate-read",
  "delay",
];
/** Error names a client may end with: the engine's typed errors plus injected failures. */
const TYPED = new Set([
  "NautilusError",
  "FormatError",
  "AuthError",
  "UnsupportedError",
  "NotFoundError",
  "ConflictError",
  "SlotReplacedError",
  "SlotDamagedError",
  "VaultExistsError",
  "OutcomeUnknownError",
  "RequestRefusedError",
  "LockedError",
  "LockLostError",
  "DeviceRevokedError",
  "TreeReuseError",
  "PackWriterError",
  "InjectedFailure",
]);
const PROCESS_TIMEOUT_MS = 120_000;

const pkgRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const clientEntry = join(pkgRoot, "dist", "client-process.js");

/**
 * The fault schedule for a seed. Half the seeds inject one fault at one operation (a crash
 * point, swept across the whole run); the rest scatter non-crash faults over every operation.
 * Process mode only uses crashes, since that is what it exists to test.
 */
function planFor(seed: number, mode: Mode, opCount: number): { plan: FaultPlan; text: string } {
  const r = rng(seed);
  const fault = (kinds: FaultKind[]): Fault => ({
    kind: kinds[pick(r, kinds.length)]!,
    ms: 1 + pick(r, 20),
    keep: r(),
  });
  if (mode === "process" || r() < 0.5) {
    const at = pick(r, opCount + 1); // opCount: past the end, i.e. no fault at all
    const f = fault(mode === "process" ? CRASHES : [...CRASHES, ...OTHERS]);
    return {
      plan: (o) => (o.seq === at ? f : undefined),
      text: at === opCount ? "no fault" : `${f.kind} at operation ${at}`,
    };
  }
  return {
    plan: () => (r() < 0.15 ? fault(OTHERS) : undefined),
    text: "scattered faults on 15% of operations",
  };
}

/** Operations in a fault-free run, per scenario and mode; sets the range crash points sweep. */
const opCounts = new Map<string, number>();
async function opCount(s: Scenario, mode: Mode): Promise<number> {
  const k = `${s.name}/${mode}`;
  if (!opCounts.has(k)) {
    const r = await execute(s, mode, () => undefined);
    if (r.violation) throw new Error(`${s.name} fails without faults: ${r.violation}`);
    opCounts.set(k, r.log.length);
  }
  return opCounts.get(k)!;
}

/** Runs `scenario` once under the fault schedule for `seed`. */
export async function crashRun(
  scenario: string | Scenario,
  seed: number,
  mode: Mode = "in-process",
): Promise<RunResult> {
  const s = typeof scenario === "string" ? scenarios[scenario] : scenario;
  if (!s) throw new Error(`unknown scenario ${String(scenario)}`);
  const { plan, text } = planFor(seed, mode, await opCount(s, mode));
  return { ...(await execute(s, mode, plan)), seed, plan: text };
}

/** Runs `scenario` once with no faults at all. */
export async function cleanRun(scenario: string | Scenario, mode: Mode = "in-process") {
  const s = typeof scenario === "string" ? scenarios[scenario] : scenario;
  if (!s) throw new Error(`unknown scenario ${String(scenario)}`);
  return { ...(await execute(s, mode, () => undefined)), plan: "no fault" };
}

async function execute(s: Scenario, mode: Mode, plan: FaultPlan): Promise<RunResult> {
  const store = new MemoryStore();
  const ctx = await s.setup(store);
  try {
    return await executeIn(s, mode, plan, store, ctx);
  } finally {
    await s.teardown?.(ctx);
  }
}

async function executeIn(
  s: Scenario,
  mode: Mode,
  plan: FaultPlan,
  store: MemoryStore,
  ctx: Ctx,
): Promise<RunResult> {
  const injector = new FaultInjector(store, plan);
  const outcomes = await (mode === "process"
    ? runProcesses(s, ctx, injector)
    : runInProcess(s, ctx, injector));
  await injector.settled();
  const result: RunResult = {
    scenario: s.name,
    seed: 0,
    mode,
    plan: "",
    faults: injector.faults,
    outcomes,
    log: injector.log,
  };
  const faulted = injector.faultedClients();
  for (const o of outcomes) {
    if (o.status !== "error") continue;
    const { name, message } = o.error!;
    if (!TYPED.has(name)) {
      result.violation = `client ${o.client} failed with an untyped error: ${name}: ${message}`;
      return result;
    }
    if (!faulted.has(o.client) && !s.allowedErrors?.includes(name)) {
      result.violation = `client ${o.client} saw no fault but failed: ${name}: ${message}`;
      return result;
    }
  }
  try {
    await s.check({ store, ctx, outcomes, faulted });
  } catch (e) {
    result.violation = `${(e as Error).name}: ${(e as Error).message}`;
  }
  return result;
}

/**
 * Marks client `client` as finished, however it ended, for scenarios whose clients wait on each
 * other through files in `ctx.dir`: a killed process can't say so itself.
 */
function markGone(ctx: Ctx, client: number): void {
  if (typeof ctx.dir === "string")
    try {
      writeFileSync(join(ctx.dir, `mark-client${client}-gone`), "");
    } catch {
      // the folder is gone: nobody is waiting
    }
}

async function runInProcess(s: Scenario, ctx: Ctx, injector: FaultInjector): Promise<Outcome[]> {
  return Promise.all(
    Array.from({ length: s.clients }, async (_, client): Promise<Outcome> => {
      const reports: Ctx[] = [];
      try {
        return await runOne();
      } finally {
        markGone(ctx, client);
      }
      async function runOne(): Promise<Outcome> {
        try {
          await s.run({
            store: injector.storeFor(client),
            ctx,
            client,
            report: (d) => reports.push(d),
          });
          return { client, status: "ok", reports };
        } catch (e) {
          if (e instanceof CrashError || injector.isDead(client))
            return { client, status: "crashed", reports };
          const err = e as Error;
          return {
            client,
            status: "error",
            error: { name: err.name, message: err.message },
            reports,
          };
        }
      }
    }),
  );
}

function runProcesses(s: Scenario, ctx: Ctx, injector: FaultInjector): Promise<Outcome[]> {
  return Promise.all(
    Array.from(
      { length: s.clients },
      (_, client) =>
        new Promise<Outcome>((resolve) => {
          const reports: Ctx[] = [];
          let done: Outcome | undefined;
          const child = fork(clientEntry, [], {
            serialization: "advanced",
            // node:sqlite (the state database) warns that it is experimental, in every child.
            execArgv: ["--disable-warning=ExperimentalWarning"],
            stdio: ["ignore", "inherit", "inherit", "ipc"],
          });
          const timer = setTimeout(() => child.kill("SIGKILL"), PROCESS_TIMEOUT_MS);
          const send = (m: ParentMessage) => {
            if (child.connected) child.send(m);
          };
          const store = injector.storeFor(client);
          child.on("message", (m: ChildMessage) => {
            if (m.type === "report") reports.push(m.data);
            else if (m.type === "done") {
              done = m.ok
                ? { client, status: "ok", reports }
                : { client, status: "error", error: m.error!, reports };
            } else if (m.type === "op") {
              serve(store, m).then(
                (value) => send({ type: "result", id: m.id, value }),
                (e: Error) => {
                  if (e instanceof CrashError) child.kill("SIGKILL");
                  else
                    send({ type: "result", id: m.id, error: { name: e.name, message: e.message } });
                },
              );
            }
          });
          child.on("exit", (code, signal) => {
            clearTimeout(timer);
            markGone(ctx, client);
            if (done) resolve(done);
            else if (signal === "SIGKILL" && injector.isDead(client))
              resolve({ client, status: "crashed", reports });
            else
              resolve({
                client,
                status: "error",
                error: { name: "ProcessDied", message: `exit ${code ?? signal}` },
                reports,
              });
          });
          child.send({ type: "start", scenario: s.name, ctx, client } satisfies ParentMessage);
        }),
    ),
  );
}

/** One line per operation, marking injected faults: for reproducing a violation. */
export function formatLog(r: RunResult): string {
  const faults = new Map(r.faults.map((f) => [f.seq, f.fault.kind]));
  return r.log
    .map(
      (o) =>
        `  #${o.seq} client ${o.client} ${o.op} ${o.key}${faults.has(o.seq) ? `  <- ${faults.get(o.seq)}` : ""}`,
    )
    .join("\n");
}
