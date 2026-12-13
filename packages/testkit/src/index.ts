/**
 * @nautilus/testkit: fault injection and crash testing for the storage engine.
 *
 * - FaultInjector wraps any ObjectStore and injects crashes, failures, lost-response conflicts,
 *   truncated reads and delays at operations a FaultPlan chooses.
 * - crashRun runs a scenario under the fault schedule for a seed, in-process or with each client
 *   in its own process (killed with SIGKILL), then checks the scenario's invariants.
 */
export {
  CrashError,
  FaultInjector,
  InjectedFailure,
  WRITE_OPS,
  type Fault,
  type FaultKind,
  type FaultPlan,
  type InjectedFault,
  type OpName,
  type StoreOp,
} from "./faulty-store.js";
export { cleanRun, crashRun, formatLog, type Mode, type RunResult } from "./harness.js";
export {
  InvariantViolation,
  scenarios,
  type CheckApi,
  type ClientApi,
  type Ctx,
  type Outcome,
  type Scenario,
} from "./scenarios.js";
export { rng } from "./rng.js";
export {
  describeTree,
  compareTrees,
  makeCorpus,
  mutateCorpus,
  type CorpusOptions,
  type CorpusScale,
  type Described,
} from "./corpus.js";
