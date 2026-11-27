/**
 * Runs crash scenarios over many seeds.
 *
 *   pnpm --filter @nautilus/testkit crash [--seeds 1000] [--from <seed>] [--seed <n>]
 *        [--mode in-process|process|both] [--scenario <name> ...]
 *
 * Without --from, seeds start at a random value (printed), so nightly runs explore new
 * schedules; CI passes --from 1 for a fixed set. A failing seed is printed with its schedule and
 * operation log; rerun just that one with --seed <n> --scenario <name> --mode <mode>.
 */
import { parseArgs } from "node:util";
import { crashRun, formatLog, type Mode } from "./harness.js";
import { scenarios } from "./scenarios.js";

const { values } = parseArgs({
  options: {
    seeds: { type: "string", default: "100" },
    from: { type: "string" },
    seed: { type: "string" },
    mode: { type: "string", default: "in-process" },
    scenario: { type: "string", multiple: true },
  },
});

const names = values.scenario?.length ? values.scenario : Object.keys(scenarios);
for (const n of names)
  if (!scenarios[n])
    throw new Error(`unknown scenario ${n}; have ${Object.keys(scenarios).join(", ")}`);
const modes: Mode[] = values.mode === "both" ? ["in-process", "process"] : [values.mode as Mode];
let seeds: number[];
if (values.seed !== undefined) seeds = [Number(values.seed)];
else {
  const from =
    values.from !== undefined ? Number(values.from) : Math.floor(Math.random() * 2 ** 31);
  seeds = Array.from({ length: Number(values.seeds) }, (_, i) => from + i);
  console.log(`seeds ${from}..${from + seeds.length - 1}`);
}

let failures = 0;
for (const mode of modes) {
  for (const name of names) {
    const start = Date.now();
    let crashed = 0;
    let faulted = 0;
    for (const seed of seeds) {
      const r = await crashRun(name, seed, mode);
      if (r.faults.length) faulted++;
      if (r.outcomes.some((o) => o.status === "crashed")) crashed++;
      if (r.violation) {
        failures++;
        console.error(`\nFAIL ${name} (${mode}) seed ${seed}: ${r.violation}`);
        console.error(`  schedule: ${r.plan}`);
        console.error(
          `  outcomes: ${r.outcomes.map((o) => `${o.client}=${o.status}${o.error ? `(${o.error.name})` : ""}`).join(" ")}`,
        );
        console.error(formatLog(r));
      }
    }
    const secs = ((Date.now() - start) / 1000).toFixed(1);
    console.log(
      `${name} (${mode}): ${seeds.length} seeds, ${faulted} with faults, ${crashed} with a crash, ${secs}s`,
    );
  }
}
if (failures) {
  console.error(`\n${failures} invariant violation(s)`);
  process.exit(1);
}
console.log("no invariant violations");
