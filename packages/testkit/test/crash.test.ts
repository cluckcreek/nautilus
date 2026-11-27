/**
 * The crash scenarios over a fixed set of seeds: every scenario in-process (all fault kinds)
 * and with real processes killed by SIGKILL. `pnpm crash` runs many more seeds; nightly runs
 * fresh ones.
 */
import { describe, expect, it } from "vitest";
import { createVault, openVault, VAULT_JSON_KEY } from "@nautilus/core";
import { crashRun, formatLog, scenarios, type RunResult, type Scenario } from "../src/index.js";

const IN_PROCESS_SEEDS = Number(process.env.NAUTILUS_CRASH_SEEDS ?? 25);
const PROCESS_SEEDS = Number(process.env.NAUTILUS_CRASH_PROCESS_SEEDS ?? 4);

const describeViolation = (r: RunResult) =>
  `${r.scenario} (${r.mode}) seed ${r.seed}: ${r.violation}\n  schedule: ${r.plan}\n${formatLog(r)}`;

describe("crash scenarios", () => {
  for (const name of Object.keys(scenarios)) {
    it(`${name}: in-process, seeds 1..${IN_PROCESS_SEEDS}`, async () => {
      for (let seed = 1; seed <= IN_PROCESS_SEEDS; seed++) {
        const r = await crashRun(name, seed, "in-process");
        if (r.violation) expect.fail(describeViolation(r));
      }
    });
    it(`${name}: separate processes, seeds 1..${PROCESS_SEEDS}`, async () => {
      for (let seed = 1; seed <= PROCESS_SEEDS; seed++) {
        const r = await crashRun(name, seed, "process");
        if (r.violation) expect.fail(describeViolation(r));
      }
    });
  }
});

describe("the harness catches crash-unsafe code", () => {
  // Replaces vault.json by deleting it and writing it again: not atomic, so a crash between
  // the two steps loses the vault. The harness must find a seed that shows it.
  const unsafe: Scenario = {
    name: "unsafe-rewrite",
    description: "Rewrites vault.json non-atomically.",
    clients: 1,
    async setup(store) {
      const { vault } = await createVault({
        store,
        passphrase: "p",
        kdf: { opslimit: 2, memlimit: 64 * 1024 * 1024 },
      });
      vault.lock();
      return {};
    },
    async run({ store }) {
      const { body } = await store.get(VAULT_JSON_KEY);
      await store.delete(VAULT_JSON_KEY);
      await store.putIfAbsent(VAULT_JSON_KEY, body);
    },
    async check({ store }) {
      await openVault(store); // throws NotFoundError if the vault is gone
    },
  };

  it("finds the lost vault in-process", async () => {
    let found: RunResult | undefined;
    for (let seed = 1; seed <= 200 && !found; seed++) {
      const r = await crashRun(unsafe, seed, "in-process");
      if (r.violation) found = r;
    }
    expect(found?.violation).toMatch(/NotFoundError/);
  });

  it("really kills client processes, before and after their writes land", async () => {
    // Child processes only run built-in scenarios, so check the kills themselves instead.
    const kinds = new Set<string>();
    for (let seed = 1; seed <= 12; seed++) {
      const r = await crashRun("update-body", seed, "process");
      expect(r.violation).toBeUndefined();
      if (r.outcomes[0]!.status === "crashed") kinds.add(r.faults[0]!.fault.kind);
    }
    expect([...kinds].sort()).toEqual(["crash-after", "crash-before"]);
  });
});
