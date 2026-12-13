import { MemoryStore } from "@nautilus/core";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  BUDGET,
  checkBudget,
  nearBudget,
  runBench,
  toMarkdown,
  type BenchResult,
} from "../src/bench.js";

describe("benchmark (M1-20)", () => {
  it("runs every step on a small corpus, restores it intact and stays within budget", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nautilus-bench-test-"));
    try {
      const r = await runBench({
        store: new MemoryStore(),
        dir,
        seed: 3,
        bytes: 40 * 1024 * 1024,
        smallFiles: 500,
      });
      expect(r.steps.map((s) => s.step)).toEqual([
        "backup",
        "rerun-unchanged",
        "rerun-edited",
        "restore",
      ]);
      expect(r.restoreMatches).toBe(true);
      const [first, same, edited] = r.steps;
      expect(first!.files).toBe(r.corpus.files);
      expect(first!.packs).toBeGreaterThan(0);
      // Copies are stored once.
      expect(first!.newBytes).toBeLessThan(r.corpus.bytes);
      expect(same!.requests.putsByPrefix).toEqual({ locks: 1, snapshots: 1 });
      expect(same!.newBytes).toBe(0);
      expect(edited!.newBytes).toBeGreaterThan(0);
      expect(edited!.newBytes).toBeLessThan(first!.newBytes! / 4);
      expect(toMarkdown(r)).toContain("| rerun-unchanged |");
      // Memory isn't held to the budget here: MemoryStore keeps the whole vault in the process.
      expect(checkBudget(r, { ...BUDGET, peakRss: Infinity })).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 120_000);

  it("reports what's over budget", () => {
    const step = (s: string, o: object) => ({
      step: s,
      seconds: 1,
      bytes: 1,
      files: 100_000,
      mibPerSecond: 1,
      peakRss: 100,
      startRss: 50,
      requests: {
        get: 0,
        getRange: 0,
        head: 0,
        put: 0,
        list: 0,
        delete: 0,
        bytesUp: 0,
        bytesDown: 0,
        putsByPrefix: {},
      },
      ...o,
    });
    const r = {
      corpus: { files: 1, bytes: 1, smallFiles: 1, seconds: 1 },
      node: "",
      platform: "",
      restoreMatches: false,
      steps: [
        step("backup", { peakRss: 600 * 1024 * 1024, newBytes: 2 ** 30 }),
        step("rerun-unchanged", {
          seconds: 61,
          requests: { ...step("x", {}).requests, put: 3, putsByPrefix: { packs: 1 } },
        }),
      ],
    } as BenchResult;
    expect(checkBudget(r)).toEqual([
      "backup held 600.0 MiB (budget 500.0 MiB)",
      "the unchanged rerun took 61.0 s (budget 60 s)",
      "the unchanged rerun uploaded 1 packs and 0 index files (budget 0)",
      "the restore differs from the source",
    ]);
    expect(nearBudget(r)).toEqual([]);

    // Too many PUTs for what a first backup stored, and too many requests for an unchanged rerun;
    // a step near its memory budget is only a warning.
    const quiet = step("x", {}).requests;
    const r2 = {
      ...r,
      restoreMatches: true,
      steps: [
        step("backup", {
          peakRss: 480 * 1024 * 1024,
          newBytes: 2 * 2 ** 30,
          requests: { ...quiet, put: 91 },
        }),
        step("rerun-unchanged", { requests: { ...quiet, get: 30, list: 21 } }),
      ],
    } as BenchResult;
    expect(checkBudget(r2)).toEqual([
      "the first backup made 91 PUTs for 2.00 GiB (budget 40/GiB)",
      "the unchanged rerun made 51 requests (budget 50)",
    ]);
    expect(nearBudget(r2)).toEqual(["backup held 480.0 MiB, near the budget of 500.0 MiB"]);
    // At the limit is within it.
    r2.steps[0]!.requests.put = 90;
    r2.steps[1]!.requests.list = 20;
    expect(checkBudget(r2)).toEqual([]);
  });
});
