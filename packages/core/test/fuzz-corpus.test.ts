/**
 * Replays every input in fuzz/corpus/ through its fuzz target: the seeds, and any crasher
 * Jazzer found that has since been fixed. A target throwing here is a regression.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { targets, type TargetName } from "../fuzz/targets.js";

const corpus = fileURLToPath(new URL("../fuzz/corpus", import.meta.url));

describe("fuzz corpus", () => {
  for (const name of Object.keys(targets) as TargetName[]) {
    const files = readdirSync(join(corpus, name)).sort();
    it(`${name}: ${files.length} inputs`, () => {
      expect(files.length).toBeGreaterThan(0);
      const rejectedSeeds: string[] = [];
      for (const f of files) {
        const input = readFileSync(join(corpus, name, f));
        let accepted: boolean;
        try {
          accepted = targets[name](input);
        } catch (e) {
          throw new Error(`${name}/${f}: ${(e as Error).name}: ${(e as Error).message}`, {
            cause: e,
          });
        }
        // Seeds are valid input, so the fuzzer starts on the accepting paths. If a format
        // change breaks them, regenerate with `pnpm fuzz:seeds`.
        if (f.startsWith("seed-") && !accepted) rejectedSeeds.push(f);
      }
      expect(rejectedSeeds).toEqual([]);
    });
  }
});
