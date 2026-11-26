/**
 * Runs the Jazzer.js fuzz targets in fuzz/targets.ts.
 *
 *   pnpm fuzz [target ...] [--time <seconds>] [--jobs <n>]
 *
 * With no target names, runs every target in turn for --time seconds each (default 60).
 * Each target reads the checked-in seeds in fuzz/corpus/<target>/ and grows a working corpus
 * in fuzz/.work/<target>/ (gitignored, kept between runs). Inputs that break a target are
 * written to fuzz/.work/crashers/<target>/; once fixed, copy them into fuzz/corpus/<target>/
 * so test/fuzz-corpus.test.ts keeps replaying them.
 *
 * Needs glibc 2.38+ (Jazzer's prebuilt engine); on older Linux, run it in a container.
 */
import { spawnSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { targets, type TargetName } from "./targets.js";

const here = dirname(fileURLToPath(import.meta.url)); // fuzz/dist
const fuzzDir = dirname(here);
const require = createRequire(import.meta.url);
const jazzer = join(dirname(require.resolve("@jazzer.js/core/package.json")), "dist/cli.js");

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: { time: { type: "string", default: "60" }, jobs: { type: "string", default: "1" } },
});
const names = (positionals.length ? positionals : Object.keys(targets)) as TargetName[];
for (const n of names) {
  if (!(n in targets)) {
    console.error(`unknown target "${n}"; targets: ${Object.keys(targets).join(", ")}`);
    process.exit(2);
  }
}
const seconds = Number(values.time);
const jobs = Number(values.jobs);

const failed: string[] = [];
for (const name of names) {
  const work = join(fuzzDir, ".work", name);
  const crashers = join(fuzzDir, ".work", "crashers", name);
  mkdirSync(work, { recursive: true });
  mkdirSync(crashers, { recursive: true });
  console.log(`\n=== ${name}: ${seconds}s ===`);
  const args = [
    jazzer,
    join(here, "targets.js"),
    work, // first corpus dir: new inputs are written here
    join(fuzzDir, "corpus", name), // seeds, read-only in practice
    "--fuzzEntryPoint",
    name,
    "--sync",
    "--timeout",
    "10000",
    // Instrument core and the parsers it delegates to; nothing else.
    ...["core/dist/", "/cborg/", "/@scure/bip39/"].flatMap((p) => ["-i", p]),
    ...["@jazzer.js/", "fuzz/dist/"].flatMap((p) => ["-e", p]),
    "--",
    `-max_total_time=${seconds}`,
    `-artifact_prefix=${crashers}/`,
    "-max_len=65536",
    "-print_final_stats=1",
    ...(jobs > 1 ? [`-jobs=${jobs}`, `-workers=${jobs}`] : []),
  ];
  const r = spawnSync(process.execPath, args, { stdio: "inherit", cwd: fuzzDir });
  if (r.status !== 0) failed.push(`${name} (exit ${r.status ?? r.signal})`);
}

if (failed.length) {
  console.error(`\nfuzzing found problems in: ${failed.join(", ")}`);
  console.error(`crashing inputs are in ${join(fuzzDir, ".work", "crashers")}`);
  process.exit(1);
}
console.log(`\nall ${names.length} targets ran ${seconds}s with no findings`);
