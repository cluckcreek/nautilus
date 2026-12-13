/**
 * `pnpm bench`: the performance benchmark (M1-20). Against the S3 emulator when
 * NAUTILUS_TEST_S3_ENDPOINT is set (a new bucket each run, emptied afterwards), else in memory
 * (whose objects then count in the peak memory: fine for small runs only).
 *
 *   pnpm bench [--gib 10] [--small-files 100000] [--seed 1] [--dir <folder>] [--json <file>]
 *              [--md <file>] [--no-verify] [--check]
 *
 * --check exits 1 if anything is over budget (bench.ts, BUDGET).
 */
import { CreateBucketCommand, DeleteBucketCommand, S3Client } from "@aws-sdk/client-s3";
import { MemoryStore, S3Store, type ObjectStore } from "@nautilus/core";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { checkBudget, nearBudget, runBench, toMarkdown } from "./bench.js";

const { values: a } = parseArgs({
  options: {
    gib: { type: "string", default: "10" },
    "small-files": { type: "string", default: "100000" },
    seed: { type: "string", default: "1" },
    dir: { type: "string" },
    json: { type: "string" },
    md: { type: "string" },
    "no-verify": { type: "boolean", default: false },
    check: { type: "boolean", default: false },
  },
});

const endpoint = process.env.NAUTILUS_TEST_S3_ENDPOINT;
const region = "us-east-1";

async function bucket(): Promise<{
  store: ObjectStore;
  name?: string;
  done: () => Promise<void>;
}> {
  if (!endpoint) return { store: new MemoryStore(), done: async () => {} };
  const name = `nautilus-bench-${Date.now()}`;
  const client = new S3Client({ region, endpoint, forcePathStyle: true });
  await client.send(new CreateBucketCommand({ Bucket: name }));
  const store = new S3Store({ bucket: name, region, endpoint, forcePathStyle: true });
  return {
    store,
    name,
    done: async () => {
      // Empty it, so the emulator's disk doesn't fill up run after run.
      for await (const o of store.list("")) await store.delete(o.key);
      await client.send(new DeleteBucketCommand({ Bucket: name })).catch(() => {});
    },
  };
}

const dir = a.dir ?? mkdtempSync(join(tmpdir(), "nautilus-bench-"));
const { store, name, done } = await bucket();
try {
  const result = await runBench({
    store,
    dir,
    seed: Number(a.seed),
    bytes: Math.round(Number(a.gib) * 1024 ** 3),
    smallFiles: Number(a["small-files"]),
    verify: !a["no-verify"],
    ...(endpoint && name ? { restoreIn: { endpoint, bucket: name, region } } : {}),
    log: (l) => console.log(l),
  });
  const md = toMarkdown(result);
  console.log(`\n${md}`);
  if (a.json) writeFileSync(a.json, JSON.stringify(result, null, 2) + "\n");
  if (a.md) writeFileSync(a.md, md + "\n");
  const over = checkBudget(result);
  const near = nearBudget(result);
  if (near.length) console.log(`\nNear budget:\n${near.map((l) => `- ${l}`).join("\n")}`);
  if (over.length) {
    console.log(`\nOver budget:\n${over.map((l) => `- ${l}`).join("\n")}`);
    if (a.check) process.exitCode = 1;
  } else console.log(`\nWithin budget (store: ${endpoint ? "S3 emulator" : "memory"}).`);
} finally {
  await done();
  if (!a.dir) rmSync(dir, { recursive: true, force: true });
}
