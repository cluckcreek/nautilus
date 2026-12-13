/**
 * The restore-and-compare gate (M1-18): a seeded corpus of the cases backups get wrong is backed up
 * by core over several runs, with changes between them, and every snapshot is restored twice, by
 * core (M1-11) and by this package's independent CLI (M1-13). Each restore must equal the source as
 * it was at that run: contents, sizes, modes, mtimes and symlink targets.
 *
 * Against the S3 emulator when NAUTILUS_TEST_S3_ENDPOINT and NAUTILUS_TEST_S3_BUCKET are set (a
 * fresh bucket per run), else in memory. NAUTILUS_GATE_SCALE=nightly makes a corpus of over 5 GiB
 * with a file of more than 4096 chunks; NAUTILUS_GATE_SEED picks the corpus (default 1).
 *
 * It runs only with NAUTILUS_GATE=1 (`pnpm gate`), in its own CI job so that it can be required
 * for merge on its own, rather than in every `pnpm test`.
 */
import { CreateBucketCommand, S3Client } from "@aws-sdk/client-s3";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ARGON2_TEST_PARAMS,
  createVault,
  MemoryStore,
  newDeviceId,
  restoreSnapshot,
  runBackup,
  S3Store,
  StateDb,
  type ObjectStore,
} from "@nautilus/core";
import {
  compareTrees,
  describeTree,
  makeCorpus,
  mutateCorpus,
  type CorpusScale,
} from "../../testkit/src/corpus.js";
import { main } from "../src/cli/main.js";
import { S3Source } from "../src/reader/index.js";
import { fakeS3 } from "./fixture.js";

const scale = (process.env.NAUTILUS_GATE_SCALE ?? "ci") as CorpusScale;
const seed = Number(process.env.NAUTILUS_GATE_SEED ?? 1);
const endpoint = process.env.NAUTILUS_TEST_S3_ENDPOINT;
const emulated = !!(endpoint && process.env.NAUTILUS_TEST_S3_BUCKET);
const RUNS = 4;
const PASS = "gate passphrase";
const region = "us-east-1";

async function bucketStore(): Promise<{ store: ObjectStore; bucket: string }> {
  if (!emulated) return { store: new MemoryStore(), bucket: "memory" };
  const bucket = `nautilus-gate-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  const client = new S3Client({ region, endpoint: endpoint!, forcePathStyle: true });
  await client.send(new CreateBucketCommand({ Bucket: bucket }));
  return {
    store: new S3Store({ bucket, region, endpoint: endpoint!, forcePathStyle: true }),
    bucket,
  };
}

/** The bucket as a map, for the CLI's fake S3 client when the store is in memory. */
async function objectsOf(store: ObjectStore): Promise<Map<string, Uint8Array>> {
  const out = new Map<string, Uint8Array>();
  for await (const o of store.list("")) out.set(o.key, (await store.get(o.key)).body);
  return out;
}

describe.runIf(process.env.NAUTILUS_GATE === "1")(
  `restore-and-compare gate (M1-18, ${scale}, seed ${seed}, ${emulated ? "S3 emulator" : "memory"})`,
  () => {
    it(
      "restores every snapshot of several runs, with core and the CLI, equal to the source",
      async () => {
        const base = mkdtempSync(join(tmpdir(), "nautilus-gate-"));
        const src = join(base, "corpus", "Data");
        makeCorpus(src, { seed, scale });
        const spoolDir = join(base, "spool");
        mkdirSync(spoolDir);

        const { store, bucket } = await bucketStore();
        const { vault } = await createVault({ store, passphrase: PASS, kdf: ARGON2_TEST_PARAMS });
        const device = newDeviceId();
        await vault.updateBody((b) => {
          b.devices.push({ id: device, name: "Gate", pub: Buffer.alloc(32, 1), added: 1 });
        });
        const { db } = StateDb.open(join(base, "state.db"), { vaultId: vault.vaultId });
        const root = db.addRoot(Buffer.from(src));

        for (let run = 0; run < RUNS; run++) {
          if (run > 0) mutateCorpus(src, seed, run);
          const expected = describeTree(src);
          const r = await runBackup(vault, store, db, [root], {
            device,
            spoolDir,
            excludedPaths: [],
            // At CI scale no file has 4096 chunks: lower the threshold so chunk lists are exercised.
            ...(scale === "ci" ? { test: { chunkLists: { threshold: 8, size: 8 } } } : {}),
          });
          expect(r.issues, `run ${run}`).toEqual([]);

          // Core's restore engine.
          const byCore = join(base, `core-${run}`);
          const report = await restoreSnapshot(
            { store, keys: vault.keys, vaultId: vault.vaultId },
            { snapshot: r.snapshot, into: byCore },
          );
          expect(report.failed, `run ${run}`).toEqual([]);
          expect(report.renamed, `run ${run}`).toEqual([]);
          expect(
            compareTrees(expected, describeTree(join(byCore, "Data"))),
            `core, run ${run}`,
          ).toEqual([]);
          rmSync(byCore, { recursive: true, force: true });

          // The independent CLI.
          const byCli = join(base, `cli-${run}`);
          const err: string[] = [];
          const objects = emulated ? null : await objectsOf(store);
          const code = await main(
            [
              "restore",
              r.snapshot,
              "--to",
              byCli,
              "--bucket",
              bucket,
              "--region",
              region,
              ...(emulated ? ["--endpoint", endpoint!] : []),
            ],
            {
              out: () => {},
              err: (l) => err.push(l),
              secret: async () => PASS,
              ...(objects
                ? { source: (x) => new S3Source({ ...x, client: fakeS3(objects).client }) }
                : {}),
            },
          );
          expect(code, err.join("\n")).toBe(0);
          expect(
            compareTrees(expected, describeTree(join(byCli, "Data"))),
            `CLI, run ${run}`,
          ).toEqual([]);
          rmSync(byCli, { recursive: true, force: true });
        }
        db.close();
        rmSync(base, { recursive: true, force: true });
      },
      scale === "nightly" ? 4 * 60 * 60_000 : 10 * 60_000,
    );
  },
);
