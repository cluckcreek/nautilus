/**
 * The performance and resource benchmark (M1-20): backs up a seeded, mixed corpus, backs it up
 * again unchanged and after a few edits, then restores it, and records for each step the time,
 * throughput, peak memory, requests by kind and packs written. `checkBudget` holds the results to
 * the budget below.
 *
 * Run it with `pnpm bench` (see bench-cli.ts) against the S3 emulator; a small run with
 * MemoryStore is what the tests do.
 */
import {
  ARGON2_TEST_PARAMS,
  createVault,
  newDeviceId,
  restoreSnapshot,
  runBackup,
  StateDb,
  type BackupRoot,
  type ByteRange,
  type GetOptions,
  type ListOptions,
  type ObjectInfo,
  type ObjectStore,
  type PutOptions,
  type UnlockedVault,
} from "@nautilus/core";
import { closeSync, mkdirSync, openSync, readSync, statSync, writeSync } from "node:fs";
import { execFile } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { compareTrees, describeTree, writeRandom } from "./corpus.js";
import { pick, rng } from "./rng.js";

const KiB = 1024;
const MiB = 1024 * KiB;
const GiB = 1024 * MiB;

// ---- the corpus ----

export interface BenchCorpusOptions {
  seed: number;
  /** About how many bytes in all. */
  bytes: number;
  /** How many small files (100 B to 64 KiB, most of them a few KiB), in folders of 100. */
  smallFiles: number;
}

export interface CorpusSummary {
  files: number;
  bytes: number;
  /** The larger files, for the edit step. */
  large: string[];
  small: string[];
}

/**
 * Small files first (as many as asked), then medium ones (1–32 MiB) for about a third of what's
 * left, a few copies of them (dedup), and large ones (64 MiB to 2 GiB) for the rest.
 */
export function makeBenchCorpus(dir: string, o: BenchCorpusOptions): CorpusSummary {
  const r = rng(o.seed);
  const out: CorpusSummary = { files: 0, bytes: 0, large: [], small: [] };
  const add = (path: string, size: number) => {
    writeRandom(path, size, r);
    out.files++;
    out.bytes += size;
  };
  // Small: sizes spread evenly on a log scale, 100 B to 64 KiB.
  for (let i = 0; i < o.smallFiles; i++) {
    const d = join(dir, "small", String(Math.floor(i / 10_000)), String(Math.floor(i / 100) % 100));
    if (i % 100 === 0) mkdirSync(d, { recursive: true });
    const size = Math.round(100 * Math.pow(655.36, r()));
    const p = join(d, `f${i}.dat`);
    add(p, size);
    out.small.push(p);
  }
  const rest = Math.max(0, o.bytes - out.bytes);
  mkdirSync(join(dir, "medium"), { recursive: true });
  const mediumEnd = out.bytes + rest / 3;
  const medium: { path: string; size: number }[] = [];
  for (let i = 0; out.bytes < mediumEnd; i++) {
    const size = Math.min(MiB + pick(r, 31 * MiB), Math.max(1, Math.ceil(mediumEnd - out.bytes)));
    const p = join(dir, "medium", `m${i}.bin`);
    add(p, size);
    medium.push({ path: p, size });
  }
  // Copies of one medium file in ten: the same bytes, stored once.
  mkdirSync(join(dir, "copies"), { recursive: true });
  for (let i = 0; i < medium.length; i += 10) {
    const p = join(dir, "copies", `c${i}.bin`);
    copyBytes(medium[i]!.path, p);
    out.files++;
    out.bytes += medium[i]!.size;
  }
  mkdirSync(join(dir, "large"), { recursive: true });
  const end = Math.max(o.bytes, out.bytes);
  for (let i = 0; out.bytes < end; i++) {
    const size = Math.min(64 * MiB + pick(r, 2 * GiB - 64 * MiB), Math.ceil(end - out.bytes));
    const p = join(dir, "large", `l${i}.bin`);
    add(p, size);
    out.large.push(p);
  }
  return out;
}

function copyBytes(from: string, to: string): void {
  // The source was just written from the same keystream: read it back a MiB at a time.
  const fd = openSync(to, "w");
  const src = openSync(from, "r");
  const buf = Buffer.alloc(MiB);
  try {
    for (let pos = 0; ;) {
      const n = readInto(src, buf, pos);
      if (n === 0) break;
      writeSync(fd, buf, 0, n);
      pos += n;
    }
  } finally {
    closeSync(fd);
    closeSync(src);
  }
}

const readInto = (fd: number, buf: Buffer, pos: number) => readSync(fd, buf, 0, buf.length, pos);

/**
 * A typical day's edits: one small file in a hundred rewritten, and 1 MiB overwritten in the
 * middle of each large file (whose other chunks stay the same).
 */
export function editBenchCorpus(c: CorpusSummary, seed: number): { files: number; bytes: number } {
  const r = rng(seed ^ 0x5eed);
  let files = 0;
  let bytes = 0;
  for (let i = 0; i < c.small.length; i += 100) {
    const size = Math.round(100 * Math.pow(655.36, r()));
    writeRandom(c.small[i]!, size, r);
    files++;
    bytes += size;
  }
  for (const p of c.large) {
    const size = statSync(p).size;
    const fd = openSync(p, "r+");
    try {
      const patch = Buffer.alloc(MiB);
      for (let j = 0; j < patch.length; j++) patch[j] = pick(r, 256);
      writeSync(fd, patch, 0, Math.min(MiB, size), Math.floor(size / 2));
    } finally {
      closeSync(fd);
    }
    files++;
    bytes += MiB;
  }
  return { files, bytes };
}

// ---- measuring ----

export interface RequestCounts {
  get: number;
  getRange: number;
  head: number;
  put: number;
  list: number;
  delete: number;
  /** Bytes sent and received in bodies. */
  bytesUp: number;
  bytesDown: number;
  /** PUTs by the key's first path segment: packs, index, snapshots, locks... */
  putsByPrefix: Record<string, number>;
}

const noRequests = (): RequestCounts => ({
  get: 0,
  getRange: 0,
  head: 0,
  put: 0,
  list: 0,
  delete: 0,
  bytesUp: 0,
  bytesDown: 0,
  putsByPrefix: {},
});

/** Counts requests on the way through. A listing counts one request per 1,000 keys, as S3 pages. */
export class CountingStore implements ObjectStore {
  counts = noRequests();
  constructor(readonly inner: ObjectStore) {}

  /** The counts so far, starting again from zero. */
  take(): RequestCounts {
    const c = this.counts;
    this.counts = noRequests();
    return c;
  }

  #put(key: string, n: number) {
    this.counts.put++;
    this.counts.bytesUp += n;
    const p = key.split("/")[0]!;
    this.counts.putsByPrefix[p] = (this.counts.putsByPrefix[p] ?? 0) + 1;
  }

  async get(key: string, opts?: GetOptions) {
    this.counts.get++;
    const r = await this.inner.get(key, opts);
    this.counts.bytesDown += r.body.length;
    return r;
  }
  async getRange(key: string, range: ByteRange) {
    this.counts.getRange++;
    const r = await this.inner.getRange(key, range);
    this.counts.bytesDown += r.body.length;
    return r;
  }
  head(key: string) {
    this.counts.head++;
    return this.inner.head(key);
  }
  putIfAbsent(key: string, body: Uint8Array, opts?: PutOptions) {
    this.#put(key, body.length);
    return this.inner.putIfAbsent(key, body, opts);
  }
  putIfMatch(key: string, body: Uint8Array, etag: string, opts?: PutOptions) {
    this.#put(key, body.length);
    return this.inner.putIfMatch(key, body, etag, opts);
  }
  async *list(prefix: string, opts?: ListOptions): AsyncIterable<ObjectInfo> {
    this.counts.list++;
    let n = 0;
    for await (const o of this.inner.list(prefix, opts)) {
      // S3 pages hold 1,000 keys: a further page begins at keys 1,001, 2,001...
      if (++n > 1 && (n - 1) % 1000 === 0) this.counts.list++;
      yield o;
    }
  }
  delete(key: string) {
    this.counts.delete++;
    return this.inner.delete(key);
  }
}

/**
 * The most memory the process held while `f` ran: sampled every 20 ms, and the OS's own peak when
 * that rose meanwhile (a sample can miss a spike while the event loop is busy).
 */
export async function peakRss<T>(
  f: () => Promise<T>,
): Promise<{ value: T; peakRss: number; startRss: number }> {
  (globalThis as { gc?: () => void }).gc?.();
  const startRss = process.memoryUsage.rss();
  const osPeakBefore = process.resourceUsage().maxRSS * 1024;
  let peak = process.memoryUsage.rss();
  const timer = setInterval(() => (peak = Math.max(peak, process.memoryUsage.rss())), 20);
  try {
    const value = await f();
    peak = Math.max(peak, process.memoryUsage.rss());
    const osPeak = process.resourceUsage().maxRSS * 1024;
    if (osPeak > osPeakBefore) peak = Math.max(peak, osPeak);
    return { value, peakRss: peak, startRss };
  } finally {
    clearInterval(timer);
  }
}

// ---- the benchmark ----

export interface StepResult {
  step: "backup" | "rerun-unchanged" | "rerun-edited" | "restore";
  seconds: number;
  /** Bytes read from disk (backup) or written to it (restore). */
  bytes: number;
  files: number;
  /** MiB per second over `bytes`. */
  mibPerSecond: number;
  peakRss: number;
  /** The process's memory as the step began: what earlier steps left behind. */
  startRss: number;
  requests: RequestCounts;
  /** Packs uploaded (backups only). */
  packs?: number;
  /** Bytes of chunks the vault didn't hold yet (backups only). */
  newBytes?: number;
}

export interface BenchResult {
  corpus: { files: number; bytes: number; smallFiles: number; seconds: number };
  steps: StepResult[];
  /** Whether the restore matched the source (when checked). */
  restoreMatches?: boolean;
  node: string;
  platform: string;
}

export interface BenchOptions extends BenchCorpusOptions {
  store: ObjectStore;
  /** An empty folder to work in: the corpus, the spool, the state and the restore go here. */
  dir: string;
  /**
   * Restore in a process of its own, from this bucket on the S3 emulator, so its memory isn't
   * mixed with what the backups left behind. Default: in this process.
   */
  restoreIn?: { endpoint: string; bucket: string; region: string };
  /** Compare the restore with the source (hashes everything twice more). Default true. */
  verify?: boolean;
  log?: (line: string) => void;
}

const PASSPHRASE = "bench passphrase";

/** Runs bench-restore.js in a new process: see there. */
function restoreInChild(
  at: NonNullable<BenchOptions["restoreIn"]>,
  snapshot: string,
  into: string,
): Promise<{
  failed: { path: string; error: string }[];
  peakRss: number;
  startRss: number;
  requests: RequestCounts;
}> {
  const script = fileURLToPath(new URL("./bench-restore.js", import.meta.url));
  const arg = JSON.stringify({ ...at, passphrase: PASSPHRASE, snapshot, into });
  return new Promise((resolve, reject) => {
    execFile(
      process.execPath,
      ["--expose-gc", "--disable-warning=ExperimentalWarning", script, arg],
      { maxBuffer: 64 * MiB },
      (err, stdout, stderr) => {
        if (err) return reject(new Error(`the restore process failed: ${stderr || err.message}`));
        if (process.env.NAUTILUS_BENCH_DEBUG) process.stderr.write(stderr);
        resolve(JSON.parse(stdout.trim().split("\n").pop()!));
      },
    );
  });
}

export async function runBench(o: BenchOptions): Promise<BenchResult> {
  const log = o.log ?? (() => {});
  const src = join(o.dir, "source");
  const t0 = performance.now();
  log(`making the corpus: ${fmtBytes(o.bytes)}, ${o.smallFiles} small files`);
  const corpus = makeBenchCorpus(src, o);
  const corpusSeconds = (performance.now() - t0) / 1000;
  log(`  ${corpus.files} files, ${fmtBytes(corpus.bytes)} in ${corpusSeconds.toFixed(1)} s`);

  const store = new CountingStore(o.store);
  const { vault } = await createVault({
    store,
    passphrase: PASSPHRASE,
    kdf: ARGON2_TEST_PARAMS,
  });
  const device = newDeviceId();
  await vault.updateBody((b) => {
    b.devices.push({ id: device, name: "Bench", pub: Buffer.alloc(32, 1), added: 1 });
  });
  const spoolDir = join(o.dir, "spool");
  mkdirSync(spoolDir);
  const { db } = StateDb.open(join(o.dir, "state.db"), { vaultId: vault.vaultId });
  const root = db.addRoot(Buffer.from(src));
  store.take();

  const steps: StepResult[] = [];
  let snapshot = "";
  const backup = async (step: StepResult["step"]) => {
    log(`${step}...`);
    const start = performance.now();
    const {
      value: r,
      peakRss: rss,
      startRss,
    } = await peakRss(() =>
      runBackup(vault, store, db, [root as BackupRoot], { device, spoolDir, excludedPaths: [] }),
    );
    const seconds = (performance.now() - start) / 1000;
    snapshot = r.snapshot;
    const s: StepResult = {
      step,
      seconds,
      bytes: r.stats.bytes,
      files: r.stats.files,
      mibPerSecond: r.stats.bytes / MiB / seconds,
      peakRss: rss,
      startRss,
      requests: store.take(),
      packs: r.packs,
      newBytes: r.stats.newBytes,
    };
    if (r.issueCount) throw new Error(`${step}: ${r.issueCount} files had issues`);
    steps.push(s);
    log(`  ${summary(s)}`);
    log(`  memory after: ${memLine()}`);
  };

  await backup("backup");
  await backup("rerun-unchanged");
  editBenchCorpus(corpus, o.seed);
  await backup("rerun-edited");

  const into = join(o.dir, "restored");
  log("restore...");
  const start = performance.now();
  const got = o.restoreIn
    ? await restoreInChild(o.restoreIn, snapshot, into)
    : await peakRss(() => restoreSnapshot(keysOf(vault, store), { snapshot, into })).then(
        ({ value, peakRss: p, startRss: s }) => ({
          failed: value.failed,
          peakRss: p,
          startRss: s,
          requests: store.take(),
        }),
      );
  const seconds = (performance.now() - start) / 1000;
  if (got.failed.length)
    throw new Error(`restore: ${got.failed.length} entries failed: ${got.failed[0]?.error}`);
  const restored: StepResult = {
    step: "restore",
    seconds,
    bytes: steps[2]!.bytes,
    files: steps[2]!.files,
    mibPerSecond: steps[2]!.bytes / MiB / seconds,
    peakRss: got.peakRss,
    startRss: got.startRss,
    requests: got.requests,
  };
  steps.push(restored);
  log(`  ${summary(restored)}`);

  let restoreMatches: boolean | undefined;
  if (o.verify ?? true) {
    log("comparing the restore with the source...");
    const diff = compareTrees(describeTree(src), describeTree(join(into, "source")));
    restoreMatches = diff.length === 0;
    if (!restoreMatches) log(`  differs: ${diff.slice(0, 5).join("; ")}`);
  }
  db.close();
  return {
    corpus: {
      files: corpus.files,
      bytes: corpus.bytes,
      smallFiles: o.smallFiles,
      seconds: corpusSeconds,
    },
    steps,
    ...(restoreMatches !== undefined ? { restoreMatches } : {}),
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
  };
}

const keysOf = (v: UnlockedVault, store: ObjectStore) => ({
  store,
  keys: v.keys,
  vaultId: v.vaultId,
});

// ---- the budget ----

export interface Budget {
  /** Most memory any step may hold. */
  peakRss: number;
  /** Longest an unchanged rerun of 100k files may take; scaled to the corpus's file count. */
  unchangedSecondsPer100kFiles: number;
  /**
   * Most PUTs a first backup may make per GiB it stores: packs average 32 MiB, so about 32 per
   * GiB, plus index files and the snapshot.
   */
  putsPerGiB: number;
  /** Most requests an unchanged rerun may make in all, whatever the corpus's size. */
  unchangedRequests: number;
}

export const BUDGET: Budget = {
  peakRss: 500 * MiB,
  unchangedSecondsPer100kFiles: 60,
  putsPerGiB: 40,
  unchangedRequests: 50,
};

/** Steps within budget but this close to its memory limit are reported as warnings. */
export const NEAR_BUDGET = 0.9;

/** Memory readings within budget but near it: worth watching, not failing. */
export function nearBudget(r: BenchResult, b: Budget = BUDGET): string[] {
  return r.steps
    .filter((s) => s.peakRss <= b.peakRss && s.peakRss > NEAR_BUDGET * b.peakRss)
    .map((s) => `${s.step} held ${fmtBytes(s.peakRss)}, near the budget of ${fmtBytes(b.peakRss)}`);
}

/** What's over budget, as sentences; empty when nothing is. */
export function checkBudget(r: BenchResult, b: Budget = BUDGET): string[] {
  const out: string[] = [];
  for (const s of r.steps)
    if (s.peakRss > b.peakRss)
      out.push(`${s.step} held ${fmtBytes(s.peakRss)} (budget ${fmtBytes(b.peakRss)})`);
  const first = r.steps.find((s) => s.step === "backup");
  if (first) {
    const gib = Math.max(first.newBytes ?? first.bytes, GiB / 4) / GiB;
    if (first.requests.put > b.putsPerGiB * gib + 10)
      out.push(
        `the first backup made ${first.requests.put} PUTs for ${gib.toFixed(2)} GiB (budget ${b.putsPerGiB}/GiB)`,
      );
  }
  const same = r.steps.find((s) => s.step === "rerun-unchanged");
  if (same) {
    const limit = (b.unchangedSecondsPer100kFiles * Math.max(same.files, 10_000)) / 100_000;
    if (same.seconds > limit)
      out.push(
        `the unchanged rerun took ${same.seconds.toFixed(1)} s (budget ${limit.toFixed(0)} s)`,
      );
    const p = same.requests.putsByPrefix;
    if (p.packs || p.index)
      out.push(
        `the unchanged rerun uploaded ${p.packs ?? 0} packs and ${p.index ?? 0} index files (budget 0)`,
      );
    const n = same.requests;
    const total = n.get + n.getRange + n.head + n.put + n.list + n.delete;
    if (total > b.unchangedRequests)
      out.push(`the unchanged rerun made ${total} requests (budget ${b.unchangedRequests})`);
  }
  if (r.restoreMatches === false) out.push("the restore differs from the source");
  return out;
}

// ---- reporting ----

function memLine(): string {
  (globalThis as { gc?: () => void }).gc?.();
  const m = process.memoryUsage();
  return `rss ${fmtBytes(m.rss)}, heap ${fmtBytes(m.heapUsed)} of ${fmtBytes(m.heapTotal)}, external ${fmtBytes(m.external)} (array buffers ${fmtBytes(m.arrayBuffers)})`;
}

export function fmtBytes(n: number): string {
  if (n >= GiB) return `${(n / GiB).toFixed(2)} GiB`;
  if (n >= MiB) return `${(n / MiB).toFixed(1)} MiB`;
  if (n >= KiB) return `${(n / KiB).toFixed(1)} KiB`;
  return `${n} B`;
}

function summary(s: StepResult): string {
  const q = s.requests;
  return [
    `${s.seconds.toFixed(1)} s`,
    `${s.mibPerSecond.toFixed(0)} MiB/s`,
    `peak RSS ${fmtBytes(s.peakRss)} (from ${fmtBytes(s.startRss)})`,
    `${q.put} PUT (${Object.entries(q.putsByPrefix)
      .map(([k, v]) => `${k} ${v}`)
      .join(", ")})`,
    `${q.get + q.getRange} GET`,
    `${q.list} LIST`,
    `${q.head} HEAD`,
    `${q.delete} DELETE`,
    ...(s.packs !== undefined ? [`${s.packs} packs`] : []),
    ...(s.newBytes !== undefined ? [`${fmtBytes(s.newBytes)} new`] : []),
  ].join(" · ");
}

/** The results as a Markdown table. */
export function toMarkdown(r: BenchResult): string {
  const rows = r.steps.map((s) => {
    const q = s.requests;
    return `| ${s.step} | ${s.seconds.toFixed(1)} s | ${s.mibPerSecond.toFixed(0)} MiB/s | ${fmtBytes(s.peakRss)} | ${q.put} | ${q.get + q.getRange} | ${q.list} | ${q.head} | ${q.delete} | ${s.packs ?? ""} |`;
  });
  return [
    `Corpus: ${r.corpus.files} files (${r.corpus.smallFiles} small), ${fmtBytes(r.corpus.bytes)}. Node ${r.node}, ${r.platform}.`,
    "",
    "| Step | Time | Throughput | Peak RSS | PUT | GET | LIST | HEAD | DELETE | Packs |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ...rows,
  ].join("\n");
}
