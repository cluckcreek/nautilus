/**
 * A seeded corpus of files for the restore-and-compare gate (M1-18): the cases a backup most
 * easily gets wrong, built in a folder, changed between runs, and described so that a restore can
 * be compared with the source as it was at each run.
 *
 * Only what the file system at hand can hold is made: names that aren't UTF-8 on Linux only,
 * names that differ only in case or Unicode normalization only where the file system tells them
 * apart, and symlinks and modes where the OS has them. Node built-ins only, so any package's tests
 * can use it.
 */
import { createCipheriv, createHash } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  readSync,
  renameSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
  writeSync,
  chmodSync,
} from "node:fs";
import { join } from "node:path";
import { pick, rng } from "./rng.js";

export type CorpusScale = "ci" | "nightly";

export interface CorpusOptions {
  seed: number;
  /** "ci": a few tens of MiB. "nightly": at least 5 GiB, with a file of more than 4096 chunks. */
  scale?: CorpusScale;
}

const KiB = 1024;
const MiB = 1024 * KiB;
const GiB = 1024 * MiB;
const posix = process.platform !== "win32";

/**
 * Writes `size` seeded pseudo-random bytes (an AES-CTR keystream keyed from `r`), a MiB at a time,
 * so even the nightly 5 GiB file is quick to make and never sits in memory.
 */
export function writeRandom(path: string, size: number, r: () => number): void {
  const key = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) key[i] = pick(r, 256);
  const stream = createCipheriv("aes-128-ctr", key, Buffer.alloc(16));
  const zeros = Buffer.alloc(Math.min(size, MiB));
  const fd = openSync(path, "w");
  try {
    for (let left = size; left > 0;) {
      const n = Math.min(left, zeros.length);
      writeSync(fd, stream.update(zeros.subarray(0, n)));
      left -= n;
    }
  } finally {
    closeSync(fd);
  }
}

/** True if the file system at `dir` keeps names `a` and `b` apart. */
function distinct(dir: string, a: string | Buffer, b: string | Buffer): boolean {
  const probe = join(dir, ".nautilus-probe");
  mkdirSync(probe, { recursive: true });
  try {
    const pa =
      typeof a === "string" ? join(probe, a) : Buffer.concat([Buffer.from(probe + "/"), a]);
    const pb =
      typeof b === "string" ? join(probe, b) : Buffer.concat([Buffer.from(probe + "/"), b]);
    writeFileSync(pa, "a");
    try {
      writeFileSync(pb, "b", { flag: "wx" });
    } catch {
      return false;
    }
    return readdirSync(probe).length === 2;
  } catch {
    return false;
  } finally {
    rmSync(probe, { recursive: true, force: true });
  }
}

/**
 * Builds the corpus in `dir` (created if missing). The same seed builds the same corpus on the
 * same kind of file system.
 */
export function makeCorpus(dir: string, o: CorpusOptions): void {
  const r = rng(o.seed);
  const nightly = o.scale === "nightly";
  mkdirSync(dir, { recursive: true });
  const at = (...p: string[]) => join(dir, ...p);

  // Edge sizes around the chunker's minimum (256 KiB) and maximum (8 MiB) chunk.
  writeFileSync(at("empty"), "");
  writeFileSync(at("one-byte"), "x");
  mkdirSync(at("sizes"));
  for (const [name, size] of [
    ["256k-1", 256 * KiB - 1],
    ["256k", 256 * KiB],
    ["256k+1", 256 * KiB + 1],
    ["8m-1", 8 * MiB - 1],
    ["8m", 8 * MiB],
    ["8m+1", 8 * MiB + 1],
  ] as const)
    writeRandom(at("sizes", name), size, r);

  // Random large files; nightly, one past 4096 chunks (about 1 MiB each), so chunk lists are real.
  mkdirSync(at("large"));
  writeRandom(at("large", "random.bin"), nightly ? 5 * GiB : 12 * MiB + pick(r, MiB), r);
  if (nightly) writeRandom(at("large", "second.bin"), 512 * MiB + pick(r, MiB), r);

  // Duplicates: the same bytes under other names and folders, stored once.
  mkdirSync(at("dupes/a/b"), { recursive: true });
  writeRandom(at("dupes", "original"), 3 * MiB + 7, r);
  writeFileSync(at("dupes/a", "copy"), readFileSync(at("dupes", "original")));
  writeFileSync(at("dupes/a/b", "copy"), readFileSync(at("dupes", "original")));

  // Many small files.
  const small = nightly ? 20_000 : 2_000;
  for (let d = 0; d < small / 200; d++) {
    mkdirSync(at("small", `d${d}`), { recursive: true });
    for (let f = 0; f < 200; f++)
      writeFileSync(at("small", `d${d}`, `f${f}.txt`), `file ${d}/${f} ${r().toString(36)}\n`);
  }

  // Deep nesting.
  // Fewer levels on Windows, where paths past 260 characters need long-path support.
  let deep = at("deep");
  for (let i = 0; i < (posix ? 40 : 20); i++) deep = join(deep, `level-${i}`);
  mkdirSync(deep, { recursive: true });
  writeFileSync(join(deep, "bottom.txt"), "the bottom\n");

  // Names: Unicode, normalization and case variants, and (Linux) names that aren't UTF-8.
  mkdirSync(at("names"));
  writeFileSync(at("names", "emoji 😀 and spaces.txt"), "emoji");
  writeFileSync(at("names", "日本語.txt"), "japanese");
  const nfc = "café";
  const nfd = "café";
  // Variants only where the restore keeps them apart too: on Windows and macOS it renames one of
  // each pair (spec §9.2), whatever the file system at hand does.
  const variants = process.platform === "linux";
  writeFileSync(at("names", nfc), "nfc");
  if (variants && distinct(dir, nfc, nfd)) writeFileSync(at("names", nfd), "nfd");
  writeFileSync(at("names", "Readme"), "mixed case");
  if (variants && distinct(dir, "Readme", "README"))
    writeFileSync(at("names", "README"), "upper case");
  if (process.platform === "linux") {
    const raw = Buffer.from([0x6e, 0x6f, 0x74, 0x2d, 0xff, 0xfe, 0x2e, 0x62, 0x69, 0x6e]);
    writeFileSync(Buffer.concat([Buffer.from(at("names") + "/"), raw]), "not utf-8");
  }

  // Symlinks, one dangling, and modes.
  if (posix) {
    mkdirSync(at("links"));
    symlinkSync("../one-byte", at("links", "to-file"));
    symlinkSync("../deep", at("links", "to-dir"));
    symlinkSync("nowhere/at/all", at("links", "dangling"));
    mkdirSync(at("modes"));
    for (const [name, mode] of [
      ["private", 0o600],
      ["script", 0o755],
      ["read-only", 0o444],
    ] as const) {
      writeFileSync(at("modes", name), name);
      chmodSync(at("modes", name), mode);
    }
    mkdirSync(at("modes", "closed-dir"));
    writeFileSync(at("modes", "closed-dir", "inside"), "inside");
    chmodSync(at("modes", "closed-dir"), 0o700);
  }

  // Times with nanoseconds (as far as the file system keeps them), and long ago.
  mkdirSync(at("times"));
  for (let i = 0; i < 5; i++) {
    const p = at("times", `t${i}`);
    writeFileSync(p, `time ${i}`);
    const t = 1_000_000_000 + pick(r, 700_000_000) + pick(r, 1_000_000_000) / 1e9;
    utimesSync(p, t, t);
  }
}

/**
 * Changes the corpus as a user would between runs: edits the middle of a big file, renames,
 * deletes and adds files, and adds a folder.
 */
export function mutateCorpus(dir: string, seed: number, step: number): void {
  const r = rng(seed * 1000 + step);
  const at = (...p: string[]) => join(dir, ...p);
  // An edit in the middle of the big file: only the chunks around it change.
  const big = at("large", "random.bin");
  const size = lstatSync(big).size;
  const fd = openSync(big, "r+");
  try {
    writeSync(
      fd,
      Buffer.from(`edit ${step} ${r()}`),
      0,
      undefined,
      Math.floor(size / 2) + pick(r, 4096),
    );
  } finally {
    closeSync(fd);
  }
  appendFileSync(at("one-byte"), `${step}`);
  // Rename, delete, add.
  const d = `d${pick(r, 10)}`;
  const names = readdirSync(at("small", d)).sort();
  if (names.length > 2) {
    renameSync(at("small", d, names[0]!), at("small", d, `renamed-${step}-${names[0]}`));
    rmSync(at("small", d, names[1]!));
  }
  mkdirSync(at("added", `step-${step}`), { recursive: true });
  for (let i = 0; i < 20; i++)
    writeFileSync(at("added", `step-${step}`, `new-${i}`), `added at step ${step}: ${r()}\n`);
  // A duplicate goes, and comes back.
  if (step % 2) rmSync(at("dupes", "a", "copy"), { force: true });
  else writeFileSync(at("dupes", "a", "copy"), readFileSync(at("dupes", "original")));
  // A folder renamed: last step's additions.
  if (step > 1) renameSync(at("added", `step-${step - 1}`), at("added", `moved-${step - 1}`));
  // Only the time changes.
  const t = 1_200_000_000 + step * 86_400 + pick(r, 1_000_000) / 1e6;
  utimesSync(at("times", `t${step % 5}`), t, t);
  if (posix) {
    // Only the mode changes.
    chmodSync(at("modes", "script"), step % 2 ? 0o700 : 0o755);
    // A symlink pointed elsewhere.
    const link = at("links", "to-file");
    rmSync(link);
    symlinkSync(step % 2 ? "../large/random.bin" : "../one-byte", link);
    // A file that becomes a symlink.
    const now = at("added", `step-${step}`, "new-1");
    rmSync(now);
    symlinkSync("new-2", now);
  }
}

/** One entry of a folder, as the comparison sees it. */
export interface Described {
  /** "other": a FIFO, socket or device, which the corpus never has. */
  kind: "file" | "dir" | "symlink" | "other";
  /** Files: SHA-256 of the contents, hex. */
  sha256?: string;
  size?: number;
  /** Permission bits (POSIX). */
  mode?: number;
  mtimeNs: bigint;
  /** Symlinks: the target, as bytes in latin1. */
  target?: string;
}

/**
 * Every entry under `dir` by relative path (bytes as latin1, "/" between components). Not `dir`
 * itself: a snapshot root keeps no mode or time of its own (spec §10).
 */
export function describeTree(dir: string): Map<string, Described> {
  const out = new Map<string, Described>();
  const meta = (st: { mtimeNs: bigint; mode: bigint }) => ({
    mtimeNs: st.mtimeNs,
    ...(posix ? { mode: Number(st.mode & 0o777n) } : {}),
  });
  const walk = (abs: Buffer, rel: string) => {
    for (const name of readdirSync(abs, { encoding: "buffer" })) {
      const p = Buffer.concat([abs, Buffer.from("/"), name]);
      const r = rel ? `${rel}/${name.toString("latin1")}` : name.toString("latin1");
      const st = lstatSync(p, { bigint: true });
      const base = meta(st);
      if (!st.isSymbolicLink() && !st.isDirectory() && !st.isFile())
        out.set(r, { ...base, kind: "other" });
      else if (st.isSymbolicLink())
        out.set(r, {
          ...base,
          kind: "symlink",
          target: readlinkSync(p, { encoding: "buffer" }).toString("latin1"),
        });
      else if (st.isDirectory()) {
        out.set(r, { ...base, kind: "dir" });
        walk(p, r);
      } else {
        const h = createHash("sha256");
        const fd = openSync(p, "r");
        try {
          const buf = Buffer.alloc(4 * MiB);
          for (let n; (n = readSync(fd, buf)) > 0;) h.update(buf.subarray(0, n));
        } finally {
          closeSync(fd);
        }
        out.set(r, { ...base, kind: "file", size: Number(st.size), sha256: h.digest("hex") });
      }
    }
  };
  walk(Buffer.from(dir), "");
  return out;
}

/**
 * The differences between the source as it was (`expected`) and a restore of it: contents,
 * size, mode, symlink targets, and mtimes to within `mtimeToleranceNs` (the file system's
 * resolution, and the restore's: times go through floating-point seconds). Empty means equal.
 */
export function compareTrees(
  expected: ReadonlyMap<string, Described>,
  actual: ReadonlyMap<string, Described>,
  o: { mtimeToleranceNs?: bigint; checkDirTimes?: boolean } = {},
): string[] {
  const tol = o.mtimeToleranceNs ?? 2_000n;
  const diffs: string[] = [];
  for (const [path, e] of expected) {
    const a = actual.get(path);
    if (!a) {
      diffs.push(`${path}: missing`);
      continue;
    }
    if (e.kind === "other" || a.kind === "other") diffs.push(`${path}: not a file, folder or link`);
    if (a.kind !== e.kind) diffs.push(`${path}: is a ${a.kind}, was a ${e.kind}`);
    if (e.sha256 !== a.sha256) diffs.push(`${path}: contents differ`);
    if (e.size !== a.size) diffs.push(`${path}: size ${a.size}, was ${e.size}`);
    if (e.mode !== a.mode)
      diffs.push(`${path}: mode ${a.mode?.toString(8)}, was ${e.mode?.toString(8)}`);
    if (e.target !== a.target) diffs.push(`${path}: link to ${a.target}, was ${e.target}`);
    // A symlink's own time can't be set everywhere; a folder's, only once its contents are in.
    const timed = e.kind === "file" || (e.kind === "dir" && o.checkDirTimes !== false);
    const dt = a.mtimeNs - e.mtimeNs;
    if (timed && (dt > tol || dt < -tol))
      diffs.push(`${path}: mtime ${a.mtimeNs}, was ${e.mtimeNs}`);
  }
  for (const path of actual.keys()) if (!expected.has(path)) diffs.push(`${path}: unexpected`);
  return diffs;
}
