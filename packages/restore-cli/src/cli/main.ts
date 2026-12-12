#!/usr/bin/env node
/**
 * nautilus-restore: lists and restores the snapshots of a Nautilus vault in S3, using only the
 * independent reader (docs/format/v1.md), so a vault can be restored without the app. Read-only:
 * it sends GET and LIST requests and nothing else.
 *
 *   nautilus-restore snapshots --bucket B --region R
 *   nautilus-restore ls <snapshot|latest> [path] --bucket B --region R
 *   nautilus-restore restore <snapshot|latest> [path] --to DIR [--overwrite] [--no-symlinks] ...
 *
 * The passphrase is read from the terminal without echo; `--recovery` asks for the recovery words
 * instead. AWS credentials come from the SDK's usual chain (environment, profile, SSO).
 *
 * Exit codes: 0 when everything asked for was restored and verified, 1 when something wasn't
 * (each is listed), 2 for a usage error or a vault that can't be opened.
 */
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import {
  S3Source,
  VaultReader,
  toHex,
  type DirEntry,
  type Entry,
  type Snapshot,
  type SnapshotInfo,
  type Source,
} from "../reader/index.js";
import { display, FolderNames, type Platform } from "./names.js";
import { Restorer, targetFolder } from "./restore.js";
import { readSecret } from "./secret.js";

export interface Io {
  out: (line: string) => void;
  err: (line: string) => void;
  /** Asks for a secret without echo. */
  secret: (prompt: string) => Promise<string>;
  /** The bucket to read; tests pass their own. */
  source?: (o: { bucket: string; region: string; endpoint?: string; prefix?: string }) => Source;
  platform?: Platform;
}

const USAGE = `usage:
  nautilus-restore snapshots                       --bucket B --region R [--recovery]
  nautilus-restore ls <snapshot|latest> [path]     --bucket B --region R [--recovery]
  nautilus-restore restore <snapshot|latest> [path] --to DIR [--overwrite] [--no-symlinks]
                                                   --bucket B --region R [--recovery]

  <snapshot> is a snapshot name or a unique prefix of one; [path] is a path inside it.
  --recovery   unlock with the recovery words instead of the passphrase
  --endpoint   an S3-compatible endpoint (path-style), for testing`;

class UsageError extends Error {}

export async function main(argv: readonly string[], io: Io): Promise<number> {
  let args;
  try {
    args = parseArgs({
      args: [...argv],
      allowPositionals: true,
      options: {
        bucket: { type: "string" },
        region: { type: "string" },
        endpoint: { type: "string" },
        prefix: { type: "string" },
        recovery: { type: "boolean", default: false },
        to: { type: "string" },
        overwrite: { type: "boolean", default: false },
        "no-symlinks": { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
    });
  } catch (e) {
    io.err(`${(e as Error).message}\n${USAGE}`);
    return 2;
  }
  const { values: v, positionals } = args;
  const [command, ...rest] = positionals;
  if (v.help || !command) {
    (v.help ? io.out : io.err)(USAGE);
    return v.help ? 0 : 2;
  }
  try {
    if (!["snapshots", "ls", "restore"].includes(command))
      throw new UsageError(`unknown command ${command}`);
    const max = command === "snapshots" ? 0 : 2;
    if (rest.length > max) throw new UsageError("too many arguments");
    if (command !== "snapshots" && rest.length === 0) throw new UsageError("which snapshot?");
    if (command === "restore" && !v.to) throw new UsageError("restore needs --to <dir>");
    const region = v.region ?? process.env.AWS_REGION ?? process.env.AWS_DEFAULT_REGION;
    if (!v.bucket || !region) throw new UsageError("--bucket and --region are required");
    const o = {
      bucket: v.bucket,
      region,
      ...(v.endpoint !== undefined && { endpoint: v.endpoint }),
      ...(v.prefix !== undefined && { prefix: v.prefix }),
    };
    const source = io.source ? io.source(o) : new S3Source(o);

    const secret = await io.secret(
      v.recovery ? "Recovery words (all on one line): " : "Passphrase: ",
    );
    let reader: VaultReader;
    try {
      reader = await VaultReader.open(
        source,
        v.recovery ? { words: secret } : { passphrase: secret },
      );
    } catch (e) {
      io.err(`can't open the vault: ${(e as Error).message}`);
      return 2;
    }
    for (const s of reader.damagedSlots) io.err(`warning: key slot ${s} is damaged`);

    if (command === "snapshots") return await listSnapshots(reader, io);
    const snap = await pickSnapshot(reader, rest[0]!, io);
    if (command === "ls") return await ls(reader, snap.snapshot, rest[1], io);
    return await restore(reader, snap, rest[1], v.to!, io, {
      overwrite: v.overwrite,
      symlinks: !v["no-symlinks"],
    });
  } catch (e) {
    if (e instanceof UsageError) {
      io.err(`${e.message}\n${USAGE}`);
      return 2;
    }
    io.err(`error: ${(e as Error).message}`);
    return 2;
  }
}

async function listSnapshots(reader: VaultReader, io: Io): Promise<number> {
  const { snapshots, unreadable } = await reader.snapshots();
  for (const { name, snapshot: s } of snapshots) {
    const device = reader.devices.get(toHex(s.device)) ?? toHex(s.device);
    const stats = s.stats ? `  ${s.stats.files} files, ${s.stats.bytes} bytes` : "";
    io.out(`${name}  ${new Date(s.time).toISOString()}  ${device}${stats}`);
    for (const r of s.roots) io.out(`    ${display(r.path)}`);
  }
  for (const u of unreadable) io.err(`unreadable snapshot ${u.name}: ${u.error.message}`);
  if (snapshots.length === 0) io.out("no snapshots");
  return unreadable.length ? 1 : 0;
}

async function pickSnapshot(reader: VaultReader, which: string, io: Io): Promise<SnapshotInfo> {
  const { snapshots, unreadable } = await reader.snapshots();
  for (const u of unreadable) io.err(`warning: unreadable snapshot ${u.name}: ${u.error.message}`);
  if (which === "latest") {
    // An unreadable snapshot may be the newest: there's no telling, so don't guess.
    if (unreadable.length)
      throw new Error(
        `${unreadable.length} snapshot(s) can't be read, so the newest readable one may not be ` +
          "the latest: name the snapshot to restore (see `snapshots`)",
      );
    const last = snapshots.at(-1);
    if (!last) throw new Error("the vault has no snapshots");
    return last;
  }
  if (!/^[0-9a-f]{1,64}$/.test(which)) throw new UsageError(`${which} isn't a snapshot name`);
  const found = snapshots.filter((s) => s.name.startsWith(which));
  if (found.length === 0) throw new Error(`no snapshot ${which}`);
  if (found.length > 1) throw new Error(`${which} matches ${found.length} snapshots`);
  return found[0]!;
}

interface Located {
  /** Which root. */
  root: number;
  /** The entry the path names, or null for the root itself. */
  entry: DirEntry | null;
  /** The snapshot path, for messages. */
  path: string;
}

/**
 * Finds `path` in a snapshot: an absolute path under one of its roots, or, for a snapshot of one
 * root, a path relative to it.
 */
async function locate(reader: VaultReader, s: Snapshot, path: string): Promise<Located> {
  let root = -1;
  let rest = "";
  s.roots.forEach((r, i) => {
    // A root from Windows uses backslashes: accept either separator for it.
    const rp = slashes(display(r.path), r.path).replace(/\/+$/, "");
    const p = slashes(path, r.path);
    if (root === -1 && (p === rp || p.startsWith(`${rp}/`))) {
      root = i;
      rest = p.slice(rp.length);
    }
  });
  if (root === -1) {
    if (s.roots.length !== 1)
      throw new UsageError(
        `${path} isn't under any root of the snapshot: ${s.roots.map((r) => display(r.path)).join(", ")}`,
      );
    root = 0;
    rest = slashes(path, s.roots[0]!.path);
  }
  const parts = rest.split("/").filter((p) => p !== "" && p !== ".");
  let pages = s.roots[root]!.tree;
  let ancestors: ReadonlySet<string> = new Set();
  let entry: DirEntry | null = null;
  let where = display(s.roots[root]!.path);
  for (const part of parts) {
    if (entry && entry.kind !== "dir") throw new Error(`${where} isn't a folder`);
    const entries = await reader.readDir(pages, ancestors);
    entry = entries.find((e) => display(e.name) === part) ?? null;
    where = `${where}/${part}`;
    if (!entry) throw new Error(`no ${where} in the snapshot`);
    if (entry.kind === "dir") {
      pages = entry.tree!;
      ancestors = entry.ancestors;
    }
  }
  return { root, entry, path: where };
}

function describe(e: Entry): string {
  const kind = e.kind === "dir" ? "d" : e.kind === "symlink" ? "l" : "-";
  const mode = e.mode.toString(8).padStart(4, "0");
  const size = String(e.size ?? 0).padStart(12);
  const time = new Date(e.mtime[0] * 1000).toISOString().replace(".000Z", "Z");
  const link = e.kind === "symlink" ? ` -> ${display(e.target!)}` : "";
  return `${kind} ${mode} ${size} ${time} ${display(e.name)}${e.kind === "dir" ? "/" : ""}${link}`;
}

async function ls(
  reader: VaultReader,
  s: Snapshot,
  path: string | undefined,
  io: Io,
): Promise<number> {
  if (path === undefined) {
    for (const r of s.roots) io.out(`d ${display(r.path)}/`);
    return 0;
  }
  const at = await locate(reader, s, path);
  if (at.entry && at.entry.kind !== "dir") {
    io.out(describe(at.entry));
    return 0;
  }
  const pages = at.entry ? at.entry.tree! : s.roots[at.root]!.tree;
  for (const e of await reader.readDir(pages, at.entry?.ancestors)) io.out(describe(e));
  return 0;
}

/** `p` with backslashes as slashes, if `root` is a Windows path. */
const slashes = (p: string, root: string | Uint8Array) =>
  display(root).includes("\\") ? p.replaceAll("\\", "/") : p;

/** The folder name a root restores as: its last path component, or root-<i> if it has none. */
function rootName(path: string | Uint8Array, i: number): string {
  const parts = slashes(display(path), path).split("/");
  const last = parts.filter((x) => x !== "").at(-1) ?? "";
  return last === "" || last === "." || last === ".." || /^[A-Za-z]:$/.test(last)
    ? `root-${i}`
    : last;
}

async function restore(
  reader: VaultReader,
  snap: SnapshotInfo,
  path: string | undefined,
  to: string,
  io: Io,
  o: { overwrite: boolean; symlinks: boolean },
): Promise<number> {
  // Run through a package script, the working folder is the package's: use where pnpm was run.
  const base = process.env.npm_lifecycle_event
    ? (process.env.INIT_CWD ?? process.cwd())
    : process.cwd();
  const toAbs = resolve(base, to);
  const dest = await targetFolder(toAbs);
  const r = new Restorer(reader, { ...o, ...(io.platform && { platform: io.platform }) });
  const names = new FolderNames(io.platform ?? process.platform);
  const s = snap.snapshot;
  io.err(`restoring snapshot ${snap.name} (${new Date(s.time).toISOString()}) into ${toAbs}`);
  const restoreAll = async () => {
    if (path === undefined) {
      // Each root as a folder named after it.
      for (const [i, root] of s.roots.entries())
        await r.restoreTree(root.tree, dest, names, rootName(root.path, i), display(root.path));
    } else {
      const at = await locate(reader, s, path);
      if (at.entry) await r.restoreEntry(at.entry, dest, names, at.path);
      else {
        const root = s.roots[at.root]!;
        await r.restoreTree(root.tree, dest, names, rootName(root.path, at.root), at.path);
      }
    }
    return r.finish();
  };
  // Ctrl-C: don't leave half-written temporary files behind.
  const onInterrupt = () => {
    r.removeTemps();
    process.exit(130);
  };
  process.once("SIGINT", onInterrupt);
  let rep;
  try {
    rep = await restoreAll();
  } finally {
    process.off("SIGINT", onInterrupt);
  }
  for (const x of rep.renamed) io.err(`renamed: ${x.path} -> ${x.as} (${x.why})`);
  for (const x of rep.skipped) io.err(`skipped: ${x.path} (${x.why})`);
  for (const x of rep.failed) io.err(`NOT RESTORED: ${x.path}: ${x.error}`);
  io.err(
    `${rep.files} files (${rep.bytes} bytes), ${rep.dirs} folders, ${rep.symlinks} symlinks restored` +
      (rep.failed.length ? `; ${rep.failed.length} not restored` : "; all verified"),
  );
  return rep.failed.length ? 1 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const code = await main(process.argv.slice(2), {
    out: (l) => process.stdout.write(`${l}\n`),
    err: (l) => process.stderr.write(`${l}\n`),
    secret: readSecret,
  });
  process.exitCode = code;
}
