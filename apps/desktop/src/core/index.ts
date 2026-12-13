/**
 * The core process (Electron utilityProcess): runs @nautilus/core. The vault key and subkeys
 * live here and nowhere else; main only ever sees the results below. Argon2 runs here too, so
 * it never blocks a window.
 */
import {
  ARGON2_TEST_PARAMS,
  AuthError,
  calibrateArgon2,
  createVault,
  openVault,
  VaultKeyError,
  randomBytes,
  compileExclude,
  DEFAULT_EXCLUDES,
  defaultExcludedPaths,
  listSnapshots,
  printable,
  rebuildState,
  restoreSnapshot,
  RollbackError,
  runBackup,
  type RestoreReport,
  S3Store,
  StateDb,
  UploadLimit,
  VAULT_JSON_KEY,
  type PendingRecoveryKey,
  type UnlockedVault,
  type VaultAnchor,
} from "@nautilus/core";
import { subscribe } from "@parcel/watcher";
import { mkdir, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type {
  FlaggedFile,
  RestoreResult,
  RootsInfo,
  SnapshotsInfo,
  VaultInfo,
} from "../shared/api.js";
import type {
  CoreCalls,
  CoreMethod,
  CoreRequest,
  CoreResponse,
  CoreResults,
  BackupOutcome,
  CoreEvent,
  BackupProgressInfo,
  DeviceInfo,
  Known,
  StorageConfig,
} from "../shared/core-protocol.js";
import { ChangeWatcher, DEFAULT_DEBOUNCE_MS, type Taken } from "./watcher.js";

/** Where state databases live: one per vault, `<vault id hex>.db`. Main passes it on the command line. */
const stateDir = process.argv
  .find((a) => a.startsWith("--state-dir="))
  ?.slice("--state-dir=".length);
/** How long the watcher gathers changes before asking for a run. Main passes it in tests only. */
const DEBOUNCE_ARG = "--watch-debounce-ms=";
const debounceArg = Number(
  process.argv.find((a) => a.startsWith(DEBOUNCE_ARG))?.slice(DEBOUNCE_ARG.length),
);
const debounceMs =
  Number.isFinite(debounceArg) && debounceArg >= 0 ? debounceArg : DEFAULT_DEBOUNCE_MS;

/**
 * Watches the roots while the vault is open (M1-15). A batch of changes tells main, whose
 * scheduler starts a run; the run walks only what changed.
 */
const watcher = new ChangeWatcher({
  subscribe,
  onBatch: () => process.parentPort.postMessage({ event: "changes" } satisfies CoreEvent),
  // Backups write the app's own folder: its changes must not start more backups. OS caches change
  // all the time and are never backed up either.
  ignore: [
    ...(stateDir ? [dirname(stateDir)] : []),
    ...defaultExcludedPaths(homedir(), process.platform),
  ],
  debounceMs,
  onError: (dir, e) => console.warn(`watching ${dir}: ${e.message}`),
});

/** Watches the open vault's roots, as the state database lists them now, with their excludes. */
function watchRoots(): void {
  if (!state) return;
  const db = state;
  const ignoreCase = process.platform === "win32" || process.platform === "darwin";
  const rules = (patterns: readonly string[]) =>
    patterns.flatMap((p) => compileExclude(p, { ignoreCase }) ?? []);
  const common = rules([...DEFAULT_EXCLUDES, ...db.listExcludes(null)]);
  void watcher
    .watch(
      db.listRoots().map((r) => ({ ...r, excludes: [...common, ...rules(db.listExcludes(r.id))] })),
    )
    .catch((e: unknown) => console.warn(`watching the roots failed: ${(e as Error).message}`));
}

/** The open vault's state database. It holds no keys, but closes with the vault. */
let state: StateDb | null = null;

let store: S3Store | null = null;
let vault: UnlockedVault | null = null;
let deviceId: string | null = null;
let pending: PendingRecoveryKey | null = null;
/** The anchor of the last vault opened in this bucket. It outlives the open vault. */
let anchor: VaultAnchor | null = null;
/** The bucket `store`, `vault` and `anchor` belong to. */
let bucket: string | null = null;

/** The upload cap main set (M1-21), shared by every store this process makes. */
const uploadLimit = new UploadLimit();

const storeFor = (c: StorageConfig) =>
  new S3Store({
    bucket: c.bucket,
    region: c.region,
    credentials: c.credentials,
    uploadLimit,
    ...(c.endpoint ? { endpoint: c.endpoint, forcePathStyle: true } : {}),
  });

function needStore(): S3Store {
  if (!store) throw new Error("not connected to a bucket");
  return store;
}

function needVault(): UnlockedVault {
  if (!vault || vault.locked) throw new AuthError("the vault is locked");
  return vault;
}

function info(v: UnlockedVault): VaultInfo {
  const damaged = (type: string) => v.damagedSlots.some((s) => s.type === type);
  return {
    damaged: { passphrase: damaged("passphrase"), recovery: damaged("recovery") },
    vaultId: v.vaultId.toString("hex"),
    recoveryConfirmed: v.recoveryConfirmed,
    devices: v.body.devices
      .filter((d) => d.revoked === undefined)
      .map((d) => ({ name: d.name, thisDevice: Buffer.from(d.id).toString("hex") === deviceId })),
  };
}

function noteAnchor(): void {
  if (vault) anchor = vault.anchor;
}

/**
 * Opens the vault's state database, if it can. Until it has been refilled from the bucket once, that
 * runs in the background; meanwhile a run just finds less in its cache.
 */
function openState(v: UnlockedVault): void {
  state?.close();
  state = null;
  if (!stateDir) return;
  let opened: ReturnType<typeof StateDb.open>;
  try {
    opened = StateDb.open(join(stateDir, `${v.vaultId.toString("hex")}.db`), {
      vaultId: v.vaultId,
    });
  } catch (e) {
    // Never in the way of unlocking: backups report it when they need the database.
    console.warn(`opening the state database failed: ${(e as Error).message}`);
    return;
  }
  state = opened.db;
  watchRoots();
  if (typeof opened.status === "object")
    console.warn(`state database replaced: ${opened.status.replaced}`);
  // Until a rebuild finishes (it may have been cut short by a lock, a quit or the network), run it.
  if (!state.rebuilt) {
    const db = state;
    rebuildState(db, { store: v.store, vaultId: v.vaultId, metaKey: v.keys.meta }).catch((e) => {
      if (db.isOpen) console.warn(`rebuilding the state database failed: ${(e as Error).message}`);
    });
  }
}

/** The backup run in progress, if any: locking the vault cancels it. */
interface Run {
  abort: AbortController;
  /** Stopped because the connection became metered, not cancelled by the user. */
  paused?: boolean;
  progress: BackupProgressInfo | null;
}
let running: Run | null = null;

/** The restore in progress, if any: locking the vault cancels it too. */
interface Restoring {
  snapshot: string;
  abort: AbortController;
  files: number;
  bytes: number;
}
let restoring: Restoring | null = null;

function lock(): void {
  running?.abort.abort();
  restoring?.abort.abort();
  // Changes while locked go unseen: the watch starts afresh (with a full scan) at the next unlock.
  void watcher.stop();
  state?.close();
  state = null;
  noteAnchor();
  pending?.discard();
  pending = null;
  vault?.lock();
  vault = null;
}

/** Adds this device to the registry unless it is already there (idempotent, spec §7.4). */
async function register(v: UnlockedVault, d: DeviceInfo): Promise<void> {
  deviceId = d.id;
  const id = Buffer.from(d.id, "hex");
  if (v.body.devices.some((x) => Buffer.from(x.id).equals(id))) return;
  await v.updateBody((b) => {
    if (b.devices.some((x) => Buffer.from(x.id).equals(id))) return;
    b.devices.push({ id, name: d.name, pub: Buffer.from(d.pub, "hex"), added: Date.now() });
  });
}

/**
 * Unlocks the vault in the current bucket. Calls run concurrently, so if the user switches buckets
 * meanwhile, the vault is locked again rather than installed for the wrong bucket.
 */
async function unlockWith(
  known: Known,
  how: (v: Awaited<ReturnType<typeof openVault>>) => Promise<UnlockedVault>,
): Promise<UnlockedVault> {
  const s = needStore();
  const v = await how(await openVault(s, known));
  if (s !== store) {
    v.lock();
    throw new Error("the bucket changed while the vault was being unlocked");
  }
  return v;
}

async function unlocked(v: UnlockedVault, d: DeviceInfo): Promise<void> {
  lock();
  vault = v;
  try {
    await register(v, d);
    openState(v);
  } catch (e) {
    lock(); // the user is told it failed, so don't leave it open
    throw e;
  }
}

/** The open vault's state database, opening it again if that failed at unlock. */
function needState(): StateDb {
  const v = needVault();
  if (!stateDir) throw new Error("no state folder was given");
  if (!state) openState(v);
  if (!state) throw new Error("the state database couldn't be opened (see the log)");
  return state;
}

/** Most flagged files or failed entries sent to main: the counts say how many there were. */
const LISTED = 100;
const hexOf = (b: Uint8Array) => Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString("hex");

function rootsInfo(db: StateDb): RootsInfo {
  return {
    roots: db
      .listRoots()
      .map((r) => ({ id: r.id, path: printable(r.path), excludes: db.listExcludes(r.id) })),
    excludes: db.listExcludes(null),
    defaults: [...DEFAULT_EXCLUDES],
  };
}

/** True if `p` is `dir` or inside it. */
function within(dir: string, p: string): boolean {
  const r = relative(dir, p);
  return r === "" || (r !== ".." && !r.startsWith(`..${sep}`) && !isAbsolute(r));
}

/** Adds a folder to back up: one main's dialog gave, so an absolute path to a folder. */
async function addRoot(path: string): Promise<RootsInfo> {
  const db = needState();
  if (!isAbsolute(path)) throw new Error("the folder's path isn't absolute");
  const full = resolve(path);
  if (!(await stat(full)).isDirectory()) throw new Error(`${full} isn't a folder`);
  // Nautilus's own folder (state, spool, settings) is never backed up.
  if (stateDir && within(dirname(stateDir), full))
    throw new Error("That folder is where Nautilus keeps its own data. Choose another one.");
  // Files in both would be read twice each run, and stored under both.
  for (const r of db.listRoots()) {
    const other = printable(r.path);
    if (other === full) return rootsInfo(db);
    if (within(other, full))
      throw new Error(`That folder is already backed up, as part of ${other}.`);
    if (within(full, other))
      throw new Error(`That folder holds ${other}, which is already backed up. Remove that first.`);
  }
  db.addRoot(Buffer.from(full));
  watchRoots();
  return rootsInfo(db);
}

/** What a restore report says, for the user. */
function restoreResult(
  outcome: RestoreResult["outcome"],
  into: string,
  r: RestoreReport | undefined,
  error?: string,
): RestoreResult {
  return {
    outcome,
    ...(error !== undefined ? { error } : {}),
    into,
    files: r?.files ?? 0,
    bytes: r?.bytes ?? 0,
    renamed: r?.renamed.length ?? 0,
    failed: (r?.failed ?? []).slice(0, LISTED),
    failedCount: r?.failed.length ?? 0,
    skipped: r?.skipped.length ?? 0,
    unreadable: (r?.unreadableIndexes.length ?? 0) + (r?.unreadablePacks.length ?? 0),
  };
}

/** Restores a whole snapshot into a folder main's dialog gave. */
async function restore(snapshot: string, into: string): Promise<RestoreResult> {
  const v = needVault();
  if (restoring) throw new Error("a restore is already running");
  if (!isAbsolute(into)) throw new Error("the folder's path isn't absolute");
  const run: Restoring = { snapshot, abort: new AbortController(), files: 0, bytes: 0 };
  restoring = run;
  try {
    const r = await restoreSnapshot(v, {
      snapshot,
      into,
      signal: run.abort.signal,
      onProgress: (p) => {
        run.files = p.files;
        run.bytes = p.bytes;
      },
    });
    return restoreResult("done", into, r);
  } catch (e) {
    const report = (e as { report?: RestoreReport } | null)?.report;
    if (run.abort.signal.aborted)
      return restoreResult(vault !== v || v.locked ? "locked" : "cancelled", into, report);
    // It stopped partway (too many entries, a folder swapped under it): say what it wrote.
    if (report) return restoreResult("failed", into, report, (e as Error).message);
    throw e;
  } finally {
    if (restoring === run) restoring = null;
  }
}

async function snapshots(): Promise<SnapshotsInfo> {
  const v = needVault();
  const listing = await listSnapshots(v);
  // Revoked devices stay in the registry, so their snapshots still have a name.
  const names = new Map(v.body.devices.map((d) => [hexOf(d.id), d.name]));
  return {
    snapshots: listing.snapshots
      .map(({ name, snapshot: s }) => ({
        name,
        time: s.time,
        device: names.get(hexOf(s.device)) ?? "an unknown device",
        thisDevice: hexOf(s.device) === deviceId,
        roots: s.roots.map((r) => printable(r.path)),
        files: s.stats?.files ?? null,
        bytes: s.stats?.bytes ?? null,
      }))
      .reverse(),
    unreadable: listing.unreadable.length,
  };
}

/** Wakes from sleep, for backup runs (runBackup's `wake`, M1-10) to check their lock. */
export const wakeEvents = new EventTarget();

/**
 * One backup run of every root (M1-14). Main's scheduler decides when; this refuses a second run
 * at once. "locked": the vault isn't open, so nothing ran.
 */
async function backup(full: boolean): Promise<BackupOutcome> {
  if (running) throw new Error("a backup is already running");
  if (!vault || vault.locked) return { outcome: "locked" };
  const v = vault;
  // Not before the user has shown they kept the recovery key (spec §7.2): the run waits, as for an
  // unlock, and main lets it go once the key is confirmed.
  if (!v.recoveryConfirmed) return { outcome: "locked" };
  if (!stateDir) throw new Error("no state folder was given");
  // Opening it may have failed at unlock (it never stands in the way of that): try again.
  if (!state) openState(v);
  if (!state) throw new Error("the state database couldn't be opened (see the log)");
  if (!deviceId) throw new Error("this computer isn't registered with the vault yet");
  const db = state;
  const roots = db.listRoots();
  if (roots.length === 0) return { outcome: "nothing" };
  // The app's data folder (state, spool, config) is never backed up; packs spool beside the state.
  const dataDir = dirname(stateDir);
  const spoolDir = join(dataDir, "spool", v.vaultId.toString("hex"));
  const run: Run = { abort: new AbortController(), progress: null };
  running = run;
  let taken: Taken | null = null;
  try {
    // What changed since the last run. A full run takes it too: it covers all of it.
    const took = await watcher.take();
    taken = took;
    await mkdir(spoolDir, { recursive: true });
    const r = await runBackup(v, v.store, db, roots, {
      device: Buffer.from(deviceId, "hex"),
      spoolDir,
      excludedPaths: [dataDir],
      // Roots not in the map (not watched since their last full scan) are walked whole.
      ...(full ? {} : { changed: took.changed }),
      signal: run.abort.signal,
      wake: wakeEvents,
      onProgress: (p) =>
        (run.progress = {
          phase: p.phase,
          files: p.files,
          bytes: p.bytes,
          newBytes: p.newBytes,
          packs: p.packs,
        }),
    });
    taken = null;
    // Folders may have been added or removed since: watch what's there now.
    watchRoots();
    return {
      outcome: "done",
      snapshot: r.snapshot,
      files: r.stats.files,
      bytes: r.stats.bytes,
      newBytes: r.stats.newBytes,
      issueCount: r.issueCount,
      issues: r.issues.slice(0, LISTED).map((i): FlaggedFile => ({
        root: printable(i.root),
        path: printable(i.path),
        reason: i.reason,
        message: i.message,
      })),
    };
  } catch (e) {
    if (run.abort.signal.aborted)
      // Locking the vault cancels a run: it runs again once unlocked (main's scheduler).
      return vault !== v || v.locked
        ? { outcome: "locked" }
        : run.paused
          ? { outcome: "paused" }
          : { outcome: "cancelled" };
    throw e;
  } finally {
    // A run that didn't finish leaves what it took for the next one.
    taken?.putBack();
    if (running === run) running = null;
  }
}

const handlers: { [M in CoreMethod]: (...a: CoreCalls[M]) => Promise<CoreResults[M]> } = {
  async configure(c) {
    lock();
    anchor = null;
    store = c ? storeFor(c) : null;
    bucket = c ? c.bucket : null;
  },

  async probe(c) {
    // Write, read back and delete one object (spec §13, connection tests).
    const s = storeFor(c);
    const key = `probe/${randomBytes(32).toString("hex")}`;
    const body = randomBytes(32);
    await s.putIfAbsent(key, body);
    try {
      const got = await s.get(key);
      if (!got.body.equals(body)) throw new Error("the bucket returned different bytes");
      await s.head(VAULT_JSON_KEY);
    } finally {
      await s.delete(key);
    }
  },

  async hasVault() {
    return (await needStore().head(VAULT_JSON_KEY)) !== null;
  },

  async status() {
    return vault && !vault.locked ? info(vault) : null;
  },

  async create(passphrase, device, fastKdf) {
    const kdf = fastKdf ? ARGON2_TEST_PARAMS : await calibrateArgon2();
    const s = needStore();
    const { vault: v, recoveryWords } = await createVault({ store: s, passphrase, kdf });
    if (s !== store) {
      v.lock();
      throw new Error("the bucket changed while the vault was being created");
    }
    lock();
    vault = v;
    // The vault exists now, so the user must get to see the words whatever happens. If this fails,
    // the next unlock registers the device.
    await register(v, device).catch(() => {});
    openState(v);
    return { recoveryWords };
  },

  async confirmRecovery(words) {
    await needVault().confirmRecovery(words);
  },

  async unlockWithPassphrase(passphrase, device, known) {
    await unlocked(await unlockWith(known, (l) => l.unlockWithPassphrase(passphrase)), device);
  },

  async unlockWithRecoveryWords(words, device, known) {
    await unlocked(await unlockWith(known, (l) => l.unlockWithRecoveryWords(words)), device);
  },

  async unlockWithVaultKey(saved, device, known) {
    const b = Buffer.from(saved.buffer, saved.byteOffset, saved.byteLength);
    try {
      if (b.length !== 48) throw new VaultKeyError("the saved vault key is damaged");
      const id = b.subarray(0, 16);
      const v = await unlockWith(known, (l) => {
        if (!l.vaultId.equals(id)) throw new VaultKeyError("the saved key is for another vault");
        return l.unlockWithVaultKey(b.subarray(16));
      });
      await unlocked(v, device);
    } finally {
      b.fill(0);
    }
  },

  async exportVaultKey() {
    const v = needVault();
    const key = v.exportVaultKey();
    try {
      return Buffer.concat([v.vaultId, key]);
    } finally {
      key.fill(0);
    }
  },

  async newRecoveryKey() {
    pending?.discard();
    pending = needVault().newRecoveryKey();
    return { recoveryWords: pending.words };
  },

  async confirmNewRecoveryKey(words) {
    if (!pending) throw new AuthError("the vault is locked");
    await pending.confirm(words);
    pending = null;
  },

  async cancelNewRecoveryKey() {
    if (!pending) return "unknown"; // the vault locked, perhaps after a confirm that got no answer
    const { replaced } = await pending.cancel();
    pending = null;
    return replaced ? "replaced" : "unchanged";
  },

  async lock() {
    lock();
  },

  async wake() {
    wakeEvents.dispatchEvent(new Event("wake"));
  },

  async backup(o) {
    return backup(o.full);
  },

  async cancelBackup() {
    running?.abort.abort();
  },

  async pauseBackup() {
    if (!running) return;
    running.paused = true;
    running.abort.abort();
  },

  async setUploadLimit(bytesPerSecond) {
    uploadLimit.bytesPerSecond = bytesPerSecond;
  },

  async backupProgress() {
    return running ? (running.progress ?? { phase: "starting" }) : null;
  },

  async listRoots() {
    return rootsInfo(needState());
  },

  addRoot,

  async removeRoot(id) {
    const db = needState();
    // The run under way writes this folder's file state: removing it now would break that.
    if (running) throw new Error("A backup is running. Wait for it to finish, or cancel it.");
    db.removeRoot(id);
    watchRoots();
    return rootsInfo(db);
  },

  async setExcludes(rootId, patterns) {
    const db = needState();
    if (rootId !== null && !db.listRoots().some((r) => r.id === rootId))
      throw new Error("that folder isn't being backed up any more");
    db.setExcludes(
      rootId,
      patterns.map((p) => p.trim()).filter((p) => p !== ""),
    );
    // The watch dropped changes in what was excluded: the next run walks the folder in full.
    watcher.rescan(rootId ?? undefined);
    watchRoots();
    return rootsInfo(db);
  },

  listSnapshots: snapshots,

  restore,

  async restoreStatus() {
    return {
      running: restoring
        ? { snapshot: restoring.snapshot, files: restoring.files, bytes: restoring.bytes }
        : null,
    };
  },

  async cancelRestore() {
    restoring?.abort.abort();
  },
};

const port = process.parentPort;
port.on("message", async ({ data }: { data: CoreRequest }) => {
  let reply: CoreResponse;
  try {
    const h = handlers[data.method] as (...a: unknown[]) => Promise<unknown>;
    if (!h) throw new Error(`unknown core method ${String(data.method)}`);
    reply = { id: data.id, ok: true, value: await h(...data.args) };
  } catch (e) {
    const err = e instanceof Error ? e : new Error(String(e));
    reply = {
      id: data.id,
      ok: false,
      error: { name: err.name, message: err.message },
      ...(err instanceof RollbackError ? { refused: err.refused } : {}),
    };
  }
  noteAnchor();
  if (anchor && bucket) {
    reply.anchor = anchor;
    reply.bucket = bucket;
  }
  port.postMessage(reply);
  // postMessage copied it: the vault key leaves no copy here.
  if (data.method === "exportVaultKey" && reply.ok) (reply.value as Buffer).fill(0);
});
