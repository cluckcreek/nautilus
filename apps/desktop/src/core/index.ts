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
  randomBytes,
  compileExclude,
  DEFAULT_EXCLUDES,
  defaultExcludedPaths,
  rebuildState,
  RollbackError,
  runBackup,
  S3Store,
  StateDb,
  VAULT_JSON_KEY,
  type PendingRecoveryKey,
  type UnlockedVault,
  type VaultAnchor,
} from "@nautilus/core";
import { subscribe } from "@parcel/watcher";
import { mkdir } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import type { VaultInfo } from "../shared/api.js";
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

const storeFor = (c: StorageConfig) =>
  new S3Store({
    bucket: c.bucket,
    region: c.region,
    credentials: c.credentials,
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
  progress: BackupProgressInfo | null;
}
let running: Run | null = null;

function lock(): void {
  running?.abort.abort();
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
    };
  } catch (e) {
    if (run.abort.signal.aborted)
      // Locking the vault cancels a run: it runs again once unlocked (main's scheduler).
      return vault !== v || v.locked ? { outcome: "locked" } : { outcome: "cancelled" };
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

  async backupProgress() {
    return running ? (running.progress ?? { phase: "starting" }) : null;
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
});
