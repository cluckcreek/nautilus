/**
 * Main process: windows, the OS keychain, settings, and the IPC router. It holds the AWS key
 * (decrypted from the keychain only to hand to the core process) but never the vault key,
 * which lives only in the core process.
 */
import { copyFile, readFile } from "node:fs/promises";
import { join, normalize, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  app,
  BrowserWindow,
  dialog,
  ipcMain,
  net,
  powerMonitor,
  protocol,
  session,
  shell,
  type IpcMainInvokeEvent,
} from "electron";
import {
  devicePublicKey,
  generateDeviceKeyPair,
  SecretKey,
  SecretNames,
  type AwsCredentials,
  type DocumentId,
  type VaultAnchor,
} from "@nautilus/core";
import {
  CHANNEL,
  METHOD_NAMES,
  methods,
  type AppState,
  type BackupStatus,
  type LastResult,
  type Method,
  type Network,
  type Params,
  type Result,
  type Results,
} from "../shared/api.js";
import type { DeviceInfo, Known, StorageConfig } from "../shared/core-protocol.js";
import { DEFAULT_SCHEDULE, Scheduler, walksAll, type RunOutcome } from "./scheduler.js";
import { ConfigFile, type Config } from "./config.js";
import { CoreError, CoreHost } from "./core-host.js";
import { SafeStorageSecretStore } from "./secret-store.js";
import {
  canTellMetered as osCanTell,
  isMetered as osMetered,
  meteredDetection as osDetection,
} from "./metered.js";

const here = fileURLToPath(new URL(".", import.meta.url));
const dev = !app.isPackaged;
/** Dev and test builds only. A packaged app never reads these. */
const testEnv = {
  userData: dev ? process.env.NAUTILUS_USER_DATA : undefined,
  endpoint: dev ? process.env.NAUTILUS_TEST_S3_ENDPOINT : undefined,
  fastKdf: dev && process.env.NAUTILUS_TEST_FAST_KDF === "1",
  /** How long the watcher gathers changes before a run (default 30 s). */
  watchDebounceMs: dev ? process.env.NAUTILUS_TEST_WATCH_DEBOUNCE_MS : undefined,
  /** Least time between a run and one asked for by changes alone (default 5 minutes). */
  changesGapMs: dev ? Number(process.env.NAUTILUS_TEST_CHANGES_GAP_MS ?? NaN) : NaN,
  /** A file saying whether the connection is metered ("1") in place of the OS, and how often to look. */
  meteredFile: dev ? process.env.NAUTILUS_TEST_METERED_FILE : undefined,
  meteredCheckMs: dev ? Number(process.env.NAUTILUS_TEST_METERED_CHECK_MS ?? NaN) : NaN,
};
if (testEnv.userData) app.setPath("userData", testEnv.userData);

// ---- security policy ----

const SCHEME = "app";
const ORIGIN = `${SCHEME}://bundle`;
const devServer = dev ? process.env.ELECTRON_RENDERER_URL : undefined;
const rendererDir = join(here, "../renderer");
const templatePath = app.isPackaged
  ? join(process.resourcesPath, "nautilus.yaml")
  : join(app.getAppPath(), "../../infra/cloudformation/nautilus.yaml");

const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join("; ");
// Vite's dev server injects inline scripts and talks to the page over a websocket.
const DEV_CSP = CSP.replace("script-src 'self'", "script-src 'self' 'unsafe-inline'")
  .replace("style-src 'self'", "style-src 'self' 'unsafe-inline'")
  .replace("connect-src 'none'", "connect-src ws://localhost:* http://localhost:*");

protocol.registerSchemesAsPrivileged([
  { scheme: SCHEME, privileges: { standard: true, secure: true } },
]);
app.enableSandbox();

/** True for the app's own pages: the bundled renderer, or the dev server in development. */
function isAppUrl(url: string | undefined): boolean {
  if (!url) return false;
  if (url.startsWith(`${ORIGIN}/`)) return true;
  return !!devServer && (url === devServer || url.startsWith(devServer.replace(/\/?$/, "/")));
}

function serveRenderer(): void {
  protocol.handle(SCHEME, async (req) => {
    const url = new URL(req.url);
    if (url.host !== "bundle") return new Response("not found", { status: 404 });
    const file = normalize(join(rendererDir, decodeURIComponent(url.pathname)));
    const rel = relative(rendererDir, file);
    if (rel.startsWith("..") || rel.startsWith(sep))
      return new Response("not found", { status: 404 });
    const res = await net.fetch(
      pathToFileURL(rel === "" ? join(rendererDir, "index.html") : file).toString(),
    );
    const headers = new Headers(res.headers);
    headers.set("Content-Security-Policy", CSP);
    headers.set("X-Content-Type-Options", "nosniff");
    return new Response(res.body, { status: res.status, headers });
  });
}

function lockDownSessions(): void {
  const s = session.defaultSession;
  s.setPermissionRequestHandler((_wc, _perm, cb) => cb(false));
  s.setPermissionCheckHandler(() => false);
  if (devServer)
    s.webRequest.onHeadersReceived({ urls: [`${devServer.replace(/\/?$/, "/")}*`] }, (d, cb) =>
      cb({ responseHeaders: { ...d.responseHeaders, "Content-Security-Policy": [DEV_CSP] } }),
    );
  app.on("web-contents-created", (_e, contents) => {
    contents.on("will-navigate", (e, url) => {
      if (!isAppUrl(url)) e.preventDefault();
    });
    contents.on("will-redirect", (e, url) => {
      if (!isAppUrl(url)) e.preventDefault();
    });
    contents.on("will-attach-webview", (e) => e.preventDefault());
    contents.setWindowOpenHandler(() => ({ action: "deny" }));
  });
}

// ---- state ----

let secrets: SafeStorageSecretStore;
let config: ConfigFile;
let keychainProblem: string | null = null;
const core = new CoreHost(
  join(here, "core.js"),
  remember,
  [
    `--state-dir=${join(app.getPath("userData"), "state")}`,
    ...(testEnv.watchDebounceMs ? [`--watch-debounce-ms=${testEnv.watchDebounceMs}`] : []),
  ],
  // The watcher saw files change: a run that walks only those (M1-15).
  (e) => {
    if (e.event === "changes") scheduler?.trigger({ full: false, reason: "changes" });
  },
);
let configured = false;
let window: BrowserWindow | null = null;

async function credentials(): Promise<AwsCredentials | null> {
  const raw = await secrets.get(SecretNames.AwsCredentials);
  if (!raw) return null;
  return JSON.parse(Buffer.from(raw).toString("utf8")) as AwsCredentials;
}

function storageConfig(bucket: string, region: string, creds: AwsCredentials): StorageConfig {
  return {
    bucket,
    region,
    credentials: creds,
    ...(testEnv.endpoint ? { endpoint: testEnv.endpoint } : {}),
  };
}

/** This device's registry entry, creating its X25519 key pair on first use. */
async function device(): Promise<DeviceInfo> {
  const c = await config.load();
  let raw = await secrets.get(SecretNames.DeviceKey);
  if (!raw) {
    const kp = generateDeviceKeyPair();
    await secrets.set(SecretNames.DeviceKey, kp.priv.bytes);
    kp.priv.dispose();
    raw = await secrets.get(SecretNames.DeviceKey);
  }
  const priv = SecretKey.from(raw!);
  Buffer.from(raw!.buffer, raw!.byteOffset, raw!.byteLength).fill(0);
  try {
    return { id: c.deviceId, name: c.deviceName, pub: devicePublicKey(priv).toString("hex") };
  } finally {
    priv.dispose();
  }
}

/** The anchor saves in progress, one after another. */
let saving: Promise<void> = Promise.resolve();

/**
 * Saves what vault.json looked like, so an older copy is noticed next time (spec §7.5). Replies come
 * in concurrently, so this never goes back to a lower revision, except to the document the user
 * accepted, and saves only for the bucket the anchor came from.
 */
function remember(anchor: VaultAnchor, bucket: string): Promise<void> {
  const save = async () => {
    const c = await config.load();
    const seen = c.storage?.seen;
    if (c.storage?.bucket !== bucket) return;
    const isAccepted =
      accepted?.vaultId === anchor.vaultId && accepted.bodyHash === anchor.bodyHash;
    // A vault the user just created in place of one that disappeared.
    const isCreated = replacing !== undefined && anchor.vaultId !== replacing;
    if (seen && !isAccepted && !isCreated) {
      if (seen.vaultId === anchor.vaultId && anchor.rev <= seen.rev) return;
      // Another vault only replaces the anchor once the user accepted it, which the check above
      // allowed. Core refuses it otherwise, so it can't get here.
      if (seen.vaultId !== anchor.vaultId) return;
    }
    await config.save({ ...c, storage: { ...c.storage, seen: anchor } });
  };
  const run = saving.then(save);
  saving = run.catch(() => {});
  return run;
}

/** The vault.json the last unlock refused as rolled back or foreign, and the one the user accepted. */
let refused: DocumentId | undefined;
let accepted: DocumentId | undefined;
/** While a vault is being created: the vault ID of the one this device remembers, if any. */
let replacing: string | undefined;

/** Runs an unlock with what this device knows, keeping track of a refused document. */
async function unlock(run: (known: Known) => Promise<void>): Promise<AppState> {
  try {
    await run({ anchor: (await config.load()).storage?.seen, accept: accepted });
  } catch (e) {
    refused = e instanceof CoreError ? e.refused : undefined;
    throw e;
  }
  refused = accepted = undefined;
  scheduler?.unlocked();
  return stateNow();
}

// ---- backing up without asking (M1-19) ----

/** The unattended unlock under way, if any. It never rejects. */
let unattended: Promise<void> = Promise.resolve();
/** The user locked the vault: it stays locked until they unlock it, or Nautilus starts again. */
let userLocked = false;
/** Counts the user's locks, to notice one during an unattended unlock. */
let userLocks = 0;
let retryTimer: ReturnType<typeof setTimeout> | null = null;
let retryMs = 0;
const RETRY_FIRST_MS = 30_000;
const RETRY_MAX_MS = 15 * 60_000;

/**
 * With "Back up without asking" on, opens the vault with the key this computer keeps: when
 * Nautilus starts, and when the computer wakes or the screen unlocks (either may have locked it).
 * Never while the user has locked it themselves.
 */
function unlockUnattended(): void {
  if (retryTimer) clearTimeout(retryTimer);
  retryTimer = null;
  unattended = unattended
    .then(tryUnattended)
    .catch((e: unknown) =>
      console.warn(`opening the vault without asking: ${(e as Error).message}`),
    );
}

async function tryUnattended(): Promise<void> {
  if (keychainProblem || userLocked) return;
  if (!(await secrets.has(SecretNames.UnattendedVaultKey))) return;
  if ((await stateNow()).stage !== "unlock") return;
  let saved: Uint8Array | null;
  try {
    saved = await secrets.get(SecretNames.UnattendedVaultKey);
  } catch (e) {
    // The keychain can't decrypt it (its key was reset, or the profile was copied elsewhere): it
    // will never open anything.
    await forgetVaultKey();
    console.warn(`the kept vault key can't be read, so it was erased: ${(e as Error).message}`);
    return;
  }
  if (!saved) return;
  const locks = userLocks;
  try {
    const d = await device();
    await unlock((known) => core.call("unlockWithVaultKey", saved, d, known));
    retryMs = 0;
    // The user locked it while this ran, and hasn't unlocked it since: their lock wins.
    if (userLocks !== locks && userLocked) await core.call("lock");
  } catch (e) {
    const err = e as Error;
    // Only a key that doesn't open this vault (another vault was made in the bucket) is erased.
    if (err.name === "VaultKeyError") {
      await forgetVaultKey();
      console.warn(`the kept vault key doesn't open this vault, so it was erased: ${err.message}`);
      return;
    }
    console.warn(`opening the vault without asking failed: ${err.message}`);
    // Most likely the network isn't up yet (after a wake, at login): try again, less and less
    // often. A rollback warning or a damaged vault.json waits for the user instead.
    if (!["RollbackError", "AuthError", "FormatError", "UnsupportedError"].includes(err.name)) {
      retryMs = Math.min(RETRY_MAX_MS, retryMs ? retryMs * 2 : RETRY_FIRST_MS);
      retryTimer = setTimeout(unlockUnattended, retryMs);
    }
  } finally {
    saved.fill(0);
  }
}

/** Erases the kept vault key, and stops trying to use it. */
async function forgetVaultKey(): Promise<void> {
  if (retryTimer) clearTimeout(retryTimer);
  retryTimer = null;
  retryMs = 0;
  await secrets.delete(SecretNames.UnattendedVaultKey);
}

// ---- backups (M1-14) ----

/** When backups run. Created once the config is loaded. */
let scheduler: Scheduler | null = null;

/** Saves part of the config, after any save already under way (they'd overwrite each other). */
function updateConfig(f: (c: Config) => Config): Promise<void> {
  const run = saving.then(async () => config.save(f(await config.load())));
  saving = run.catch(() => {});
  return run;
}

/** The config without the backup run times, which belong to the vault they were for. */
function withoutRunTimes(c: Config): Config {
  const { lastRun: _r, lastFullScan: _f, lastWalk: _w, ...rest } = c;
  void _w;
  void _r;
  void _f;
  return rest;
}

/** What the last finished run backed up, for the status screen. Not kept across restarts. */
let lastResult: LastResult | null = null;

// ---- network use (M1-21) ----

const DEFAULT_NETWORK: Network = { uploadKBps: 0, pauseOnMetered: true };
let network: Network = DEFAULT_NETWORK;
/** The connection as last checked: null where the OS doesn't say. */
let metered: boolean | null = null;
/** Backups are waiting for a connection that isn't metered. */
let pausedForMetered = false;
/** How often the connection is checked while the app runs, where the OS can say. */
const METERED_CHECK_MS = Number.isFinite(testEnv.meteredCheckMs) ? testEnv.meteredCheckMs : 60_000;
const canTellMetered = () => !!testEnv.meteredFile || osCanTell();
const isMetered = async (): Promise<boolean | null> => {
  const f = testEnv.meteredFile;
  if (!f) return osMetered();
  return (await readFile(f, "utf8").catch(() => "0")).trim() === "1";
};

const pauses = () => network.pauseOnMetered && metered === true;

/**
 * Checks the connection: a run under way stops (and waits) when it becomes metered, and runs that
 * waited for that start once it no longer is. Unless `always`, only while one of those is so: a
 * check costs a process (PowerShell, on Windows), and a run checks for itself as it starts.
 */
async function checkMetered(always = false): Promise<void> {
  if (!always && !scheduler?.status().running && !pausedForMetered) return;
  metered = await isMetered();
  if (pauses()) {
    if (scheduler?.status().running) void core.call("pauseBackup").catch(() => {});
  } else if (pausedForMetered) {
    pausedForMetered = false;
    scheduler?.unlocked();
  }
}

async function runBackup(full: boolean): Promise<RunOutcome> {
  if (network.pauseOnMetered && canTellMetered()) {
    metered = await isMetered();
    if (pauses()) {
      // It waits, as for an unlock: checkMetered lets it go.
      pausedForMetered = true;
      return "locked";
    }
  }
  pausedForMetered = false;
  // Set each run: the core process may have started again since.
  await core.call("setUploadLimit", network.uploadKBps * 1000);
  const r = await core.call("backup", { full });
  if (r.outcome === "paused") {
    pausedForMetered = true;
    return "locked";
  }
  if (r.outcome === "done") {
    const { outcome: _o, ...rest } = r;
    void _o;
    lastResult = { time: Date.now(), ...rest };
  }
  return r.outcome;
}

/** Asks the user for a folder. Main does it, so the renderer never names a path. */
async function pickFolder(title: string, buttonLabel: string): Promise<string | null> {
  const r = await dialog.showOpenDialog(window!, {
    title,
    buttonLabel,
    properties: ["openDirectory", "createDirectory"],
  });
  return r.canceled || !r.filePaths[0] ? null : r.filePaths[0];
}

async function startScheduler(): Promise<void> {
  const c = await config.load();
  network = c.network ?? DEFAULT_NETWORK;
  scheduler = new Scheduler({
    settings: c.schedule ?? DEFAULT_SCHEDULE,
    ...(c.lastRun !== undefined ? { lastRun: c.lastRun } : {}),
    ...(c.lastFullScan !== undefined ? { lastFullScan: c.lastFullScan } : {}),
    ...(c.lastWalk !== undefined ? { lastWalk: c.lastWalk } : {}),
    // Only a run that changes alone asked for walks just what the watcher saw (M1-15): the rest
    // walk everything, so anything a watch missed is caught by the next scheduled run.
    run: (r) => runBackup(walksAll(r)),
    ...(Number.isFinite(testEnv.changesGapMs) ? { changesGapMs: testEnv.changesGapMs } : {}),
    onFinished: (_r, _outcome, times) =>
      void updateConfig((c) => ({ ...c, ...times })).catch((e: unknown) =>
        console.warn(`saving the backup times failed: ${(e as Error).message}`),
      ),
  });
  scheduler.start();
}

function needScheduler(): Scheduler {
  if (!scheduler) throw new Error("backups aren't available: the settings couldn't be read");
  return scheduler;
}

async function backupStatus(): Promise<BackupStatus> {
  const s = needScheduler();
  const st = s.status();
  return {
    schedule: s.settings,
    running: st.running,
    progress: st.running ? await core.call("backupProgress").catch(() => null) : null,
    queued: st.queued,
    waitingForUnlock: st.waitingForUnlock,
    next: st.next,
    lastRun: st.lastRun,
    lastOutcome: st.lastOutcome,
    lastError: st.lastError,
    lastResult,
    network,
    metered,
    canTellMetered: canTellMetered(),
    meteredDetection: testEnv.meteredFile ? "os" : osDetection(),
    pausedForMetered,
  };
}

/** The app's state, once an unattended unlock under way has finished. */
async function state(): Promise<AppState> {
  // Not for long: offline, an unlock can take minutes to fail, and the user may want to disconnect.
  let timer: ReturnType<typeof setTimeout> | undefined;
  await Promise.race([unattended, new Promise((r) => (timer = setTimeout(r, 5000)))]);
  clearTimeout(timer);
  return stateNow();
}

async function stateNow(): Promise<AppState> {
  if (keychainProblem) return { stage: "no-keychain", message: keychainProblem };
  const c = await config.load();
  const creds = await credentials();
  if (!c.storage || !creds) return { stage: "connect" };
  const { bucket, region } = c.storage;
  if (!configured) {
    await core.call("configure", storageConfig(bucket, region, creds));
    configured = true;
  }
  const vault = await core.call("status");
  if (vault)
    return {
      stage: "unlocked",
      bucket,
      region,
      vault,
      unattended: await secrets.has(SecretNames.UnattendedVaultKey),
    };
  try {
    if (await core.call("hasVault")) return { stage: "unlock", bucket, region };
    return { stage: "create", bucket, region, vanished: c.storage.seen !== undefined };
  } catch (e) {
    return { stage: "unreachable", bucket, region, message: (e as Error).message };
  }
}

// ---- the bridge ----

const handlers: { [M in Method]: (...args: Params<M>) => Promise<Results[M]> } = {
  state,

  async saveTemplate() {
    const r = await dialog.showSaveDialog(window!, {
      title: "Save the Nautilus CloudFormation template",
      defaultPath: join(app.getPath("downloads"), "nautilus.yaml"),
      filters: [{ name: "CloudFormation template", extensions: ["yaml"] }],
    });
    if (r.canceled || !r.filePath) return { saved: false };
    await copyFile(templatePath, r.filePath);
    return { saved: true };
  },

  async openConsole(region) {
    // A fixed AWS page; the only parameter is a region the schema already checked.
    await shell.openExternal(
      `https://console.aws.amazon.com/cloudformation/home?region=${region}#/stacks/create`,
    );
  },

  async connect(p) {
    const creds = { accessKeyId: p.accessKeyId, secretAccessKey: p.secretAccessKey };
    const sc = storageConfig(p.bucket, p.region, creds);
    await core.call("probe", sc);
    await secrets.set(SecretNames.AwsCredentials, Buffer.from(JSON.stringify(creds)));
    await forgetVaultKey();
    await updateConfig((c) => ({
      ...withoutRunTimes(c),
      storage: { bucket: p.bucket, region: p.region },
    }));
    scheduler?.reset();
    lastResult = null;
    await core.call("configure", sc);
    configured = true;
    return state();
  },

  async disconnect() {
    refused = accepted = undefined;
    await core.call("configure", null);
    configured = false;
    await secrets.delete(SecretNames.AwsCredentials);
    await forgetVaultKey();
    await updateConfig((c) => {
      const { storage: _gone, ...rest } = withoutRunTimes(c);
      void _gone;
      return rest;
    });
    scheduler?.reset();
    lastResult = null;
    return state();
  },

  async createVault(passphrase) {
    // The user was warned if this replaces a vault this computer knew (state's `vanished`).
    replacing = (await config.load()).storage?.seen?.vaultId ?? "";
    await forgetVaultKey();
    try {
      const r = await core.call("create", passphrase, await device(), testEnv.fastKdf);
      // A new vault: its first backup is due now, whenever the last one went.
      await updateConfig(withoutRunTimes).catch(() => {});
      scheduler?.reset();
      lastResult = null;
      scheduler?.unlocked();
      return { recoveryWords: r.recoveryWords, state: await state() };
    } finally {
      replacing = undefined;
    }
  },

  async confirmRecovery(words) {
    await core.call("confirmRecovery", words);
    // A run waits for this (spec §7.2) as it does for an unlock.
    scheduler?.unlocked();
    return state();
  },

  async unlockWithPassphrase(passphrase) {
    const d = await device();
    const s = await unlock((known) => core.call("unlockWithPassphrase", passphrase, d, known));
    userLocked = false;
    return s;
  },

  async unlockWithRecoveryWords(words) {
    const d = await device();
    const s = await unlock((known) => core.call("unlockWithRecoveryWords", words, d, known));
    userLocked = false;
    return s;
  },

  async acceptVaultChange() {
    // Only the document the user was asked about. If it changes again, they are asked again.
    accepted = refused;
  },

  newRecoveryKey: () => core.call("newRecoveryKey"),

  async confirmNewRecoveryKey(words) {
    await core.call("confirmNewRecoveryKey", words);
    scheduler?.unlocked();
    return state();
  },

  async cancelNewRecoveryKey() {
    return { outcome: await core.call("cancelNewRecoveryKey"), state: await state() };
  },

  async lock() {
    // It stays locked, even with "Back up without asking" on, until the user unlocks it.
    userLocked = true;
    userLocks++;
    await core.call("lock");
    return state();
  },

  async backupNow() {
    needScheduler().backupNow();
    return backupStatus();
  },

  async cancelBackup() {
    await core.call("cancelBackup");
    return backupStatus();
  },

  backupStatus,

  async setUnattended(on) {
    if (!on) {
      await forgetVaultKey();
      return state();
    }
    // Only where the OS keychain really protects it: never Linux's hard-coded "basic_text" key.
    const problem = await SafeStorageSecretStore.problem();
    if (problem) throw new Error(problem);
    const key = await core.call("exportVaultKey");
    try {
      await secrets.set(SecretNames.UnattendedVaultKey, key);
    } finally {
      key.fill(0);
    }
    userLocked = false; // it's open: the user's last lock is over
    return state();
  },

  async setNetwork(n) {
    await updateConfig((c) => ({ ...c, network: n }));
    network = n;
    await core.call("setUploadLimit", n.uploadKBps * 1000);
    await checkMetered(true);
    return backupStatus();
  },

  async setSchedule(schedule) {
    const s = needScheduler();
    await updateConfig((c) => ({ ...c, schedule }));
    s.setSettings(schedule);
    return backupStatus();
  },

  listRoots: () => core.call("listRoots"),

  async addRoot() {
    const path = await pickFolder("Choose a folder to back up", "Back up this folder");
    return path === null ? core.call("listRoots") : core.call("addRoot", path);
  },

  removeRoot: (id) => core.call("removeRoot", id),

  // The core process makes the next run walk the folders in full.
  setExcludes: (rootId, patterns) => core.call("setExcludes", rootId, patterns),

  listSnapshots: () => core.call("listSnapshots"),

  async restoreSnapshot(name) {
    // One at a time, so one folder dialog at a time too.
    if ((await core.call("restoreStatus")).running)
      throw new Error("A restore is already running.");
    const into = await pickFolder("Choose a folder to restore into", "Restore here");
    return into === null ? null : core.call("restore", name, into);
  },

  restoreStatus: () => core.call("restoreStatus"),

  async cancelRestore() {
    await core.call("cancelRestore");
    return core.call("restoreStatus");
  },
};

async function route(
  e: IpcMainInvokeEvent,
  method: unknown,
  args: unknown,
): Promise<Result<unknown>> {
  try {
    if (!isAppUrl(e.senderFrame?.url)) throw new Error("call from an unknown page");
    if (typeof method !== "string" || !(METHOD_NAMES as readonly string[]).includes(method))
      throw new Error("unknown method");
    const m = method as Method;
    const parsed = methods[m].safeParse(args);
    if (!parsed.success) throw new TypeError(`invalid arguments to ${m}`);
    const h = handlers[m] as (...a: unknown[]) => Promise<unknown>;
    return { ok: true, value: await h(...(parsed.data as unknown[])) };
  } catch (err) {
    const x = err instanceof Error ? err : new Error(String(err));
    return { ok: false, error: { name: x.name, message: x.message } };
  }
}

// ---- lifecycle ----

function createWindow(): void {
  window = new BrowserWindow({
    width: 960,
    height: 760,
    minWidth: 640,
    minHeight: 560,
    show: false,
    title: "Nautilus",
    backgroundColor: "#f7f7f5",
    webPreferences: {
      preload: join(here, "../preload/index.cjs"),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      webSecurity: true,
      spellcheck: false,
      devTools: dev,
    },
  });
  window.removeMenu();
  window.once("ready-to-show", () => window?.show());
  window.on("closed", () => (window = null));
  void window.loadURL(devServer ?? `${ORIGIN}/index.html`);
}

if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on("second-instance", () => {
    if (window) {
      if (window.isMinimized()) window.restore();
      window.focus();
    }
  });

  void app.whenReady().then(async () => {
    const data = app.getPath("userData");
    secrets = new SafeStorageSecretStore(join(data, "secrets"));
    config = new ConfigFile(data);
    keychainProblem = await SafeStorageSecretStore.problem();
    serveRenderer();
    lockDownSessions();
    await startScheduler().catch((e: unknown) =>
      console.warn(`backups won't run: ${(e as Error).message}`),
    );
    ipcMain.handle(CHANNEL, route);
    // The vault locks when the screen does, or the computer sleeps.
    for (const ev of ["lock-screen", "suspend"] as const)
      powerMonitor.on(ev as "suspend", () => void core.call("lock").catch(() => {}));
    // After a sleep a backup's lock may have expired: it is checked before the next write.
    // Runs that came due during the sleep start now (they find the vault locked, and wait for it).
    powerMonitor.on("resume", () => {
      void core.call("wake").catch(() => {});
      unlockUnattended();
      scheduler?.poke();
    });
    powerMonitor.on("unlock-screen", unlockUnattended);
    // Without asking (if the user chose it), the vault opens now, and a waiting run with it.
    unlockUnattended();
    if (canTellMetered()) setInterval(() => void checkMetered().catch(() => {}), METERED_CHECK_MS);
    createWindow();
    app.on("activate", () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  });

  // Quitting ends the core process, and the vault key with it.
  app.on("window-all-closed", () => app.quit());
  app.on("will-quit", () => {
    scheduler?.stop();
    core.stop();
  });
}
