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
  S3Store,
  VAULT_JSON_KEY,
  type PendingRecoveryKey,
  type UnlockedVault,
  type VaultAnchor,
} from "@nautilus/core";
import type { VaultInfo } from "../shared/api.js";
import type {
  CoreCalls,
  CoreMethod,
  CoreRequest,
  CoreResponse,
  CoreResults,
  DeviceInfo,
  OpenVault,
  StorageConfig,
} from "../shared/core-protocol.js";

let store: S3Store | null = null;
let vault: UnlockedVault | null = null;
let deviceId: string | null = null;
let pending: PendingRecoveryKey | null = null;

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
  return {
    vaultId: v.vaultId.toString("hex"),
    recoveryConfirmed: v.recoveryConfirmed,
    devices: v.body.devices
      .filter((d) => d.revoked === undefined)
      .map((d) => ({ name: d.name, thisDevice: Buffer.from(d.id).toString("hex") === deviceId })),
  };
}

const opened = (v: UnlockedVault): OpenVault => ({ info: info(v), anchor: v.anchor });

function lock(): void {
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

const open = (seen: VaultAnchor | undefined) => openVault(needStore(), { anchor: seen });

async function unlocked(v: UnlockedVault, d: DeviceInfo): Promise<OpenVault> {
  lock();
  vault = v;
  await register(v, d);
  return opened(v);
}

const handlers: { [M in CoreMethod]: (...a: CoreCalls[M]) => Promise<CoreResults[M]> } = {
  async configure(c) {
    lock();
    store = c ? storeFor(c) : null;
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
    const { vault: v, recoveryWords } = await createVault({ store: needStore(), passphrase, kdf });
    return { recoveryWords, ...(await unlocked(v, device)) };
  },

  async confirmRecovery(words) {
    const v = needVault();
    await v.confirmRecovery(words);
    return opened(v);
  },

  async unlockWithPassphrase(passphrase, device, seen) {
    return unlocked(await (await open(seen)).unlockWithPassphrase(passphrase), device);
  },

  async unlockWithRecoveryWords(words, device, seen) {
    return unlocked(await (await open(seen)).unlockWithRecoveryWords(words), device);
  },

  async newRecoveryKey() {
    pending?.discard();
    pending = needVault().newRecoveryKey();
    return { recoveryWords: pending.words };
  },

  async confirmNewRecoveryKey(words) {
    if (!pending) throw new AuthError("no new recovery key is waiting to be confirmed");
    await pending.confirm(words);
    pending = null;
    return opened(needVault());
  },

  async discardNewRecoveryKey() {
    pending?.discard();
    pending = null;
  },

  async lock() {
    lock();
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
    reply = { id: data.id, ok: false, error: { name: err.name, message: err.message } };
  }
  port.postMessage(reply);
});
