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
  RollbackError,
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
  Known,
  StorageConfig,
} from "../shared/core-protocol.js";

let store: S3Store | null = null;
let vault: UnlockedVault | null = null;
let deviceId: string | null = null;
let pending: PendingRecoveryKey | null = null;
/** The anchor of the last vault opened in this bucket. It outlives the open vault. */
let anchor: VaultAnchor | null = null;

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

function lock(): void {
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

const open = (known: Known) => openVault(needStore(), known);

async function unlocked(v: UnlockedVault, d: DeviceInfo): Promise<void> {
  lock();
  vault = v;
  try {
    await register(v, d);
  } catch (e) {
    lock(); // the user is told it failed, so don't leave it open
    throw e;
  }
}

const handlers: { [M in CoreMethod]: (...a: CoreCalls[M]) => Promise<CoreResults[M]> } = {
  async configure(c) {
    lock();
    anchor = null;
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
    lock();
    vault = v;
    // The vault exists now, so the user must get to see the words whatever happens. If this fails,
    // the next unlock registers the device.
    await register(v, device).catch(() => {});
    return { recoveryWords };
  },

  async confirmRecovery(words) {
    await needVault().confirmRecovery(words);
  },

  async unlockWithPassphrase(passphrase, device, known) {
    await unlocked(await (await open(known)).unlockWithPassphrase(passphrase), device);
  },

  async unlockWithRecoveryWords(words, device, known) {
    await unlocked(await (await open(known)).unlockWithRecoveryWords(words), device);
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
  if (anchor) reply.anchor = anchor;
  port.postMessage(reply);
});
