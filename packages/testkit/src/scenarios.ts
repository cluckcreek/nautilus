/**
 * Crash scenarios: vault operations run by one or more clients (devices) against one store,
 * with faults injected, followed by invariant checks on whatever the store ends up holding.
 *
 * The core invariant (design doc, M0): vault.json is always either the old or the new state,
 * and unlockable by every secret that should unlock it. Beyond that, each scenario checks that
 * no update is lost or applied twice, and that a client told "done" really is done.
 */
import {
  ARGON2_TEST_PARAMS,
  AuthError,
  createVault,
  MemoryStore,
  openVault,
  OutcomeUnknownError,
  VAULT_JSON_KEY,
  type DeviceRecord,
  type ObjectStore,
  type UnlockedVault,
  type VaultBody,
} from "@nautilus/core";
import { backupScenarios } from "./backup-scenarios.js";
import { expect } from "./invariant.js";

/** JSON-serializable, so it can cross to a child process. */
export type Ctx = Record<string, string | number | boolean | null>;

export interface ClientApi {
  store: ObjectStore;
  ctx: Ctx;
  client: number;
  /** Tells the harness something the client learned, e.g. recovery words it was shown. */
  report(data: Ctx): void;
}

export interface Outcome {
  client: number;
  status: "ok" | "crashed" | "error";
  error?: { name: string; message: string };
  reports: Ctx[];
}

export interface CheckApi {
  store: ObjectStore;
  ctx: Ctx;
  outcomes: Outcome[];
  /** Clients that had at least one fault injected into their operations. */
  faulted: Set<number>;
}

export interface Scenario {
  name: string;
  description: string;
  clients: number;
  setup(store: ObjectStore): Promise<Ctx>;
  run(c: ClientApi): Promise<void>;
  /** Throws InvariantViolation if the store or the outcomes are wrong. */
  check(c: CheckApi): Promise<void>;
  /** Errors a client that saw no fault may still end with. Any other error is a violation. */
  allowedErrors?: readonly string[];
  /** Removes what `setup` made outside the store (temporary folders). */
  teardown?(ctx: Ctx): Promise<void> | void;
}

export { InvariantViolation } from "./invariant.js";

const KDF = ARGON2_TEST_PARAMS;
const P1 = "old passphrase: correct horse";
const P2 = "new passphrase: battery staple";

// ---- shared helpers ----

/** A vault created once per process and copied into each run's store: Argon2 is slow. */
let base: Promise<{ objects: [string, Buffer][]; words: string }> | undefined;
async function baseVault(store: ObjectStore): Promise<Ctx> {
  base ??= (async () => {
    const s = new MemoryStore();
    const { vault, recoveryWords } = await createVault({ store: s, passphrase: P1, kdf: KDF });
    vault.lock();
    return {
      objects: [[VAULT_JSON_KEY, (await s.get(VAULT_JSON_KEY)).body]],
      words: recoveryWords,
    };
  })();
  const b = await base;
  for (const [k, v] of b.objects)
    await store.putIfAbsent(k, v, { contentType: "application/json" });
  return { pass: P1, newPass: P2, words: b.words };
}

/** The unlocked vault, or null if the passphrase is wrong. Any other failure propagates. */
async function tryPassphrase(store: ObjectStore, pass: string): Promise<UnlockedVault | null> {
  try {
    return await (await openVault(store)).unlockWithPassphrase(pass);
  } catch (e) {
    if (e instanceof AuthError) return null;
    throw e;
  }
}

/**
 * Checks vault.json: exactly one of `passphrases` unlocks it (returned), and the recovery words
 * unlock it to the same body. Returns that body.
 */
async function checkVault(
  store: ObjectStore,
  passphrases: string[],
  words: string | undefined,
): Promise<{ pass: string; body: VaultBody }> {
  const unlocked: [string, UnlockedVault][] = [];
  for (const p of passphrases) {
    const v = await tryPassphrase(store, p);
    if (v) unlocked.push([p, v]);
  }
  expect(unlocked.length === 1, `${unlocked.length} of the candidate passphrases unlock the vault`);
  const [pass, v] = unlocked[0]!;
  const body = v.body;
  v.lock();
  if (words !== undefined) {
    const r = await (await openVault(store)).unlockWithRecoveryWords(words);
    expect(JSON.stringify(r.body) === JSON.stringify(body), "recovery words open a different body");
    r.lock();
  }
  return { pass, body };
}

const deviceFor = (client: number, n = 0): DeviceRecord => ({
  id: Buffer.alloc(16, client * 16 + n + 1),
  name: `client ${client} device ${n}`,
  pub: Buffer.alloc(32, client + 1),
  added: 1_700_000_000_000 + n,
});

const count = (body: VaultBody, d: DeviceRecord) =>
  body.devices.filter((x) => Buffer.from(x.id).equals(Buffer.from(d.id))).length;

/**
 * Adds `d` to the device registry. `idempotent` is how real callers must write mutations
 * (updateBody re-applies them after a lost race); the plain append is for checking that a
 * lone writer never applies its change twice, even when the store loses its response.
 */
async function addDevice(
  store: ObjectStore,
  pass: string,
  d: DeviceRecord,
  idempotent = true,
): Promise<void> {
  const v = await (await openVault(store)).unlockWithPassphrase(pass);
  try {
    await v.updateBody((b) => {
      if (!idempotent || count(b, d) === 0) b.devices.push(d);
    });
  } finally {
    v.lock();
  }
}

const outcomeOf = (c: CheckApi, client: number) => c.outcomes[client]!;

// ---- scenarios ----

export const scenarios: Record<string, Scenario> = {
  "create-vault": {
    name: "create-vault",
    description: "One device creates a vault.",
    clients: 1,
    async setup() {
      return { pass: P1 };
    },
    async run({ store, ctx, report }) {
      const { vault, recoveryWords } = await createVault({
        store,
        passphrase: ctx.pass as string,
        kdf: KDF,
      });
      report({ words: recoveryWords });
      vault.lock();
    },
    async check(c) {
      const o = outcomeOf(c, 0);
      if (!(await c.store.head(VAULT_JSON_KEY))) {
        expect(o.status !== "ok", "createVault reported success but there is no vault.json");
        return;
      }
      const words = o.reports.find((r) => r.words)?.words as string | undefined;
      const { body } = await checkVault(c.store, [P1], words);
      expect(body.devices.length === 0, "a new vault's body is not empty");
    },
  },

  "create-race": {
    name: "create-race",
    description: "Two devices create a vault in the same bucket at once; exactly one wins.",
    clients: 2,
    allowedErrors: ["VaultExistsError"],
    async setup() {
      return { pass0: "passphrase of device zero", pass1: "passphrase of device one" };
    },
    async run({ store, ctx, client, report }) {
      const { vault, recoveryWords } = await createVault({
        store,
        passphrase: ctx[`pass${client}`] as string,
        kdf: KDF,
      });
      report({ words: recoveryWords });
      vault.lock();
    },
    async check(c) {
      const ok = c.outcomes.filter((o) => o.status === "ok");
      expect(ok.length <= 1, "both devices were told they created the vault");
      if (!(await c.store.head(VAULT_JSON_KEY))) {
        expect(ok.length === 0, "a device was told it created a vault that doesn't exist");
        return;
      }
      const passes = [c.ctx.pass0 as string, c.ctx.pass1 as string];
      const { pass } = await checkVault(c.store, passes, undefined);
      const owner = passes.indexOf(pass);
      const o = outcomeOf(c, owner);
      expect(
        o.error?.name !== "VaultExistsError",
        `device ${owner} was told a vault already exists, but the vault is its own`,
      );
      if (ok.length)
        expect(ok[0]!.client === owner, "the device told it won does not own the vault");
      const words = o.reports.find((r) => r.words)?.words as string | undefined;
      if (words) await checkVault(c.store, [pass], words);
    },
  },

  "change-passphrase": {
    name: "change-passphrase",
    description: "One device changes the passphrase.",
    clients: 1,
    setup: baseVault,
    async run({ store, ctx }) {
      const v = await (await openVault(store)).unlockWithPassphrase(ctx.pass as string);
      try {
        await v.changePassphrase(ctx.newPass as string, { kdf: KDF });
      } finally {
        v.lock();
      }
    },
    async check(c) {
      const { pass, body } = await checkVault(c.store, [P1, P2], c.ctx.words as string);
      if (outcomeOf(c, 0).status === "ok")
        expect(pass === P2, "change reported done, old passphrase still active");
      expect(body.devices.length === 0, "the body changed");
    },
  },

  "replace-recovery": {
    name: "replace-recovery",
    description: "One device replaces the recovery key, while another adds a device.",
    clients: 2,
    setup: baseVault,
    async run({ store, ctx, client, report }) {
      if (client === 1) return addDevice(store, ctx.pass as string, deviceFor(client));
      const v = await (await openVault(store)).unlockWithPassphrase(ctx.pass as string);
      try {
        const pending = v.newRecoveryKey();
        report({ newWords: pending.words });
        await pending.confirm(pending.words);
      } finally {
        v.lock();
      }
    },
    async check(c) {
      const o = outcomeOf(c, 0);
      const newWords = o.reports.find((r) => r.newWords)?.newWords as string | undefined;
      const { body } = await checkVault(c.store, [P1], undefined);
      const locked = await openVault(c.store);
      const opens = async (w: string | undefined) => {
        if (!w) return false;
        try {
          (await locked.unlockWithRecoveryWords(w)).lock();
          return true;
        } catch (e) {
          if (e instanceof AuthError) return false;
          throw e;
        }
      };
      const oldOpens = await opens(c.ctx.words as string);
      const newOpens = await opens(newWords);
      expect(oldOpens !== newOpens, `old words open: ${oldOpens}, new words open: ${newOpens}`);
      if (o.status === "ok") expect(newOpens, "replacement reported done but the old key remains");
      const v = await locked.unlockWithPassphrase(P1);
      expect(
        v.recoveryConfirmed === newOpens,
        newOpens ? "the new recovery key isn't marked confirmed" : "the old key became confirmed",
      );
      v.lock();
      const n = count(body, deviceFor(1));
      expect(n <= 1, `the device was added ${n} times`);
      if (outcomeOf(c, 1).status === "ok") expect(n === 1, "the device update was lost");
    },
  },

  "replace-recovery-cancel": {
    name: "replace-recovery-cancel",
    description:
      "A device replaces the recovery key and gives up if that fails; it is told which words work.",
    clients: 2,
    setup: baseVault,
    async run({ store, ctx, client, report }) {
      if (client === 1) return addDevice(store, ctx.pass as string, deviceFor(client));
      const v = await (await openVault(store)).unlockWithPassphrase(ctx.pass as string);
      try {
        const pending = v.newRecoveryKey();
        report({ newWords: pending.words });
        try {
          await pending.confirm(pending.words);
          report({ works: "new" });
        } catch (e) {
          // From here until cancel returns, the user is told to keep both sets of words.
          if (!(e instanceof OutcomeUnknownError)) report({ works: "old" });
          const { replaced } = await pending.cancel();
          report({ works: replaced ? "new" : "old" });
        }
      } finally {
        v.lock();
      }
    },
    async check(c) {
      const said = Object.assign({}, ...outcomeOf(c, 0).reports) as Ctx;
      const locked = await openVault(c.store);
      const opens = async (words: unknown) => {
        try {
          (await locked.unlockWithRecoveryWords(words as string)).lock();
          return true;
        } catch (e) {
          if (e instanceof AuthError) return false;
          throw e;
        }
      };
      const oldOpens = await opens(c.ctx.words);
      if (said.newWords)
        expect(oldOpens !== (await opens(said.newWords)), "not exactly one set of words opens it");
      if (said.works)
        expect(
          oldOpens === (said.works === "old"),
          `the user was told the ${said.works} words work, and they don't`,
        );
    },
  },

  "replace-recovery-race": {
    name: "replace-recovery-race",
    description: "Two devices replace the recovery key at once; no confirmed words are discarded.",
    clients: 2,
    allowedErrors: ["SlotReplacedError"],
    setup: baseVault,
    async run({ store, ctx, report }) {
      const v = await (await openVault(store)).unlockWithPassphrase(ctx.pass as string);
      try {
        const replacing = v.document.slotsOfType("recovery")[0]!.id;
        const pending = v.newRecoveryKey();
        report({ newWords: pending.words, replacing });
        const words = pending.words;
        await pending.confirm(words);
        report({ wrote: v.body.recoveryConfirmed! });
      } finally {
        v.lock();
      }
    },
    async check(c) {
      await checkVault(c.store, [P1], undefined);
      const locked = await openVault(c.store);
      const held = locked.document.slotsOfType("recovery");
      expect(held.length === 1, `${held.length} recovery slots`);
      const said = c.outcomes.map((o) => Object.assign({}, ...o.reports) as Ctx);
      const words = [c.ctx.words as string, ...said.map((s) => s.newWords as string | undefined)];
      let opening = 0;
      for (const w of words) {
        if (!w) continue;
        try {
          (await locked.unlockWithRecoveryWords(w)).lock();
          opening++;
        } catch (e) {
          if (!(e instanceof AuthError)) throw e;
        }
      }
      expect(opening === 1, `${opening} sets of recovery words open the vault`);
      // Told "done", a device's words work, unless the other one replaced them knowingly.
      c.outcomes.forEach((o, i) => {
        if (o.status !== "ok") return;
        const mine = said[i]!.wrote;
        expect(
          held[0]!.id === mine || said[1 - i]!.replacing === mine,
          `client ${i}'s confirmed words were discarded`,
        );
      });
    },
  },

  "update-body": {
    name: "update-body",
    description: "One device appends itself to the device registry (non-idempotent mutation).",
    clients: 1,
    setup: baseVault,
    async run({ store, ctx, client }) {
      await addDevice(store, ctx.pass as string, deviceFor(client), false);
    },
    async check(c) {
      const { body } = await checkVault(c.store, [P1], c.ctx.words as string);
      const n = count(body, deviceFor(0));
      expect(n <= 1, `the device was added ${n} times`);
      if (outcomeOf(c, 0).status === "ok") expect(n === 1, "update reported done but was lost");
    },
  },

  "concurrent-writers": {
    name: "concurrent-writers",
    description: "One device changes the passphrase while three others each add a device.",
    clients: 4,
    setup: baseVault,
    async run({ store, ctx, client }) {
      if (client === 0) {
        const v = await (await openVault(store)).unlockWithPassphrase(ctx.pass as string);
        try {
          await v.changePassphrase(ctx.newPass as string, { kdf: KDF });
        } finally {
          v.lock();
        }
      } else await addDevice(store, ctx.pass as string, deviceFor(client));
    },
    async check(c) {
      const { pass, body } = await checkVault(c.store, [P1, P2], c.ctx.words as string);
      if (outcomeOf(c, 0).status === "ok") expect(pass === P2, "passphrase change was lost");
      for (let i = 1; i < 4; i++) {
        const n = count(body, deviceFor(i));
        expect(n <= 1, `client ${i}'s device was added ${n} times`);
        if (outcomeOf(c, i).status === "ok") expect(n === 1, `client ${i}'s update was lost`);
      }
      expect(body.devices.length <= 3, "devices appeared that no client added");
    },
  },

  "recovery-under-writers": {
    name: "recovery-under-writers",
    description:
      "Two devices add devices while a third repeatedly unlocks with the recovery words.",
    clients: 3,
    setup: baseVault,
    async run({ store, ctx, client }) {
      if (client < 2) {
        for (let n = 0; n < 3; n++)
          await addDevice(store, ctx.pass as string, deviceFor(client, n));
        return;
      }
      for (let n = 0; n < 5; n++) {
        const v = await (await openVault(store)).unlockWithRecoveryWords(ctx.words as string);
        expect(v.body.v === 1, "recovery unlock opened a bad body");
        v.lock();
      }
    },
    async check(c) {
      const { body } = await checkVault(c.store, [P1], c.ctx.words as string);
      for (let i = 0; i < 2; i++) {
        for (let n = 0; n < 3; n++) {
          const k = count(body, deviceFor(i, n));
          expect(k <= 1, `client ${i} device ${n} was added ${k} times`);
          if (outcomeOf(c, i).status === "ok") expect(k === 1, `client ${i} device ${n} was lost`);
        }
      }
    },
  },
  ...backupScenarios,
};
