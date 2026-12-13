import { describe, expect, it } from "vitest";
import {
  ARGON2_TEST_PARAMS,
  AuthError,
  ConflictError,
  createVault,
  EnvelopeType,
  keySlotBindingName,
  FormatError,
  MAX_VAULT_JSON,
  MemoryStore,
  openVault,
  recoveryKek,
  RequestRefusedError,
  RollbackError,
  sealEnvelope,
  slotHash,
  VAULT_JSON_KEY,
  VaultKeyError,
  wordsToRecoveryKey,
  type DocumentId,
  type ByteRange,
  type GetOptions,
  type ObjectStore,
  type PutOptions,
} from "../src/index.js";
import { errorName, hex, type Json } from "./helpers.js";

const kdf = ARGON2_TEST_PARAMS;
const PASS = "correct horse battery staple";

async function newVault(store: ObjectStore = new MemoryStore()) {
  const created = await createVault({ store, passphrase: PASS, kdf });
  return { store, ...created };
}

/**
 * A store that passes everything on to `inner`, except that conditional updates go through `put`,
 * which may call the function it is given to perform the write.
 */
function wrap(
  inner: ObjectStore,
  put: (
    write: () => Promise<{ etag: string }>,
    ...args: Parameters<ObjectStore["putIfMatch"]>
  ) => Promise<{ etag: string }> = (write) => write(),
): ObjectStore {
  return {
    get: (k, o) => inner.get(k, o),
    getRange: (k, r) => inner.getRange(k, r),
    head: (k) => inner.head(k),
    putIfAbsent: (k, b, o) => inner.putIfAbsent(k, b, o),
    putIfMatch: (k, b, e, o) => put(() => inner.putIfMatch(k, b, e, o), k, b, e, o),
    list: (p, o) => inner.list(p, o),
    delete: (k) => inner.delete(k),
  };
}

const readJson = (store: MemoryStore): Json =>
  JSON.parse(store.peek(VAULT_JSON_KEY)!.toString("utf8"));

describe("createVault", () => {
  it("writes a vault that unlocks with the passphrase and with the recovery words", async () => {
    const { store, vault, recoveryWords } = await newVault();
    expect(recoveryWords.split(" ")).toHaveLength(24);
    const locked = await openVault(store);
    const a = await locked.unlockWithPassphrase(PASS);
    const b = await locked.unlockWithRecoveryWords(recoveryWords);
    expect(a.keys.meta.equals(vault.keys.meta)).toBe(true);
    expect(b.keys.data.equals(vault.keys.data)).toBe(true);
    const slots = readJson(store as MemoryStore).keySlots;
    expect(a.body).toEqual({
      v: 1,
      rev: 1,
      history: [],
      requires: [],
      slots: slots.map((s: Json) => ({
        id: s.id,
        type: s.type,
        created: expect.any(Number),
        hash: new Uint8Array(slotHash(s)),
      })),
      devices: [],
      fileRequests: [],
    });
    expect(slots.some((s: Json) => "created" in s)).toBe(false);
  });

  it("writes exactly one passphrase slot and one recovery slot, and no key material in the clear", async () => {
    const { store, vault } = await newVault();
    const json = readJson(store as MemoryStore);
    expect(json.keySlots.map((s: Json) => s.type)).toEqual(["passphrase", "recovery"]);
    expect(json.keySlots[0].kdf).toMatchObject({
      alg: "argon2id13",
      opslimit: 2,
      memlimit: 64 * 1024 * 1024,
    });
    const raw = (store as MemoryStore).peek(VAULT_JSON_KEY)!;
    for (const k of [vault.keys.data, vault.keys.meta, vault.keys.chunkId]) {
      expect(raw.includes(k.bytes)).toBe(false);
      expect(raw.toString().includes(k.bytes.toString("base64url"))).toBe(false);
    }
  });

  it("refuses to overwrite an existing vault", async () => {
    const { store } = await newVault();
    expect(await errorName(() => createVault({ store, passphrase: "other", kdf }))).toBe(
      "VaultExistsError",
    );
  });
});

describe("unlocking", () => {
  it("fails with AuthError for a wrong passphrase", async () => {
    const { store } = await newVault();
    expect(
      await errorName(async () => (await openVault(store)).unlockWithPassphrase("wrong")),
    ).toBe("AuthError");
  });

  it("fails with FormatError for mistyped words and AuthError for another vault's words", async () => {
    const { store, recoveryWords } = await newVault();
    const { recoveryWords: otherWords } = await newVault();
    const locked = await openVault(store);
    const typo = recoveryWords
      .split(" ")
      .map((w, i) => (i === 3 ? "zzzz" : w))
      .join(" ");
    expect(await errorName(() => locked.unlockWithRecoveryWords(typo))).toBe("FormatError");
    expect(await errorName(() => locked.unlockWithRecoveryWords(otherWords))).toBe("AuthError");
  });

  it("opens with the vault key itself, kept for unattended backups, and only this vault's", async () => {
    const { store, vault } = await newVault();
    const key = vault.exportVaultKey();
    expect(key).toHaveLength(32);
    const v = await (await openVault(store)).unlockWithVaultKey(key);
    expect(v.keys.meta.bytes.equals(vault.keys.meta.bytes)).toBe(true);
    expect(v.recoveryConfirmed).toBe(vault.recoveryConfirmed);
    // The copy is the caller's: locking either vault leaves it be.
    v.lock();
    expect(key.equals(vault.exportVaultKey())).toBe(true);
    const { vault: other } = await newVault();
    const locked = await openVault(store);
    // VaultKeyError, an AuthError that says the key is wrong, not that vault.json is.
    const wrong = await locked.unlockWithVaultKey(other.exportVaultKey()).catch((e: unknown) => e);
    expect(wrong).toBeInstanceOf(VaultKeyError);
    expect(wrong).toBeInstanceOf(AuthError);
    expect(await errorName(() => locked.unlockWithVaultKey(key.subarray(0, 31)))).toBe(
      "VaultKeyError",
    );
    vault.lock();
    expect(await errorName(async () => vault.exportVaultKey())).toBe("AuthError");
  });

  it("says vault.json is at fault, not the key, when its slots were edited", async () => {
    const { store, vault } = await newVault();
    const key = vault.exportVaultKey();
    const mem = store as MemoryStore;
    const doc = readJson(mem);
    doc.keySlots.reverse();
    mem.tamper(VAULT_JSON_KEY, Buffer.from(JSON.stringify(doc)));
    const e = await (await openVault(store)).unlockWithVaultKey(key).catch((x: unknown) => x);
    expect((e as Error).name).toBe("AuthError");
  });

  it("checks the anchor when opening with the vault key, as with the passphrase", async () => {
    const { store, vault } = await newVault();
    const mem = store as MemoryStore;
    const old = mem.peek(VAULT_JSON_KEY)!;
    const key = vault.exportVaultKey();
    await vault.changePassphrase("new", { kdf });
    const { anchor } = vault;
    mem.tamper(VAULT_JSON_KEY, old);
    expect(
      await errorName(async () => (await openVault(store, { anchor })).unlockWithVaultKey(key)),
    ).toBe("RollbackError");
  });

  it("rejects out-of-bounds Argon2id parameters before deriving", async () => {
    const { store } = await newVault();
    const json = readJson(store as MemoryStore);
    json.keySlots[0].kdf.memlimit = 8 * 1024 ** 3; // 8 GiB
    (store as MemoryStore).tamper(VAULT_JSON_KEY, Buffer.from(JSON.stringify(json)));
    const start = Date.now();
    expect(await errorName(async () => (await openVault(store)).unlockWithPassphrase(PASS))).toBe(
      "FormatError",
    );
    expect(Date.now() - start).toBeLessThan(1000);
  });

  it("refuses a vault that requires an unknown feature", async () => {
    const { store } = await newVault();
    const json = readJson(store as MemoryStore);
    json.requires = ["shared-vaults-v2"];
    (store as MemoryStore).tamper(VAULT_JSON_KEY, Buffer.from(JSON.stringify(json)));
    expect(await errorName(() => openVault(store))).toBe("UnsupportedError");
  });

  it("rejects a key slot moved to another slot's id (binding name)", async () => {
    const { store } = await newVault();
    const json = readJson(store as MemoryStore);
    json.keySlots[0].id = json.keySlots[1].id === "AAAAAAAAAAA" ? "AQAAAAAAAAA" : "AAAAAAAAAAA";
    (store as MemoryStore).tamper(VAULT_JSON_KEY, Buffer.from(JSON.stringify(json)));
    expect(await errorName(async () => (await openVault(store)).unlockWithPassphrase(PASS))).toBe(
      "AuthError",
    );
  });
});

describe("changePassphrase", () => {
  it("replaces the passphrase slot with a new id and salt; old passphrase stops working", async () => {
    const { store, vault, recoveryWords } = await newVault();
    const before = readJson(store as MemoryStore).keySlots[0];
    await vault.changePassphrase("new passphrase", { kdf });
    const after = readJson(store as MemoryStore).keySlots;
    expect(after).toHaveLength(2);
    expect(after[0].id).not.toBe(before.id);
    expect(after[0].kdf.salt).not.toBe(before.kdf.salt);

    const locked = await openVault(store);
    expect(await errorName(() => locked.unlockWithPassphrase(PASS))).toBe("AuthError");
    expect(
      (await locked.unlockWithPassphrase("new passphrase")).keys.meta.equals(vault.keys.meta),
    ).toBe(true);
    expect(
      (await locked.unlockWithRecoveryWords(recoveryWords)).keys.meta.equals(vault.keys.meta),
    ).toBe(true);
  });

  it("re-reads and re-applies after losing a race with another device", async () => {
    const { store, vault } = await newVault();
    const other = await (await openVault(store)).unlockWithPassphrase(PASS);
    const deviceId = Buffer.alloc(16, 7);
    await other.updateBody((b) => {
      b.devices.push({ id: deviceId, name: "Desktop", pub: Buffer.alloc(32, 1), added: 1 });
    });
    // `vault` still holds the old ETag, so its first write loses and it must retry.
    await vault.changePassphrase("new passphrase", { kdf });
    const reopened = await (await openVault(store)).unlockWithPassphrase("new passphrase");
    expect(reopened.body.devices.map((d) => d.name)).toEqual(["Desktop"]);
    expect(hex(reopened.body.devices[0]!.id)).toBe(hex(deviceId));
  });

  it("refresh() reads vault.json only when it changed, with every check", async () => {
    const { store, vault } = await newVault();
    let gets = 0;
    const counting = new Proxy(store, {
      get(target, prop) {
        const v = Reflect.get(target, prop) as unknown;
        if (prop === "get") gets++;
        return typeof v === "function" ? (v as () => unknown).bind(target) : v;
      },
    });
    const watched = await (await openVault(counting)).unlockWithPassphrase(PASS);
    gets = 0;
    expect(await watched.refresh()).toBe(false);
    expect(gets).toBe(0);
    await vault.updateBody((b) => {
      b.devices.push({
        id: Buffer.alloc(16, 9),
        name: "Phone",
        pub: Buffer.alloc(32, 1),
        added: 1,
      });
    });
    expect(await watched.refresh()).toBe(true);
    expect(watched.body.devices.map((d) => d.name)).toEqual(["Phone"]);
    expect(watched.anchor).toEqual(vault.anchor);
    // An older copy put back is refused, as at unlock (spec §7.5).
    const old = await store.get("vault.json");
    await vault.updateBody((b) => {
      b.devices[0]!.name = "Phone 2";
    });
    expect(await watched.refresh()).toBe(true);
    const current = await store.get("vault.json");
    await store.putIfMatch("vault.json", old.body, current.etag);
    await expect(watched.refresh()).rejects.toThrow(/old copy/);
  });

  it("gives up with ConflictError if every attempt loses to another device", async () => {
    const { store } = await newVault();
    const other = await (await openVault(store)).unlockWithPassphrase(PASS);
    const contended = wrap(store, async (_put, k, b, e, o) => {
      await other.updateBody(() => {});
      return store.putIfMatch(k, b, e, o);
    });
    const v = await (await openVault(contended)).unlockWithPassphrase(PASS);
    expect(await errorName(() => v.changePassphrase("x", { kdf }))).toBe("ConflictError");
  });

  it("doesn't claim to know the outcome if told of conflicts that nobody caused", async () => {
    const { store } = await newVault();
    const alwaysConflict = wrap(store, async () => {
      throw new ConflictError("lost");
    });
    const v = await (await openVault(alwaysConflict)).unlockWithPassphrase(PASS);
    expect(await errorName(() => v.changePassphrase("x", { kdf }))).toBe("OutcomeUnknownError");
  });

  it("refuses to write into a vault.json that was replaced by a different vault", async () => {
    const { store, vault } = await newVault();
    const intruder = await newVault();
    // An adversary swaps in another vault's document; our ETag is now stale.
    (store as MemoryStore).tamper(
      VAULT_JSON_KEY,
      (intruder.store as MemoryStore).peek(VAULT_JSON_KEY)!,
    );
    expect(await errorName(() => vault.changePassphrase("x", { kdf }))).toBe("RollbackError");
    expect(readJson(store as MemoryStore).vaultId).toBe(
      readJson(intruder.store as MemoryStore).vaultId,
    );
  });
});

describe("recovery key confirmation and replacement (spec §7.2, §7.3)", () => {
  it("a new vault's recovery key is unconfirmed until the words are typed back", async () => {
    const { store, vault, recoveryWords } = await newVault();
    expect(vault.recoveryConfirmed).toBe(false);
    await vault.confirmRecovery(recoveryWords.toUpperCase());
    expect(vault.recoveryConfirmed).toBe(true);
    const reopened = await (await openVault(store)).unlockWithPassphrase(PASS);
    expect(reopened.recoveryConfirmed).toBe(true);
    expect(reopened.body.recoveryConfirmed).toBe(readJson(store as MemoryStore).keySlots[1].id);
  });

  it("refuses to confirm the wrong words, and writes nothing", async () => {
    const { store, vault, recoveryWords } = await newVault();
    const before = (store as MemoryStore).peek(VAULT_JSON_KEY);
    const other = (await newVault()).recoveryWords;
    expect(await errorName(() => vault.confirmRecovery(other))).toBe("AuthError");
    const words = recoveryWords.split(" ");
    [words[0], words[1]] = [words[1]!, words[0]!];
    expect(await errorName(() => vault.confirmRecovery(words.join(" ")))).toMatch(
      /AuthError|FormatError/,
    );
    expect(await errorName(() => vault.confirmRecovery("not words"))).toBe("FormatError");
    expect((store as MemoryStore).peek(VAULT_JSON_KEY)!.equals(before!)).toBe(true);
    expect(vault.recoveryConfirmed).toBe(false);
  });

  it("replaces the recovery key only once the new words are typed back", async () => {
    const { store, vault, recoveryWords } = await newVault();
    const pending = vault.newRecoveryKey();
    expect(pending.words).not.toBe(recoveryWords);
    expect(await errorName(() => pending.confirm(recoveryWords))).toBe("AuthError");
    // Nothing written yet: the old words still work.
    await (await openVault(store)).unlockWithRecoveryWords(recoveryWords);

    await pending.confirm(pending.words);
    expect(vault.recoveryConfirmed).toBe(true);
    const json = readJson(store as MemoryStore);
    expect(json.keySlots.map((s: Json) => s.type)).toEqual(["passphrase", "recovery"]);
    const locked = await openVault(store);
    expect(await errorName(() => locked.unlockWithRecoveryWords(recoveryWords))).toBe("AuthError");
    const r = await locked.unlockWithRecoveryWords(pending.words);
    expect(r.keys.data.equals(vault.keys.data)).toBe(true);
    expect(r.recoveryConfirmed).toBe(true);
    await locked.unlockWithPassphrase(PASS);
    expect(await errorName(() => pending.confirm(pending.words))).toBe("AuthError"); // spent
  });

  it("a discarded replacement changes nothing", async () => {
    const { store, vault, recoveryWords } = await newVault();
    await vault.confirmRecovery(recoveryWords);
    const before = (store as MemoryStore).peek(VAULT_JSON_KEY)!;
    const pending = vault.newRecoveryKey();
    const words = pending.words;
    pending.discard();
    expect(await errorName(() => pending.confirm(words))).toBe("AuthError");
    expect((store as MemoryStore).peek(VAULT_JSON_KEY)!.equals(before)).toBe(true);
  });

  it("a confirmation made before another device replaced the key doesn't carry over", async () => {
    const { store, vault, recoveryWords } = await newVault();
    const other = await (await openVault(store)).unlockWithPassphrase(PASS);
    const pending = other.newRecoveryKey();
    await pending.confirm(pending.words);
    // This device still holds the old document; its confirmation of the old words must fail.
    expect(await errorName(() => vault.confirmRecovery(recoveryWords))).toBe("SlotReplacedError");
    const now = await (await openVault(store)).unlockWithPassphrase(PASS);
    expect(now.recoveryConfirmed).toBe(true);
    expect(now.body.recoveryConfirmed).toBe(readJson(store as MemoryStore).keySlots[1].id);
  });
});

describe("replacing a slot that another device replaced (spec §7.2)", () => {
  it("never discards recovery words another device's user confirmed", async () => {
    const { store, vault: a } = await newVault();
    const b = await (await openVault(store)).unlockWithPassphrase(PASS);
    const pendingA = a.newRecoveryKey();
    const pendingB = b.newRecoveryKey();
    await pendingB.confirm(pendingB.words);
    expect(await errorName(() => pendingA.confirm(pendingA.words))).toBe("SlotReplacedError");
    expect(await errorName(() => pendingA.confirm(pendingA.words))).toBe("SlotReplacedError");
    (await (await openVault(store)).unlockWithRecoveryWords(pendingB.words)).lock();

    // Having been told, A's user may start over, now knowingly replacing B's key.
    const again = a.newRecoveryKey();
    await again.confirm(again.words);
    const locked = await openVault(store);
    (await locked.unlockWithRecoveryWords(again.words)).lock();
    expect(await errorName(() => locked.unlockWithRecoveryWords(pendingB.words))).toBe("AuthError");
  });

  it("does the same for the passphrase", async () => {
    const { store, vault: a } = await newVault();
    const b = await (await openVault(store)).unlockWithPassphrase(PASS);
    await b.changePassphrase("from b", { kdf });
    expect(await errorName(() => a.changePassphrase("from a", { kdf }))).toBe("SlotReplacedError");
    (await (await openVault(store)).unlockWithPassphrase("from b")).lock();
    await a.changePassphrase("from a", { kdf });
    (await (await openVault(store)).unlockWithPassphrase("from a")).lock();
  });
});

describe("writes that fail without a clear outcome (spec §7.4)", () => {
  /** A vault opened through a store whose writes can be made to misbehave. */
  async function flakyVault() {
    const store = new MemoryStore();
    const { recoveryWords } = await newVault(store);
    const net = {
      /** What the next conditional writes do: land or not, and then report an error. */
      writes: [] as ("lands" | "lost" | "refused")[],
      /** Whether reads fail, once a write has failed. */
      offline: false,
      down: false,
      /** Requests still on their way: run to let one arrive late. */
      late: [] as (() => Promise<unknown>)[],
    };
    const flaky = wrap(store, async (put) => {
      const next = net.writes.shift();
      if (!next) return put();
      if (next === "refused") throw new RequestRefusedError("AccessDenied");
      if (next === "lands") await put();
      else net.late.push(put);
      net.down = net.offline;
      throw new Error("socket hang up");
    });
    const get = flaky.get.bind(flaky);
    flaky.get = async (k, o) => {
      if (net.down) throw new Error("offline");
      return get(k, o);
    };
    const v = await (await openVault(flaky)).unlockWithPassphrase(PASS);
    const opens = async (words: string) => {
      const name = await errorName(async () =>
        (await (await openVault(store)).unlockWithRecoveryWords(words)).lock(),
      );
      return name === "none";
    };
    return { store, net, v, recoveryWords, opens };
  }

  it("succeeds when the write landed, or lands on a second try", async () => {
    const { net, v, opens } = await flakyVault();
    for (const how of ["lands", "lost"] as const) {
      const pending = v.newRecoveryKey();
      const words = pending.words;
      net.writes = [how];
      const { rev } = v.anchor;
      await pending.confirm(words);
      expect(v.anchor.rev).toBe(rev + 1);
      expect(v.recoveryConfirmed).toBe(true);
      expect(await opens(words)).toBe(true);
    }
  });

  it("applies a change once, even if another device wrote on top of it before we looked", async () => {
    const { store, net, v } = await flakyVault();
    const other = await (await openVault(store)).unlockWithPassphrase(PASS);
    net.writes = ["lands"];
    const add = v.updateBody((b) => {
      b.devices.push({ id: Buffer.alloc(16, 1), name: "x", pub: Buffer.alloc(32), added: 1 });
    });
    net.late = [];
    await add;
    // Again, with the other device's write in between.
    const inner = v.store.get.bind(v.store);
    v.store.get = async (k, o) => {
      v.store.get = inner;
      await other.updateBody(() => {});
      return inner(k, o);
    };
    net.writes = ["lands"];
    await v.updateBody((b) => {
      b.devices.push({ id: Buffer.alloc(16, 2), name: "y", pub: Buffer.alloc(32), added: 1 });
    });
    expect(v.body.devices.map((d) => d.name)).toEqual(["x", "y"]);
  });

  it("reports a refused write as that, having changed nothing", async () => {
    const { net, v, recoveryWords, opens } = await flakyVault();
    const pending = v.newRecoveryKey();
    net.writes = ["refused"];
    expect(await errorName(() => pending.confirm(pending.words))).toBe("RequestRefusedError");
    expect(await pending.cancel()).toEqual({ replaced: false });
    expect(await opens(recoveryWords)).toBe(true);
  });

  it("says it doesn't know, and finds out on cancel: the words had been replaced", async () => {
    const { net, v, recoveryWords, opens } = await flakyVault();
    const pending = v.newRecoveryKey();
    const words = pending.words;
    net.writes = ["lands"];
    net.offline = true;
    expect(await errorName(() => pending.confirm(words))).toBe("OutcomeUnknownError");
    // Still offline: cancelling can't tell either, and doesn't throw the key away.
    net.writes = ["lost"];
    expect(await errorName(() => pending.cancel())).toBe("OutcomeUnknownError");
    net.down = net.offline = false;
    expect(await pending.cancel()).toEqual({ replaced: true });
    expect(v.recoveryConfirmed).toBe(true);
    expect([await opens(words), await opens(recoveryWords)]).toEqual([true, false]);
  });

  it("or they had not, and then a late request can't replace them any more", async () => {
    const { net, v, recoveryWords, opens } = await flakyVault();
    const pending = v.newRecoveryKey();
    const words = pending.words;
    net.writes = ["lost"];
    net.offline = true;
    expect(await errorName(() => pending.confirm(words))).toBe("OutcomeUnknownError");
    net.down = net.offline = false;
    expect(await pending.cancel()).toEqual({ replaced: false });
    expect(net.late).toHaveLength(1);
    expect(await errorName(net.late[0]!)).toBe("ConflictError");
    expect([await opens(words), await opens(recoveryWords)]).toEqual([false, true]);
  });

  it("or the user tries again, and it goes through", async () => {
    const { net, v, opens } = await flakyVault();
    const pending = v.newRecoveryKey();
    const words = pending.words;
    net.writes = ["lands"];
    net.offline = true;
    expect(await errorName(() => pending.confirm(words))).toBe("OutcomeUnknownError");
    net.down = net.offline = false;
    await pending.confirm(words);
    expect(await opens(words)).toBe(true);
  });

  it("does the same for a passphrase, and when the vault locks while writing", async () => {
    const { store, net, v } = await flakyVault();
    net.writes = ["lands"];
    net.offline = true;
    expect(await errorName(() => v.changePassphrase("one", { kdf }))).toBe("OutcomeUnknownError");
    net.down = net.offline = false;
    await v.changePassphrase("two", { kdf });
    (await (await openVault(store)).unlockWithPassphrase("two")).lock();

    const put = v.store.putIfMatch.bind(v.store);
    v.store.putIfMatch = (...args) => {
      v.lock();
      return put(...args);
    };
    net.writes = ["lands"];
    expect(await errorName(() => v.updateBody(() => {}))).toBe("OutcomeUnknownError");
  });

  it("waits for a confirm still on its way before saying what a cancel changed (review 3, #28)", async () => {
    const { v, recoveryWords, opens } = await flakyVault();
    const pending = v.newRecoveryKey();
    const words = pending.words;
    const [confirmed, cancelled] = await Promise.all([pending.confirm(words), pending.cancel()]);
    expect(confirmed).toBeUndefined();
    expect(cancelled).toEqual({ replaced: true });
    expect([await opens(words), await opens(recoveryWords)]).toEqual([true, false]);
  });

  it("createVault finds out whether its vault was created", async () => {
    for (const lands of [true, false]) {
      const store = new MemoryStore();
      let fail = true;
      const flaky = wrap(store);
      flaky.putIfAbsent = async (k, b, o) => {
        if (!fail) return store.putIfAbsent(k, b, o);
        fail = false;
        if (lands) await store.putIfAbsent(k, b, o);
        throw new Error("socket hang up");
      };
      const { vault } = await createVault({ store: flaky, passphrase: PASS, kdf });
      expect(vault.etag).toBe((await store.get(VAULT_JSON_KEY)).etag);
    }
  });
});

describe("rollback detection (spec §7.5)", () => {
  it("raises rev by one with every write, and nobody's mutation can change what core maintains", async () => {
    const { vault } = await newVault();
    const { slots } = vault.body;
    await vault.updateBody((b) => {
      b.rev = 99;
      b.requires = ["x"];
      b.slots = [];
    });
    expect(vault.body).toMatchObject({ rev: 2, requires: [], slots });
    await vault.changePassphrase("new", { kdf });
    expect(vault.anchor.rev).toBe(3);
  });

  it("refuses an older vault.json, which would bring back a replaced passphrase", async () => {
    const { store, vault } = await newVault();
    const mem = store as MemoryStore;
    const old = mem.peek(VAULT_JSON_KEY)!;
    await vault.changePassphrase("new", { kdf });
    const { anchor } = vault;
    (await (await openVault(store, { anchor })).unlockWithPassphrase("new")).lock();

    mem.tamper(VAULT_JSON_KEY, old);
    const reopen = async (o = {}) => (await openVault(store, o)).unlockWithPassphrase(PASS);
    expect(await errorName(() => reopen({ anchor }))).toBe("RollbackError");
    expect(await errorName(() => reopen())).toBe("none"); // a new device can't tell
    // Nor does an open vault write on top of it.
    expect(await errorName(() => vault.updateBody(() => {}))).toBe("RollbackError");
    expect(mem.peek(VAULT_JSON_KEY)!.equals(old)).toBe(true);
  });

  it("refuses a document that wasn't built on the one it saw, however new (spec §7.5)", async () => {
    const { store, vault } = await newVault();
    const mem = store as MemoryStore;
    const start = mem.peek(VAULT_JSON_KEY)!;
    const other = await (await openVault(store)).unlockWithPassphrase(PASS);
    await vault.changePassphrase("new", { kdf });
    const { anchor } = vault;
    // The adversary puts revision 1 back, and a device that only saw that one writes over it.
    mem.tamper(VAULT_JSON_KEY, start);
    const reopen = async () => (await openVault(store, { anchor })).unlockWithPassphrase(PASS);
    for (let i = 0; i < 3; i++) {
      await other.updateBody(() => {});
      expect(other.anchor.rev).toBe(anchor.rev + i);
      expect(await errorName(reopen)).toBe("RollbackError");
      expect(await errorName(() => vault.updateBody(() => {}))).toBe("RollbackError");
    }
    expect(vault.anchor).toEqual(anchor); // refusing doesn't move the anchor
  });

  it("accepts later documents that were, up to 64 revisions on, and can't tell after that", async () => {
    const { store, vault } = await newVault();
    const { anchor } = vault;
    const reopen = async () => (await openVault(store, { anchor })).unlockWithPassphrase(PASS);
    for (let i = 0; i < 64; i++) await vault.updateBody(() => {});
    expect(vault.body.history).toHaveLength(64);
    expect(await errorName(reopen)).toBe("none");
    await vault.updateBody(() => {});
    expect(vault.body.history).toHaveLength(64);
    await expect(reopen()).rejects.toThrow(/changed too often/);
  });

  it("accepts only the one document the user was asked about", async () => {
    const { store, vault } = await newVault();
    const mem = store as MemoryStore;
    const old = mem.peek(VAULT_JSON_KEY)!;
    await vault.updateBody(() => {});
    const newer = mem.peek(VAULT_JSON_KEY)!;
    await vault.updateBody(() => {});
    const { anchor } = vault;
    mem.tamper(VAULT_JSON_KEY, old);
    const open = async (accept?: DocumentId) =>
      (await openVault(store, { anchor, accept })).unlockWithPassphrase(PASS);
    const e = (await open().catch((x: unknown) => x)) as RollbackError;
    expect(e).toBeInstanceOf(RollbackError);
    const v = await open(e.refused);
    expect(v.anchor.rev).toBe(1);
    mem.tamper(VAULT_JSON_KEY, newer); // also old, but not what was accepted
    expect(await errorName(() => open(e.refused))).toBe("RollbackError");
  });

  it("never goes back to an older anchor when updates overlap", async () => {
    const { store } = await newVault();
    let first = true;
    const slow = wrap(store, async (put) => {
      const r = await put();
      if (first) {
        first = false;
        await new Promise((res) => setTimeout(res, 30));
      }
      return r;
    });
    const v = await (await openVault(slow)).unlockWithPassphrase(PASS);
    const revs: number[] = [];
    await Promise.all(
      [1, 2, 3].map(async () => {
        await v.updateBody(() => {});
        revs.push(v.anchor.rev);
      }),
    );
    expect(revs).toEqual([2, 3, 4]);
  });

  it("refuses another vault before asking for a passphrase", async () => {
    const { anchor } = (await newVault()).vault;
    const { store } = await newVault();
    expect(await errorName(() => openVault(store, { anchor }))).toBe("RollbackError");
  });
});

describe("damaged key slots (spec §7.3)", () => {
  const tamper = (store: ObjectStore, change: (j: Json) => void) => {
    const json = readJson(store as MemoryStore);
    change(json);
    (store as MemoryStore).tamper(VAULT_JSON_KEY, Buffer.from(JSON.stringify(json)));
  };
  const flip = (b64: string) => {
    const b = Buffer.from(b64, "base64url");
    b[50]! ^= 1;
    return b.toString("base64url");
  };

  it("notices a ruined recovery slot, no longer counts it as confirmed, and lets it be replaced", async () => {
    const { store, vault, recoveryWords } = await newVault();
    await vault.confirmRecovery(recoveryWords);
    expect(vault.damagedSlots).toEqual([]);
    const { anchor } = vault;
    tamper(store, (j) => (j.keySlots[1].wrappedKey = flip(j.keySlots[1].wrappedKey)));

    const v = await (await openVault(store, { anchor })).unlockWithPassphrase(PASS);
    const id = readJson(store as MemoryStore).keySlots[1].id;
    expect(v.damagedSlots).toEqual([{ id, type: "recovery" }]);
    expect(v.recoveryConfirmed).toBe(false);
    // Writing something else doesn't vouch for the damaged slot.
    await v.updateBody(() => {});
    expect(v.damagedSlots).toHaveLength(1);
    expect(v.recoveryConfirmed).toBe(false);

    const pending = v.newRecoveryKey();
    await pending.confirm(pending.words);
    expect(v.damagedSlots).toEqual([]);
    expect(v.recoveryConfirmed).toBe(true);
  });

  it("notices a changed field that core doesn't know, in any slot", async () => {
    const { store, recoveryWords } = await newVault();
    tamper(store, (j) => (j.keySlots[0].hint = "try 1234"));
    const v = await (await openVault(store)).unlockWithRecoveryWords(recoveryWords);
    expect(v.damagedSlots.map((s) => s.type)).toEqual(["passphrase"]);
  });

  it("doesn't confirm words whose slot was changed, and says why (spec §7.2)", async () => {
    const { store, recoveryWords } = await newVault();
    tamper(store, (j) => (j.keySlots[1].note = "x"));
    const v = await (await openVault(store)).unlockWithPassphrase(PASS);
    expect(await errorName(() => v.confirmRecovery(recoveryWords))).toBe("SlotDamagedError");
    expect(v.recoveryConfirmed).toBe(false);
  });

  it("skips a slot of the wrong length before running its KDF (spec §7.2)", async () => {
    const { store, recoveryWords } = await newVault();
    tamper(store, (j) => {
      const w = Buffer.from(j.keySlots[0].wrappedKey, "base64url");
      j.keySlots[0].wrappedKey = Buffer.concat([w, Buffer.alloc(64)]).toString("base64url");
      j.keySlots[0].kdf.opslimit = 99; // out of bounds, so running the KDF would give a FormatError
    });
    await expect((await openVault(store)).unlockWithPassphrase(PASS)).rejects.toThrow(/106 bytes/);
    (await (await openVault(store)).unlockWithRecoveryWords(recoveryWords)).lock();
  });

  it("doesn't confirm words whose slot holds some other key", async () => {
    const { store, vault, recoveryWords } = await newVault();
    const recovery = wordsToRecoveryKey(recoveryWords);
    tamper(store, (j) => {
      const slot = j.keySlots[1];
      slot.wrappedKey = sealEnvelope({
        type: EnvelopeType.KeySlot,
        key: recoveryKek(recovery),
        vaultId: vault.vaultId,
        name: keySlotBindingName(slot.type, slot.id),
        payload: Buffer.alloc(32, 1),
      }).toString("base64url");
    });
    const v = await (await openVault(store)).unlockWithPassphrase(PASS);
    expect(await errorName(() => v.confirmRecovery(recoveryWords))).toBe("AuthError");
  });
});

describe("the size of vault.json (spec §7)", () => {
  it("is written compactly when indenting would make it too large, and never too large", async () => {
    const { store } = await newVault();
    const mem = store as MemoryStore;
    const json = readJson(mem);
    json.x = Array.from({ length: 700_000 }, () => 0);
    mem.tamper(VAULT_JSON_KEY, Buffer.from(JSON.stringify(json)));
    const v = await (await openVault(store)).unlockWithPassphrase(PASS);
    await v.updateBody(() => {});
    expect(mem.peek(VAULT_JSON_KEY)!.length).toBeLessThanOrEqual(MAX_VAULT_JSON);
    expect((await openVault(store)).document.keySlots).toHaveLength(2);

    const before = mem.peek(VAULT_JSON_KEY)!;
    await expect(
      v.updateBody((b) => {
        b.devices.push({
          id: Buffer.alloc(16),
          name: "x".repeat(1_500_000),
          pub: Buffer.alloc(32),
          added: 1,
        });
      }),
    ).rejects.toThrow(FormatError);
    expect(mem.peek(VAULT_JSON_KEY)!.equals(before)).toBe(true);
  });
});

describe("lock", () => {
  it("drops the body and wipes the private keys in it, but keeps the anchor", async () => {
    const { vault } = await newVault();
    const bytes32 = Buffer.alloc(32, 9);
    await vault.updateBody((b) => {
      b.fileRequests.push({
        id: Buffer.alloc(16),
        pub: bytes32,
        priv: bytes32,
        created: 1,
        expires: 2,
        folder: "/",
      });
    });
    const { anchor } = vault;
    vault.lock();
    expect(await errorName(() => vault.body)).toBe("AuthError");
    expect(await errorName(() => vault.recoveryConfirmed)).toBe("AuthError");
    expect(vault.anchor).toEqual(anchor);
    expect(bytes32.every((b) => b === 9)).toBe(true); // the caller's own copy is the caller's
  });

  it("frees the keys and makes the vault unusable", async () => {
    const { vault } = await newVault();
    const meta = vault.keys.meta.bytes;
    expect(meta.some((b) => b !== 0)).toBe(true);
    vault.lock();
    expect(meta.length).toBe(0); // zeroed, freed and detached
    expect(vault.locked).toBe(true);
    expect(await errorName(() => vault.keys)).toBe("AuthError");
    expect(await errorName(() => vault.updateBody(() => {}))).toBe("AuthError");
  });
});

/**
 * A store that applies the next `n` conditional writes but reports each as a conflict, as an
 * SDK retry does when the first attempt's response was lost.
 */
function losingResponses(inner: MemoryStore, n: number): ObjectStore & { lost: number } {
  const s = {
    lost: 0,
    get: (k: string, o?: GetOptions) => inner.get(k, o),
    getRange: (k: string, r: ByteRange) => inner.getRange(k, r),
    head: (k: string) => inner.head(k),
    list: (p: string, o?: { startAfter?: string }) => inner.list(p, o),
    delete: (k: string) => inner.delete(k),
    putIfAbsent: (k: string, b: Uint8Array, o?: PutOptions) =>
      lose(() => inner.putIfAbsent(k, b, o)),
    putIfMatch: (k: string, b: Uint8Array, e: string, o?: PutOptions) =>
      lose(() => inner.putIfMatch(k, b, e, o)),
  };
  async function lose(write: () => Promise<{ etag: string }>) {
    const r = await write();
    if (s.lost >= n) return r;
    s.lost++;
    throw new ConflictError("precondition failed (retry of a request that already landed)");
  }
  return s;
}

describe("lost responses", () => {
  it("createVault recognises its own vault rather than reporting VaultExistsError", async () => {
    const inner = new MemoryStore();
    const store = losingResponses(inner, 1);
    const { vault, recoveryWords } = await createVault({ store, passphrase: PASS, kdf });
    expect(store.lost).toBe(1);
    expect(vault.etag).toBe((await inner.get(VAULT_JSON_KEY)).etag);
    vault.lock();
    (await (await openVault(inner)).unlockWithRecoveryWords(recoveryWords)).lock();
  });

  it("updateBody applies its change once, even when every attempt's response is lost", async () => {
    const inner = new MemoryStore();
    const { vault } = await newVault(inner);
    const device = { id: Buffer.alloc(16, 7), name: "d", pub: Buffer.alloc(32, 7), added: 1 };
    vault.lock();
    const v = await (await openVault(losingResponses(inner, 10))).unlockWithPassphrase(PASS);
    // A deliberately non-idempotent mutation: appending twice would duplicate the device.
    await v.updateBody((b) => {
      b.devices.push(device);
    });
    expect(v.body.devices).toHaveLength(1);
    const fresh = await (await openVault(inner)).unlockWithPassphrase(PASS);
    expect(fresh.body.devices).toHaveLength(1);
    // The vault's ETag is current, so the next update needs no retry.
    await fresh.updateBody(() => {});
  });
});
