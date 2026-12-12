import { describe, expect, it } from "vitest";
import {
  ARGON2_TEST_PARAMS,
  ConflictError,
  createVault,
  MemoryStore,
  openVault,
  VAULT_JSON_KEY,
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
      requires: [],
      slots: slots.map((s: Json) => ({ id: s.id, type: s.type, created: expect.any(Number) })),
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

  it("gives up with ConflictError if every attempt loses", async () => {
    const { store, vault } = await newVault();
    const alwaysConflict: ObjectStore = {
      get: (k) => store.get(k),
      head: (k) => store.head(k),
      putIfAbsent: (k, b, o) => store.putIfAbsent(k, b, o),
      putIfMatch: async () => {
        throw new ConflictError("lost");
      },
      list: (p, o) => store.list(p, o),
      delete: (k) => store.delete(k),
    };
    const v = await (await openVault(alwaysConflict)).unlockWithPassphrase(PASS);
    expect(await errorName(() => v.changePassphrase("x", { kdf }))).toBe("ConflictError");
    void vault;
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

  it("recognises its own write when the first try landed but reported a network error", async () => {
    const store = new MemoryStore();
    await newVault(store);
    let fail = false;
    const flaky: ObjectStore = {
      get: (k, o) => store.get(k, o),
      head: (k) => store.head(k),
      putIfAbsent: (k, b, o) => store.putIfAbsent(k, b, o),
      putIfMatch: async (k, b, e, o) => {
        const r = await store.putIfMatch(k, b, e, o);
        if (!fail) return r;
        fail = false;
        throw new Error("connection reset");
      },
      list: (p, o) => store.list(p, o),
      delete: (k) => store.delete(k),
    };
    const v = await (await openVault(flaky)).unlockWithPassphrase(PASS);
    const pending = v.newRecoveryKey();
    const words = pending.words;
    fail = true;
    expect(await errorName(() => pending.confirm(words))).toBe("Error");
    await pending.confirm(words);
    expect(v.recoveryConfirmed).toBe(true);
    (await (await openVault(store)).unlockWithRecoveryWords(words)).lock();

    fail = true;
    expect(await errorName(() => v.changePassphrase("one", { kdf }))).toBe("Error");
    await v.changePassphrase("two", { kdf });
    (await (await openVault(store)).unlockWithPassphrase("two")).lock();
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

  it("refuses a different document with the same rev, and accepts later ones", async () => {
    const { store, vault } = await newVault();
    const mem = store as MemoryStore;
    const start = mem.peek(VAULT_JSON_KEY)!;
    const other = await (await openVault(store)).unlockWithPassphrase(PASS);
    await vault.updateBody(() => {});
    const { anchor } = vault;
    // The adversary puts revision 1 back, and a device that only saw that one writes over it.
    mem.tamper(VAULT_JSON_KEY, start);
    await other.updateBody(() => {});
    expect(other.anchor.rev).toBe(anchor.rev);
    const reopen = async () => (await openVault(store, { anchor })).unlockWithPassphrase(PASS);
    expect(await errorName(reopen)).toBe("RollbackError");
    await other.updateBody(() => {});
    expect(await errorName(reopen)).toBe("none");
  });

  it("refuses another vault before asking for a passphrase", async () => {
    const { anchor } = (await newVault()).vault;
    const { store } = await newVault();
    expect(await errorName(() => openVault(store, { anchor }))).toBe("RollbackError");
  });
});

describe("lock", () => {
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
