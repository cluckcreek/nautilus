import { describe, expect, it } from "vitest";
import {
  ARGON2_TEST_PARAMS,
  createVault,
  MemoryStore,
  openVault,
  SecretKey,
  secureMemory,
  setSecureMemoryForTests,
} from "../src/index.js";
import { errorName } from "./helpers.js";

describe("SecretKey", () => {
  it("lives in secure memory and is zeroed on dispose", async () => {
    const k = SecretKey.random(32);
    const buf = k.bytes;
    expect((buf as Buffer & { secure?: boolean }).secure).toBe(true);
    k.dispose();
    // Freed and detached: a stale reference sees no bytes at all, not the old key.
    expect(buf.length).toBe(0);
    expect(k.disposed).toBe(true);
    expect(await errorName(() => k.bytes)).toBe("NautilusError");
  });

  it("dispose frees the memory, so many short-lived keys don't exhaust it", () => {
    // Undisposed-until-GC keys hit ENOMEM after ~16k on Linux defaults and abort the process.
    for (let i = 0; i < 40_000; i++) SecretKey.random(32).dispose();
  });

  it("take() zeroes the source buffer", () => {
    const src = Buffer.from("0123456789abcdef0123456789abcdef");
    const k = SecretKey.take(src);
    expect(src.every((b) => b === 0)).toBe(true);
    expect(k.bytes.toString()).toBe("0123456789abcdef0123456789abcdef");
  });
});

describe("SecretKey in locked-heap mode (Electron)", () => {
  it("works the same, and is zeroed on dispose", async () => {
    setSecureMemoryForTests("locked-heap");
    try {
      expect(secureMemory()).toBe("locked-heap");
      const k = SecretKey.random(32);
      const buf = k.bytes;
      expect(buf.length).toBe(32);
      expect(buf.buffer.byteLength).toBe(32); // its own memory, not a slice of Buffer's pool
      expect(buf.every((b) => b === 0)).toBe(false);
      const copy = SecretKey.from(buf);
      expect(copy.equals(k)).toBe(true);
      k.dispose();
      expect(buf.every((b) => b === 0)).toBe(true);
      expect(await errorName(() => k.bytes)).toBe("NautilusError");
      copy.dispose();
      for (let i = 0; i < 40_000; i++) SecretKey.random(32).dispose();
    } finally {
      setSecureMemoryForTests("sodium");
    }
  });

  it("runs a whole vault lifecycle", async () => {
    setSecureMemoryForTests("locked-heap");
    try {
      const store = new MemoryStore();
      const { vault, recoveryWords } = await createVault({
        store,
        passphrase: "p",
        kdf: ARGON2_TEST_PARAMS,
      });
      await vault.confirmRecovery(recoveryWords);
      vault.lock();
      const locked = await openVault(store);
      (await locked.unlockWithPassphrase("p")).lock();
      (await locked.unlockWithRecoveryWords(recoveryWords)).lock();
    } finally {
      setSecureMemoryForTests("sodium");
    }
  });
});
