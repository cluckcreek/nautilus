/**
 * The reverse of the vector check: the independent verifier (src/verify.ts) must read what
 * @nautilus/core writes. Core is used only as the writer here; every read goes through verify.ts.
 */
import { describe, expect, it } from "vitest";
import {
  ARGON2_TEST_PARAMS,
  chunkBindingName,
  chunkId,
  createVault,
  EnvelopeType,
  MemoryStore,
  randomObjectName,
  sealEnvelope,
  snapshotKey,
  VAULT_JSON_KEY,
  cborEncode,
} from "@nautilus/core";
import { deriveSubkeys, openEnvelope, parseVaultJson, unlock } from "../src/verify.js";

describe("verifier reads core's output", () => {
  it("unlocks a core-created vault with the passphrase and the recovery words", async () => {
    const store = new MemoryStore();
    const { vault, recoveryWords } = await createVault({
      store,
      passphrase: "pass phrase",
      kdf: ARGON2_TEST_PARAMS,
    });
    await vault.changePassphrase("second pass phrase", { kdf: ARGON2_TEST_PARAMS });
    const v = parseVaultJson(store.peek(VAULT_JSON_KEY)!.toString("utf8"));

    const vk1 = unlock(v, { passphrase: "second pass phrase" });
    const vk2 = unlock(v, { words: recoveryWords });
    expect(vk1.equals(vk2)).toBe(true);
    expect(deriveSubkeys(vk1).meta.equals(vault.keys.meta.bytes)).toBe(true);
    expect(
      openEnvelope({
        envelope: v.body,
        expectedType: 0x02,
        key: deriveSubkeys(vk1).meta,
        vaultId: v.vaultId,
        name: "vault.json",
      }).length,
    ).toBeGreaterThan(0);
  });

  it("opens core-sealed snapshots and chunks, compressed or not", async () => {
    const { vault } = await createVault({
      store: new MemoryStore(),
      passphrase: "p",
      kdf: ARGON2_TEST_PARAMS,
    });
    const keys = {
      data: Buffer.from(vault.keys.data.bytes),
      meta: Buffer.from(vault.keys.meta.bytes),
      chunkId: Buffer.from(vault.keys.chunkId.bytes),
    };

    const name = snapshotKey(randomObjectName());
    const snap = cborEncode({ v: 1, time: 1, device: Buffer.alloc(16), roots: [] });
    const env = sealEnvelope({
      type: EnvelopeType.Snapshot,
      key: vault.keys.meta,
      vaultId: vault.vaultId,
      name,
      payload: snap,
    });
    expect(
      openEnvelope({
        envelope: env,
        expectedType: 0x40,
        key: keys.meta,
        vaultId: vault.vaultId,
        name,
      }).equals(snap),
    ).toBe(true);

    for (const payload of [Buffer.from("tiny"), Buffer.from("compress me ".repeat(5000))]) {
      const id = chunkId(vault.keys.chunkId, EnvelopeType.DataChunk, payload);
      const cname = chunkBindingName(id);
      const c = sealEnvelope({
        type: EnvelopeType.DataChunk,
        key: vault.keys.data,
        vaultId: vault.vaultId,
        name: cname,
        payload,
      });
      const out = openEnvelope({
        envelope: c,
        expectedType: 0x10,
        key: keys.data,
        vaultId: vault.vaultId,
        name: cname,
        chunkIdKey: keys.chunkId,
      });
      expect(out.equals(payload)).toBe(true);
    }
  });
});
