/**
 * The reverse of the vector check: the independent verifier (src/verify.ts) must read what
 * @nautilus/core writes. Core is used only as the writer here; every read goes through the
 * independent reader in @nautilus/restore-cli.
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
  sealRecord,
  snapshotKey,
  VAULT_JSON_KEY,
  cborEncode,
} from "@nautilus/core";
import {
  deriveSubkeys,
  openEnvelope,
  openRecord,
  openVaultBody,
  parseVaultJson,
  unlock,
} from "@nautilus/restore-cli/reader";

describe("verifier reads core's output", () => {
  it("unlocks a core-created vault with the passphrase and the recovery words", async () => {
    const store = new MemoryStore();
    const { vault, recoveryWords } = await createVault({
      store,
      passphrase: "pass phrase",
      kdf: ARGON2_TEST_PARAMS,
    });
    await vault.changePassphrase("second pass phrase", { kdf: ARGON2_TEST_PARAMS });
    const v = parseVaultJson(store.peek(VAULT_JSON_KEY)!);

    const vk1 = unlock(v, { passphrase: "second pass phrase" });
    const vk2 = unlock(v, { words: recoveryWords });
    expect(vk1.equals(vk2)).toBe(true);
    expect(deriveSubkeys(vk1).meta.equals(vault.keys.meta.bytes)).toBe(true);
    expect(openVaultBody(v, vk1).body.rev).toBe(2);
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
      const c = sealRecord({
        type: EnvelopeType.DataChunk,
        key: vault.keys.data,
        vaultId: vault.vaultId,
        name: cname,
        payload,
      });
      const out = openRecord(c, 0x10, {
        key: keys.data,
        vaultId: vault.vaultId,
        name: cname,
        chunkIdKey: keys.chunkId,
      });
      expect(out.equals(payload)).toBe(true);
    }
  });
});
