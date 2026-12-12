/**
 * @nautilus/core against docs/format/test-vectors. The vectors come from an independent
 * generator (tools/format-vectors), so this is the check that core matches the spec.
 */
import { describe, expect, it } from "vitest";
import {
  argon2id,
  blake2b256,
  cborDecode,
  checkArgon2Params,
  chunkBindingName,
  chunkId,
  decodeBody,
  deriveSubkeys,
  EnvelopeType,
  gearTable,
  MemoryStore,
  openEnvelope,
  openRecord,
  paddedLength,
  openVault,
  recoveryKek,
  recoveryKeyToWords,
  VAULT_JSON_KEY,
  wordsToRecoveryKey,
  type SecretKey,
} from "../src/index.js";
import { errorName, hex, keyFromHex, vector, vectorText, type Json } from "./helpers.js";

const prim = vector("primitives.json");
const vk = keyFromHex(prim.subkeys.vk);
const keys = deriveSubkeys(vk);
const keyByName = (name: string): SecretKey => keys[name as "data" | "meta"];

describe("primitives.json", () => {
  it("derives the subkeys", () => {
    expect(hex(keys.data.bytes)).toBe(prim.subkeys.data);
    expect(hex(keys.chunkId.bytes)).toBe(prim.subkeys.chunkId);
    expect(hex(keys.chunker.bytes)).toBe(prim.subkeys.chunker);
    expect(hex(keys.meta.bytes)).toBe(prim.subkeys.meta);
    expect(hex(keys.body.bytes)).toBe(prim.subkeys.body);
    expect(hex(keys.localDb.bytes)).toBe(prim.subkeys.localDb);
  });

  it("encodes the recovery key as words and derives its KEK", () => {
    const r = keyFromHex(prim.recovery.entropy);
    expect(recoveryKeyToWords(r)).toBe(prim.recovery.words);
    expect(hex(recoveryKek(r).bytes)).toBe(prim.recovery.recoveryKek);
  });

  it.each<[unknown, Json]>(prim.recovery.acceptedInputs.map((c: Json, i: number) => [i, c]))(
    "accepts recovery input %i",
    (_i, c: Json) => {
      expect(hex(wordsToRecoveryKey(c.input).bytes)).toBe(c.entropy);
    },
  );

  it.each<[unknown, Json]>(prim.recovery.rejectedInputs.map((c: Json) => [c.reason, c]))(
    "rejects recovery input (%s)",
    async (_r, c: Json) => {
      expect(await errorName(() => wordsToRecoveryKey(c.input))).toBe("FormatError");
    },
  );

  it.each<[unknown, Json]>(prim.argon2id.map((c: Json) => [c.label, c]))(
    "derives the Argon2id KEK (%s)",
    async (_l, c: Json) => {
      const passphrase = Buffer.from(c.passphraseUtf8, "hex").toString("utf8");
      const kek = await argon2id(passphrase, Buffer.from(c.salt, "hex"), {
        opslimit: c.opslimit,
        memlimit: c.memlimit,
      });
      expect(hex(kek.bytes)).toBe(c.kek);
    },
  );

  it.each<[unknown, Json]>(prim.chunkIds.map((c: Json) => [c.type, c]))(
    "computes chunk IDs (type 0x%s)",
    (_t, c: Json) => {
      expect(hex(chunkId(keyFromHex(c.key), c.type, Buffer.from(c.payload, "hex")))).toBe(c.id);
    },
  );
});

describe("primitives.json, rules", () => {
  it("bounds the Argon2id parameters", async () => {
    for (const c of prim.argon2idBounds)
      expect(await errorName(() => checkArgon2Params(c))).toBe(c.ok ? "none" : "FormatError");
  });

  it("derives the chunker's gear table", () => {
    const table = gearTable(keyFromHex(prim.gearTable.key));
    expect([...table].map((x) => x.toString(16).padStart(16, "0"))).toEqual(prim.gearTable.entries);
  });

  it("computes padded lengths", () => {
    for (const c of prim.paddedLengths) expect(paddedLength(c.type, c.unpadded)).toBe(c.padded);
  });
});

describe("cbor.json", () => {
  const v = vector("cbor.json");
  const bytes = (c: Json) =>
    Buffer.from(
      c.parts ? c.parts.map(([h, n]: [string, number]) => h.repeat(n)).join("") : c.hex,
      "hex",
    );
  it.each<[unknown, Json]>(v.accepted.map((c: Json) => [c.label, c]))("accepts %s", (_l, c) => {
    expect(() => cborDecode(bytes(c))).not.toThrow();
  });
  it.each<[unknown, Json]>(v.rejected.map((c: Json) => [c.label, c]))(
    "rejects %s",
    async (_l, c) => {
      expect(await errorName(() => cborDecode(bytes(c)))).toBe(c.error);
    },
  );
  it.each<[unknown, Json]>(v.bodies.map((c: Json) => [c.label, c]))("body: %s", async (_l, c) => {
    expect(await errorName(() => decodeBody(bytes(c), "body"))).toBe(c.error ?? "none");
  });
});

describe("envelope.json", () => {
  const env = vector("envelope.json");
  const vaultId = Buffer.from(env.vaultId, "hex");

  it.each<[unknown, Json]>(env.positive.map((c: Json) => [c.label, c]))(
    "opens %s",
    (_l, c: Json) => {
      const payload = openEnvelope(Buffer.from(c.envelope, "hex"), {
        expectedType: c.type,
        key: keyByName(c.key),
        vaultId,
        name: c.name,
        chunkIdKey: keys.chunkId,
      });
      expect(hex(payload)).toBe(c.payload);
    },
  );

  it.each<[unknown, Json]>(env.negative.map((c: Json) => [c.label, c]))(
    "rejects %s",
    async (_l, c: Json) => {
      const name = await errorName(() =>
        openEnvelope(Buffer.from(c.envelope, "hex"), {
          expectedType: c.expectedType,
          key: keyByName(c.key),
          vaultId,
          name: c.name,
          chunkIdKey: keys.chunkId,
        }),
      );
      expect(name).toBe(c.error);
    },
  );
});

describe("vault.json", () => {
  const inputs = vector("vault-inputs.json");
  const seeded = () => {
    const store = new MemoryStore();
    store.tamper(VAULT_JSON_KEY, Buffer.from(vectorText("vault.json")));
    return store;
  };

  it("unlocks with the passphrase", async () => {
    const v = await (await openVault(seeded())).unlockWithPassphrase(inputs.passphrase);
    expect(hex(v.vaultId)).toBe(inputs.vaultId);
    expect(hex(v.keys.meta.bytes)).toBe(prim.subkeys.meta);
    expect(v.body.devices[0]?.name).toBe("Laptop");
    expect(hex(v.body.fileRequests[0]!.priv)).toBe(inputs.body.decoded.fileRequests[0].priv);
  });

  it("unlocks with the recovery words", async () => {
    const v = await (await openVault(seeded())).unlockWithRecoveryWords(inputs.recoveryWords);
    expect(hex(v.keys.data.bytes)).toBe(prim.subkeys.data);
  });

  it("rejects a wrong passphrase with AuthError", async () => {
    const locked = await openVault(seeded());
    expect(await errorName(() => locked.unlockWithPassphrase(inputs.wrongPassphrase))).toBe(
      "AuthError",
    );
  });

  it.each<[unknown, Json]>(vector("vault-variants.json").cases.map((c: Json) => [c.label, c]))(
    "variant: %s",
    async (_l, c: Json) => {
      let bytes = c.hex === undefined ? Buffer.from(c.text, "utf8") : Buffer.from(c.hex, "hex");
      if (c.padToBytes)
        bytes = Buffer.concat([bytes, Buffer.alloc(c.padToBytes - bytes.length, 0x20)]);
      const store = new MemoryStore();
      store.tamper(VAULT_JSON_KEY, bytes);
      const got = await errorName(async () => {
        const locked = await openVault(store);
        const v = await (c.unlock === "passphrase"
          ? locked.unlockWithPassphrase(inputs.passphrase)
          : locked.unlockWithRecoveryWords(inputs.recoveryWords));
        expect(hex(v.keys.meta.bytes)).toBe(prim.subkeys.meta);
        expect(v.damagedSlots.map((s) => s.id)).toEqual(c.damaged);
      });
      expect(got).toBe(c.error ?? "none");
    },
  );

  it("changing the passphrase keeps unknown fields, unknown slots, the body and the recovery slot", async () => {
    const store = seeded();
    const v = await (await openVault(store)).unlockWithPassphrase(inputs.passphrase);
    const before = v.body;
    const oldBody: string = JSON.parse(vectorText("vault.json")).body;
    await v.changePassphrase("a new passphrase", {
      kdf: { opslimit: 2, memlimit: 64 * 1024 * 1024 },
    });

    const after = JSON.parse(store.peek(VAULT_JSON_KEY)!.toString("utf8"));
    expect(after.futureTopLevelField).toEqual({
      note: "Readers ignore unknown top-level fields and writers preserve them.",
    });
    expect(after.keySlots.map((s: Json) => s.type)).toEqual([
      "passphrase",
      "recovery",
      "member-x25519",
    ]);
    expect(after.keySlots[2].recipient).toBeDefined();
    expect(v.body).toEqual({
      ...before,
      rev: before.rev + 1,
      history: [new Uint8Array(blake2b256(Buffer.from(oldBody, "base64url"))), ...before.history],
      slots: [
        {
          id: after.keySlots[0].id,
          type: "passphrase",
          created: expect.any(Number),
          hash: expect.any(Uint8Array),
        },
        ...before.slots.slice(1),
      ],
    });
    expect(v.damagedSlots).toEqual([]);

    const locked = await openVault(store);
    expect(await errorName(() => locked.unlockWithPassphrase(inputs.passphrase))).toBe("AuthError");
    expect(hex((await locked.unlockWithPassphrase("a new passphrase")).keys.meta.bytes)).toBe(
      prim.subkeys.meta,
    );
    expect(hex((await locked.unlockWithRecoveryWords(inputs.recoveryWords)).keys.meta.bytes)).toBe(
      prim.subkeys.meta,
    );
  });
});

describe("pack.json", () => {
  const pk = vector("pack.json");
  const vaultId = Buffer.from(pk.vaultId, "hex");

  it("opens the trailer and every record it lists", () => {
    const bytes = Buffer.from(pk.pack.bytes, "hex");
    const tLen = bytes.readUInt32BE(bytes.length - 4);
    const trailerStart = bytes.length - 4 - tLen;
    const trailer = openEnvelope(bytes.subarray(trailerStart, bytes.length - 4), {
      expectedType: EnvelopeType.PackTrailer,
      key: keys.meta,
      vaultId,
      name: pk.pack.key,
    });
    const locs = decodeBody(trailer, "pack trailer").chunks as [
      Uint8Array,
      number,
      number,
      number,
    ][];
    expect(locs.map(([id]) => hex(id))).toEqual([
      pk.pack.chunkIds.hello,
      pk.pack.chunkIds.big,
      pk.pack.chunkIds.tree,
    ]);
    for (const [id, type, offset, length] of locs) {
      const payload = openRecord(bytes.subarray(offset, offset + length), {
        expectedType: type as EnvelopeType,
        key: type === EnvelopeType.DataChunk ? keys.data : keys.meta,
        vaultId,
        name: chunkBindingName(id),
        chunkIdKey: keys.chunkId,
      });
      expect(hex(chunkId(keys.chunkId, type, payload))).toBe(hex(id));
    }
  });

  it("opens the index and snapshot", () => {
    expect(
      hex(
        openEnvelope(Buffer.from(pk.index.envelope, "hex"), {
          expectedType: EnvelopeType.Index,
          key: keys.meta,
          vaultId,
          name: pk.index.key,
        }),
      ),
    ).toBe(pk.index.payload);
    expect(
      hex(
        openEnvelope(Buffer.from(pk.snapshot.envelope, "hex"), {
          expectedType: EnvelopeType.Snapshot,
          key: keys.meta,
          vaultId,
          name: pk.snapshot.key,
        }),
      ),
    ).toBe(pk.snapshot.payload);
  });
});
