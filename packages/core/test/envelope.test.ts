import { compress } from "zstd-napi";
import { describe, expect, it } from "vitest";
import {
  chunkBindingName,
  chunkId,
  deriveSubkeys,
  EnvelopeType,
  MAX_PAYLOAD,
  openEnvelope,
  openRecord,
  paddedLength,
  randomBytes,
  sealEnvelope,
  sealRecord,
  SecretKey,
} from "../src/index.js";
import { errorName, pad1024, sealRaw } from "./helpers.js";

const keys = deriveSubkeys(SecretKey.random());
const vaultId = randomBytes(16);
const name = "snapshots/" + "ab".repeat(32);
const open = (env: Buffer, over: Partial<Parameters<typeof openEnvelope>[1]> = {}) =>
  openEnvelope(env, {
    expectedType: EnvelopeType.Snapshot,
    key: keys.meta,
    vaultId,
    name,
    ...over,
  });

describe("sealEnvelope / openEnvelope", () => {
  it("round-trips and uses a fresh nonce each time", () => {
    const payload = randomBytes(500);
    const a = sealEnvelope({ type: EnvelopeType.Snapshot, key: keys.meta, vaultId, name, payload });
    const b = sealEnvelope({ type: EnvelopeType.Snapshot, key: keys.meta, vaultId, name, payload });
    expect(open(a)).toEqual(payload);
    expect(a.subarray(2, 26).equals(b.subarray(2, 26))).toBe(false);
  });

  it("pads metadata and chunks alike, to 1 KiB steps and then by Padmé (spec §6.1)", () => {
    const meta = sealEnvelope({
      type: EnvelopeType.Snapshot,
      key: keys.meta,
      vaultId,
      name,
      payload: randomBytes(10),
    });
    expect(meta.length).toBe(2 + 1024);
    const payload = randomBytes(10);
    const id = chunkId(keys.chunkId, EnvelopeType.DataChunk, payload);
    const chunk = sealEnvelope({
      type: EnvelopeType.DataChunk,
      key: keys.data,
      vaultId,
      name: chunkBindingName(id),
      payload,
    });
    expect(chunk.length).toBe(2 + 1024);
    const big = randomBytes(1_000_000);
    const name2 = chunkBindingName(chunkId(keys.chunkId, EnvelopeType.DataChunk, big));
    const c2 = sealEnvelope({
      type: EnvelopeType.DataChunk,
      key: keys.data,
      vaultId,
      name: name2,
      payload: big,
    });
    expect((c2.length - 2) % 16384).toBe(0); // 2^(19 - 5), nonce and tag included
    expect(
      openEnvelope(c2, {
        expectedType: EnvelopeType.DataChunk,
        key: keys.data,
        vaultId,
        name: name2,
        chunkIdKey: keys.chunkId,
      }).equals(big),
    ).toBe(true);
  });

  it("never pads by more than a reader accepts", () => {
    const type = EnvelopeType.Index;
    for (let L = 2; L < 70_000_000; L = Math.ceil(L * 1.01) + 1) {
      for (const len of [L, 2 ** Math.round(Math.log2(L)) + 1]) {
        const padded = paddedLength(type, len);
        expect(padded).toBeGreaterThanOrEqual(len);
        // Padding counts the 0x80, which `len` already includes.
        expect(padded - len + 1).toBeLessThanOrEqual(Math.max(4096, padded / 16));
      }
    }
  });

  it("limits the padding it accepts to 4096 bytes or 1/16 of the plaintext", async () => {
    const withPadding = (body: number, padding: number) =>
      open(
        sealRaw({
          type: EnvelopeType.Snapshot,
          key: keys.meta,
          vaultId,
          name,
          plaintext: Buffer.concat([
            Buffer.alloc(1 + body),
            Buffer.from([0x80]),
            Buffer.alloc(padding - 1),
          ]),
        }),
      );
    expect(withPadding(10, 4096).length).toBe(10);
    expect(await errorName(() => withPadding(10, 4097))).toBe("FormatError");
    expect(withPadding(15 * 8192 - 1, 8192).length).toBe(15 * 8192 - 1);
    expect(await errorName(() => withPadding(15 * 8192 - 1, 8193))).toBe("FormatError");
  });

  it("makes every record a multiple of 1 KiB, so a pack's size doesn't count them (spec §6.1)", () => {
    for (const type of [EnvelopeType.DataChunk, EnvelopeType.TreePage, EnvelopeType.ChunkList]) {
      for (const n of [0, 1, 983, 984, 985, 5000, 32_728, 40_000, 300_001]) {
        const payload = randomBytes(n);
        const name = chunkBindingName(chunkId(keys.chunkId, type, payload));
        const record = sealRecord({ type, payload, key: keys.meta, vaultId, name });
        expect(record.length % 1024).toBe(0);
      }
    }
  });

  it("stores chunks in packs without a header, and authenticates their type (spec §8.2)", async () => {
    const payload = randomBytes(100);
    const id = chunkBindingName(chunkId(keys.chunkId, EnvelopeType.TreePage, payload));
    const o = { key: keys.meta, vaultId, name: id };
    const record = sealRecord({ type: EnvelopeType.TreePage, payload, ...o });
    expect(record.length).toBe(1024); // nonce and tag included
    const opts = { ...o, chunkIdKey: keys.chunkId };
    expect(openRecord(record, { expectedType: EnvelopeType.TreePage, ...opts })).toEqual(payload);
    expect(
      await errorName(() => openRecord(record, { expectedType: EnvelopeType.DataChunk, ...opts })),
    ).toBe("AuthError");
    expect(await errorName(() => sealRecord({ type: EnvelopeType.Snapshot, payload, ...o }))).toBe(
      "FormatError",
    );
  });

  it("compresses only when that helps, and never key slots", () => {
    const text = Buffer.from("compressible ".repeat(1000));
    const z = sealEnvelope({
      type: EnvelopeType.Snapshot,
      key: keys.meta,
      vaultId,
      name,
      payload: text,
    });
    expect(z.length).toBeLessThan(text.length);
    expect(open(z)).toEqual(text);
    const random = randomBytes(5000);
    expect(
      sealEnvelope({ type: EnvelopeType.Snapshot, key: keys.meta, vaultId, name, payload: random })
        .length,
    ).toBeGreaterThan(5000);
    const slot = sealEnvelope({
      type: EnvelopeType.KeySlot,
      key: keys.meta,
      vaultId,
      name: "keyslot/x",
      payload: Buffer.alloc(32),
    });
    expect(slot.length).toBe(2 + 24 + 64 + 16);
  });

  it("refuses payloads over the type's limit", async () => {
    const big = Buffer.alloc(MAX_PAYLOAD[EnvelopeType.Lock] + 1);
    expect(
      await errorName(() =>
        sealEnvelope({
          type: EnvelopeType.Lock,
          key: keys.meta,
          vaultId,
          name: "locks/x",
          payload: big,
        }),
      ),
    ).toBe("FormatError");
  });

  it("rejects the wrong key, vault ID, name or expected type", async () => {
    const env = sealEnvelope({
      type: EnvelopeType.Snapshot,
      key: keys.meta,
      vaultId,
      name,
      payload: randomBytes(20),
    });
    expect(await errorName(() => open(env, { key: keys.data }))).toBe("AuthError");
    expect(await errorName(() => open(env, { vaultId: randomBytes(16) }))).toBe("AuthError");
    expect(await errorName(() => open(env, { name: name.replace("ab", "cd") }))).toBe("AuthError");
    expect(await errorName(() => open(env, { expectedType: EnvelopeType.Index }))).toBe(
      "FormatError",
    );
  });

  it("checks chunk payloads against their chunk ID, and needs the chunk-ID key", async () => {
    const payload = randomBytes(100);
    const id = chunkId(keys.chunkId, EnvelopeType.TreePage, payload);
    const env = sealEnvelope({
      type: EnvelopeType.TreePage,
      key: keys.meta,
      vaultId,
      name: chunkBindingName(id),
      payload,
    });
    const opts = {
      expectedType: EnvelopeType.TreePage,
      key: keys.meta,
      vaultId,
      name: chunkBindingName(id),
    } as const;
    expect(openEnvelope(env, { ...opts, chunkIdKey: keys.chunkId })).toEqual(payload);
    expect(await errorName(() => openEnvelope(env, opts))).toBe("FormatError");
    // Tree page IDs and data chunk IDs live in different spaces (type is hashed in).
    expect(chunkId(keys.chunkId, EnvelopeType.DataChunk, payload).equals(id)).toBe(false);
  });

  describe("rejects malformed zstd bodies", () => {
    const frame = compress(Buffer.from("x".repeat(2000)));
    const cases: [string, Buffer][] = [
      ["trailing bytes after the frame", Buffer.concat([frame, Buffer.from([1, 2, 3])])],
      ["two concatenated frames", Buffer.concat([frame, frame])],
      ["a truncated frame", frame.subarray(0, frame.length - 3)],
      ["garbage", randomBytes(64)],
      ["a skippable frame alone", Buffer.from("502a4d180400000074657374", "hex")],
      ["a dictionary ID field", Buffer.from("28b52ffd01500009000041", "hex")],
    ];
    it.each(cases)("%s", async (_label, body) => {
      const env = sealRaw({
        type: EnvelopeType.Snapshot,
        key: keys.meta,
        vaultId,
        name,
        plaintext: pad1024(Buffer.concat([Buffer.from([0x01]), body])),
      });
      expect(await errorName(() => open(env))).toBe("FormatError");
    });
  });

  it("rejects a frame whose window is larger than the type allows (spec §6.2 step 6)", async () => {
    // Hand-built frame: magic, descriptor 0x00 (no content size, not single-segment), window
    // descriptor 10 + exponent, then one raw last block holding "A".
    const frame = (windowLog: number) =>
      Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 0x00, (windowLog - 10) << 3, 0x09, 0x00, 0x00, 0x41]);
    const sealWith = (body: Buffer) =>
      sealRaw({
        type: EnvelopeType.Snapshot,
        key: keys.meta,
        vaultId,
        name,
        plaintext: pad1024(Buffer.concat([Buffer.from([0x01]), body])),
      });
    // A snapshot's payload is at most 1 MiB, so a 1 MiB window is the largest accepted.
    expect(open(sealWith(frame(20)))).toEqual(Buffer.from("A"));
    expect(await errorName(() => open(sealWith(frame(21))))).toBe("FormatError");
    expect(await errorName(() => open(sealWith(frame(27))))).toBe("FormatError"); // 128 MiB
  });

  it("stops decompressing as soon as the limit is passed", async () => {
    // 64 MiB of zeros compresses to a few KiB; a lock allows only 4 KiB of payload.
    const bomb = compress(Buffer.alloc(64 * 1024 * 1024));
    const env = sealRaw({
      type: EnvelopeType.Lock,
      key: keys.meta,
      vaultId,
      name: "locks/x",
      plaintext: pad1024(Buffer.concat([Buffer.from([0x01]), bomb])),
    });
    const before = process.memoryUsage().arrayBuffers;
    expect(
      await errorName(() =>
        openEnvelope(env, {
          expectedType: EnvelopeType.Lock,
          key: keys.meta,
          vaultId,
          name: "locks/x",
        }),
      ),
    ).toBe("FormatError");
    expect(process.memoryUsage().arrayBuffers - before).toBeLessThan(16 * 1024 * 1024);
  });
});
