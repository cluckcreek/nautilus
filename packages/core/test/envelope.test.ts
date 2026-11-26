import { compress } from "zstd-napi";
import { describe, expect, it } from "vitest";
import {
  chunkBindingName,
  chunkId,
  deriveSubkeys,
  EnvelopeType,
  MAX_PAYLOAD,
  openEnvelope,
  randomBytes,
  sealEnvelope,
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

  it("pads to 1024 bytes for metadata and 64 for chunks", () => {
    const meta = sealEnvelope({
      type: EnvelopeType.Snapshot,
      key: keys.meta,
      vaultId,
      name,
      payload: randomBytes(10),
    });
    expect((meta.length - 42) % 1024).toBe(0);
    const payload = randomBytes(10);
    const id = chunkId(keys.chunkId, EnvelopeType.DataChunk, payload);
    const chunk = sealEnvelope({
      type: EnvelopeType.DataChunk,
      key: keys.data,
      vaultId,
      name: chunkBindingName(id),
      payload,
    });
    expect((chunk.length - 42) % 64).toBe(0);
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
