/**
 * Properties of the envelope (spec §6). Runs NAUTILUS_FC_RUNS cases per property; see setup.ts.
 */
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  AuthError,
  chunkBindingName,
  chunkId,
  deriveSubkeys,
  EnvelopeType,
  FormatError,
  MAX_PAYLOAD,
  MIN_ENVELOPE,
  openEnvelope,
  paddedLength,
  randomBytes,
  sealEnvelope,
  SecretKey,
  UnsupportedError,
  type OpenOptions,
} from "../../src/index.js";
import { envelope, envelopePlaintext, FUZZ_TYPES, isTypedError } from "../../fuzz/targets.js";

const keys = deriveSubkeys(SecretKey.random());
const otherKey = SecretKey.random();
const vaultId = randomBytes(16);
const isChunk = (t: EnvelopeType) => t === EnvelopeType.DataChunk || t === EnvelopeType.TreePage;
const HEADER = 2;

const type = fc.constantFrom(...FUZZ_TYPES);
/** Payloads that compress well, badly, and not at all, up to 4 KiB (key slots: 32 bytes). */
const payloadFor = (t: EnvelopeType) =>
  t === EnvelopeType.KeySlot
    ? fc.uint8Array({ minLength: 32, maxLength: 32 })
    : fc.oneof(
        fc.uint8Array({ maxLength: Math.min(4096, MAX_PAYLOAD[t]) }),
        fc
          .array(fc.tuple(fc.integer({ min: 0, max: 255 }), fc.integer({ min: 1, max: 300 })), {
            maxLength: 20,
          })
          .map((runs) => Buffer.concat(runs.map(([b, n]) => Buffer.alloc(n, b))))
          .map((b) => b.subarray(0, MAX_PAYLOAD[t])),
      );
const sealed = type.chain((t) =>
  fc.record({
    type: fc.constant(t),
    payload: payloadFor(t),
    compress: fc.constantFrom("auto" as const, false as const),
    name: fc.string({ maxLength: 80 }),
  }),
);

function seal(c: {
  type: EnvelopeType;
  payload: Uint8Array;
  compress: "auto" | false;
  name: string;
}) {
  const name = isChunk(c.type)
    ? chunkBindingName(chunkId(keys.chunkId, c.type, c.payload))
    : c.name;
  const opts: OpenOptions = {
    expectedType: c.type,
    key: keys.meta,
    vaultId,
    name,
    chunkIdKey: keys.chunkId,
  };
  const env = sealEnvelope({
    type: c.type,
    key: keys.meta,
    vaultId,
    name,
    payload: c.payload,
    compress: c.compress,
  });
  return { env, opts };
}

/** The error class name a call throws, or "none". */
function outcome(fn: () => unknown): string {
  try {
    fn();
    return "none";
  } catch (e) {
    if (!isTypedError(e)) throw e;
    return (e as Error).name;
  }
}

describe("envelope properties", () => {
  it("seal then open returns the payload, with writer padding (spec §6.1)", () => {
    fc.assert(
      fc.property(sealed, (c) => {
        const { env, opts } = seal(c);
        expect(openEnvelope(env, opts).equals(Buffer.from(c.payload))).toBe(true);
        const padded = env.length - HEADER - 24 - 16;
        expect(padded % (c.type === EnvelopeType.KeySlot ? 64 : 1024)).toBe(0);
        expect(padded).toBeLessThanOrEqual(paddedLength(c.type, c.payload.length + 2));
      }),
    );
  });

  it("any single bit flip is rejected, and by the right check (spec §6.2)", () => {
    fc.assert(
      fc.property(sealed, fc.nat(), fc.integer({ min: 0, max: 7 }), (c, at, bit) => {
        const { env, opts } = seal(c);
        const i = at % env.length;
        env[i]! ^= 1 << bit;
        const got = outcome(() => openEnvelope(env, opts));
        if (i === 0)
          expect(got).toBe(UnsupportedError.name); // version
        else if (i === 1)
          expect([UnsupportedError.name, FormatError.name]).toContain(got); // type
        else expect(got).toBe(AuthError.name); // nonce, ciphertext, tag
      }),
    );
  });

  it("truncation and extension are rejected", () => {
    fc.assert(
      fc.property(
        sealed,
        fc.nat(),
        fc.uint8Array({ minLength: 1, maxLength: 64 }),
        (c, cut, extra) => {
          const { env, opts } = seal(c);
          const short = env.subarray(0, cut % env.length);
          expect(outcome(() => openEnvelope(short, opts))).toBe(
            short.length < MIN_ENVELOPE ? FormatError.name : AuthError.name,
          );
          expect(outcome(() => openEnvelope(Buffer.concat([env, extra]), opts))).toBe(
            AuthError.name,
          );
        },
      ),
    );
  });

  it("the wrong key, vault, name or expected type is rejected (spec §6.1 AAD)", () => {
    fc.assert(
      fc.property(sealed, type, fc.string({ minLength: 1, maxLength: 20 }), (c, other, suffix) => {
        const { env, opts } = seal(c);
        expect(outcome(() => openEnvelope(env, { ...opts, key: otherKey }))).toBe(AuthError.name);
        expect(outcome(() => openEnvelope(env, { ...opts, vaultId: randomBytes(16) }))).toBe(
          AuthError.name,
        );
        if (!isChunk(c.type)) {
          expect(outcome(() => openEnvelope(env, { ...opts, name: opts.name + suffix }))).toBe(
            AuthError.name,
          );
        }
        if (other !== c.type) {
          expect(outcome(() => openEnvelope(env, { ...opts, expectedType: other }))).toBe(
            FormatError.name,
          );
        }
      }),
    );
  });

  it("a chunk under another chunk's ID is rejected (spec §8.1)", () => {
    fc.assert(
      fc.property(
        fc.constantFrom(EnvelopeType.DataChunk, EnvelopeType.TreePage),
        fc.uint8Array({ maxLength: 512 }),
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        (t, payload, wrongId) => {
          const name = chunkBindingName(wrongId);
          const env = sealEnvelope({ type: t, key: keys.data, vaultId, name, payload });
          const got = outcome(() =>
            openEnvelope(env, {
              expectedType: t,
              key: keys.data,
              vaultId,
              name,
              chunkIdKey: keys.chunkId,
            }),
          );
          expect(got).toBe(AuthError.name);
        },
      ),
    );
  });

  it("arbitrary bytes only ever produce typed errors", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 2048 }), (bytes) => {
        envelope(Buffer.from(bytes));
        envelopePlaintext(Buffer.from(bytes));
      }),
    );
  });

  it("arbitrary authentic plaintexts with valid-looking framing only produce typed errors", () => {
    // Biased towards plausible framings: a flags byte, a body, 0x80, then zero padding.
    const framed = fc
      .tuple(
        fc.integer({ min: 0, max: FUZZ_TYPES.length - 1 }),
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.constantFrom(0, 1, 2, 0x80, 0xff),
        fc.uint8Array({ maxLength: 600 }),
        fc.constantFrom(0x80, 0x00, 0x01),
        fc.nat({ max: 5000 }),
      )
      .map(([t, id, flags, body, marker, zeros]) =>
        Buffer.concat([
          Buffer.from([t]),
          isChunk(FUZZ_TYPES[t]!) ? id : Buffer.alloc(0),
          Buffer.from([flags]),
          body,
          Buffer.from([marker]),
          Buffer.alloc(zeros),
        ]),
      );
    fc.assert(fc.property(framed, (input) => void envelopePlaintext(input)));
  });
});
