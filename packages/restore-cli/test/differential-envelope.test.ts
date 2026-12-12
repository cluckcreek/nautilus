/**
 * Differential test, part two: envelopes (where the reader decompresses with a different zstd),
 * vault.json, the vault body, tree walks with shared and cyclic pages, base64url and recovery
 * words. Core and the independent reader must reach the same verdict and error class.
 */
import { readFileSync } from "node:fs";
import { constants, zstdCompressSync } from "node:zlib";
import fc from "fast-check";
import sodium from "sodium-native";
import { describe, expect, it } from "vitest";
import * as core from "@nautilus/core";
import * as reader from "../src/reader/index.js";

const RUNS = Number(process.env.DIFF_RUNS ?? 1500);
const VECTORS = new URL("../../../docs/format/test-vectors/", import.meta.url);

type Outcome = { ok: true; value?: string } | { ok: false; error: string };
function outcome(fn: () => unknown): Outcome {
  try {
    const v = fn();
    return { ok: true, ...(v instanceof Uint8Array && { value: Buffer.from(v).toString("hex") }) };
  } catch (e) {
    const name = (e as Error).name;
    if (!["FormatError", "UnsupportedError", "AuthError"].includes(name))
      throw new Error(`parser threw ${name}: ${(e as Error).message}`);
    return { ok: false, error: name };
  }
}
async function outcomeAsync(fn: () => Promise<unknown>): Promise<Outcome> {
  try {
    await fn();
    return { ok: true };
  } catch (e) {
    return outcome(() => {
      throw e;
    });
  }
}
function same(left: Outcome, right: Outcome, input: string): void {
  expect(right, `core: ${JSON.stringify(left)} input: ${input}`).toEqual(left);
}

const byteOp = fc.record({
  at: fc.nat(),
  kind: fc.constantFrom("flip", "cut", "append", "set"),
  bit: fc.integer({ min: 0, max: 7 }),
  byte: fc.integer({ min: 0, max: 255 }),
});
function damage(b: Uint8Array, o: { at: number; kind: string; bit: number; byte: number }) {
  if (b.length === 0) return Buffer.from([o.byte]);
  const at = o.at % b.length;
  if (o.kind === "cut") return Buffer.from(b.subarray(0, at));
  if (o.kind === "append") return Buffer.concat([b, Buffer.from([o.byte])]);
  const c = Buffer.from(b);
  c[at] = o.kind === "set" ? o.byte : c[at]! ^ (1 << o.bit);
  return c;
}

// ---------- envelopes ----------

const key = Buffer.alloc(32, 7);
const idKey = Buffer.alloc(32, 9);
const vaultId = Buffer.alloc(16, 3);
const coreKey = core.SecretKey.from(key);
const coreIdKey = core.SecretKey.from(idKey);

/** Seals any plaintext as an envelope of `type` (spec §6), as no honest writer would. */
function seal(version: number, type: number, name: string, plaintext: Uint8Array): Buffer {
  const n = Buffer.from(name, "utf8");
  const len = Buffer.alloc(2);
  len.writeUInt16BE(n.length);
  const header = Buffer.from([version, type]);
  const aad = Buffer.concat([Buffer.from("nautilus"), header, vaultId, len, n]);
  const nonce = Buffer.alloc(24);
  sodium.randombytes_buf(nonce);
  const ct = Buffer.alloc(plaintext.length + 16);
  sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    ct,
    Buffer.from(plaintext),
    aad,
    null,
    nonce,
    key,
  );
  return Buffer.concat([header, nonce, ct]);
}

const TYPES = [0x01, 0x02, 0x10, 0x11, 0x12, 0x20, 0x30, 0x40, 0x80, 0x99];
const payloadSize = fc.oneof(
  fc.nat({ max: 300 }),
  fc.constantFrom(31, 32, 33, 4095, 4096, 4097, 1 << 20, (1 << 20) + 1),
);
const envelopeCase = fc.record({
  version: fc.constantFrom(1, 1, 1, 1, 2),
  type: fc.constantFrom(...TYPES),
  expected: fc.option(fc.constantFrom(...TYPES), { nil: undefined }),
  size: payloadSize,
  fill: fc.oneof(fc.constant(-1), fc.integer({ min: 0, max: 255 })),
  compress: fc.constantFrom("none", "zstd", "zstd-checksum", "zstd-nosize", "junk"),
  flags: fc.constantFrom(0, 0, 1, 2, 0x81),
  frameDamage: fc.option(byteOp, { nil: undefined, freq: 3 }),
  marker: fc.constantFrom(0x80, 0x80, 0x80, 0x00, 0x81),
  padding: fc.oneof(fc.nat({ max: 64 }), fc.constantFrom(4096, 4097, 20000)),
  goodName: fc.boolean(),
  envDamage: fc.option(byteOp, { nil: undefined, freq: 4 }),
});

describe("core and the independent reader agree on envelopes", () => {
  it("with any plaintext sealed under the right key", () => {
    fc.assert(
      fc.property(envelopeCase, (c) => {
        const payload =
          c.fill < 0
            ? Buffer.from(Array.from({ length: c.size }, (_, i) => (i * 131 + c.size) & 0xff))
            : Buffer.alloc(c.size, c.fill);
        let body: Buffer = payload;
        if (c.compress === "junk")
          body = Buffer.from([0x28, 0xb5, 0x2f, 0xfd, ...payload.subarray(0, 8)]);
        else if (c.compress !== "none")
          body = zstdCompressSync(payload, {
            params: {
              [constants.ZSTD_c_checksumFlag]: c.compress === "zstd-checksum" ? 1 : 0,
              [constants.ZSTD_c_contentSizeFlag]: c.compress === "zstd-nosize" ? 0 : 1,
            },
          });
        if (c.frameDamage) body = damage(body, c.frameDamage);
        const pt = Buffer.concat([
          Buffer.from([c.flags]),
          body,
          Buffer.from([c.marker]),
          Buffer.alloc(c.padding),
        ]);
        const id = core.chunkId(coreIdKey, c.type, payload);
        const name = reader.CHUNK_TYPES.has(c.type)
          ? `chunk/${(c.goodName ? id : Buffer.alloc(32)).toString("hex")}`
          : "snapshots/x";
        let env = seal(c.version, c.type, name, pt);
        if (c.envDamage) env = damage(env, c.envDamage);
        const expectedType = c.expected ?? c.type;
        const left = outcome(() =>
          core.openEnvelope(env, {
            expectedType: expectedType as core.EnvelopeType,
            key: coreKey,
            vaultId,
            name,
            chunkIdKey: coreIdKey,
          }),
        );
        const right = outcome(() =>
          reader.openEnvelope({
            envelope: env,
            expectedType,
            key,
            vaultId,
            name,
            chunkIdKey: idKey,
          }),
        );
        same(left, right, JSON.stringify({ ...c, env: env.subarray(0, 64).toString("hex") }));
      }),
      { numRuns: RUNS },
    );
  });
});

// ---------- vault.json and the vault body ----------

type Op = { path: number[]; kind: "set" | "delete" | "add"; value: unknown; key: string };
const odd = fc.oneof(
  fc.constantFrom(
    0,
    1,
    -1,
    2,
    8,
    9,
    64,
    65,
    "",
    "x",
    "passphrase",
    "recovery",
    "member-x25519",
    "nautilus-vault",
    "AAAAAAAAAAA",
    "AAAAAAAAAAAAAAAAAAAAAA",
    "AAAAAAAAAAAAAAAAAAAAAB",
    "AA=",
    "+/",
    true,
    null,
  ),
  fc.constantFrom(0, 1, 15, 16, 31, 32, 33).map((n) => new Uint8Array(n)),
  fc.constantFrom([], ["x"], [0], {}, { id: "AAAAAAAAAAA", type: "passphrase", wrappedKey: "" }),
);
const op: fc.Arbitrary<Op> = fc.record({
  path: fc.array(fc.nat(), { minLength: 1, maxLength: 5 }),
  kind: fc.constantFrom("set", "set", "delete", "add"),
  value: odd,
  key: fc.constantFrom(
    "v",
    "x",
    "rev",
    "requires",
    "slots",
    "history",
    "devices",
    "fileRequests",
    "recoveryConfirmed",
    "hash",
    "revoked",
    "kdf",
    "body",
  ),
});
const isContainer = (x: unknown): x is Record<string, unknown> | unknown[] =>
  !!x && typeof x === "object" && !(x instanceof Uint8Array);
function mutate(root: unknown, o: Op): unknown {
  const copy = structuredClone(root);
  let node: unknown = copy;
  for (let depth = 0; ; depth++) {
    if (!isContainer(node)) return copy;
    const keys = Array.isArray(node) ? node.map((_, i) => i) : Object.keys(node);
    if (o.kind === "add" && depth === o.path.length - 1) {
      if (Array.isArray(node)) node.push(o.value);
      else node[o.key] = o.value;
      return copy;
    }
    if (keys.length === 0) return copy;
    const k = keys[o.path[depth]! % keys.length]!;
    const child = (node as Record<string | number, unknown>)[k];
    if (depth >= o.path.length - 1 || !isContainer(child)) {
      if (o.kind === "delete") {
        if (Array.isArray(node)) node.splice(k as number, 1);
        else delete (node as Record<string, unknown>)[k as string];
      } else (node as Record<string | number, unknown>)[k] = o.value;
      return copy;
    }
    node = child;
  }
}

const vaultText = readFileSync(new URL("vault.json", VECTORS), "utf8");
const vaultDoc = JSON.parse(vaultText) as unknown;
const jsonSafe = (v: unknown) =>
  JSON.stringify(v, (_, x) => (x instanceof Uint8Array ? Buffer.from(x).toString("base64url") : x));

describe("core and the independent reader agree on vault.json", () => {
  it("with fields changed, and with bytes damaged", () => {
    fc.assert(
      fc.property(
        fc.oneof(
          fc
            .array(op, { minLength: 1, maxLength: 3 })
            .map((ops) =>
              Buffer.from(jsonSafe(ops.reduce<unknown>((x, o) => mutate(x, o), vaultDoc))),
            ),
          byteOp.map((o) => damage(Buffer.from(vaultText), o)),
        ),
        (bytes) =>
          same(
            outcome(() => void core.VaultDocument.parse(bytes)),
            outcome(() => void reader.parseVaultJson(bytes)),
            bytes.toString("utf8").slice(0, 400),
          ),
      ),
      { numRuns: RUNS },
    );
  });
});

const inputs = JSON.parse(readFileSync(new URL("vault-inputs.json", VECTORS), "utf8")) as {
  body: { payload: string };
  recoveryWords: string;
};
const bodyValue = core.cborDecode(Buffer.from(inputs.body.payload, "hex"));

describe("core and the independent reader agree on the vault body", () => {
  it("with fields changed, and with bytes damaged", () => {
    fc.assert(
      fc.property(
        fc.oneof(
          fc
            .array(op, { minLength: 1, maxLength: 3 })
            .map((ops) =>
              core.cborEncode(ops.reduce<unknown>((x, o) => mutate(x, o), bodyValue) as never),
            ),
          byteOp.map((o) => damage(Buffer.from(inputs.body.payload, "hex"), o)),
        ),
        (bytes) =>
          same(
            outcome(() => void core.parseVaultBody(bytes)),
            outcome(() => void reader.parseVaultBody(bytes)),
            Buffer.from(bytes).toString("hex"),
          ),
      ),
      { numRuns: RUNS },
    );
  });
});

// ---------- tree walks ----------

/** A few pages whose dirs point at any pages, the same page twice, or themselves. */
const pageGraph = fc.record({
  pages: fc.array(
    fc.array(
      fc.record({
        name: fc.constantFrom("a", "b", "c", "d"),
        dir: fc.option(fc.array(fc.nat({ max: 3 }), { minLength: 0, maxLength: 2 }), {
          nil: undefined,
        }),
      }),
      { maxLength: 3 },
    ),
    { minLength: 1, maxLength: 4 },
  ),
  root: fc.array(fc.nat({ max: 3 }), { minLength: 1, maxLength: 2 }),
  sorted: fc.boolean(),
});

describe("core and the independent reader agree on walking trees", () => {
  it("with shared, repeated, sibling and cyclic pages, and names across pages", async () => {
    await fc.assert(
      fc.asyncProperty(pageGraph, async (g) => {
        const id = (i: number) => Buffer.alloc(32, (i % g.pages.length) + 1);
        const payloads = g.pages.map((entries) => {
          const es = entries.map((e) => ({
            name: e.name,
            kind: e.dir ? "dir" : "file",
            id: Buffer.alloc(16),
            mode: 0,
            mtime: [0, 0],
            ...(e.dir ? { tree: e.dir.map(id) } : { size: 0, chunks: [] }),
          }));
          if (g.sorted) es.sort((x, y) => x.name.localeCompare(y.name));
          return core.cborEncode({ v: 1, entries: es } as never);
        });
        const load = (pid: Uint8Array) => payloads[pid[0]! - 1]!;
        let budget = 5000;
        const walkCore = async (ids: Uint8Array[], anc?: ReadonlySet<string>): Promise<void> => {
          if (--budget < 0) throw new Error("budget");
          const d = await core.readDirectory(ids, load, anc);
          for (const [i, e] of d.entries.entries())
            if (e.kind === "dir") await walkCore(e.tree!, d.ancestorsFor(i));
        };
        const walkReader = async (ids: Uint8Array[], anc?: ReadonlySet<string>): Promise<void> => {
          if (--budget < 0) throw new Error("budget");
          for (const e of await reader.readDir(ids, load, anc))
            if (e.kind === "dir") await walkReader(e.tree!, e.ancestors);
        };
        const root = g.root.map(id);
        const left = await outcomeAsync(() => walkCore(root));
        budget = 5000;
        const right = await outcomeAsync(() => walkReader(root));
        same(left, right, JSON.stringify(g));
      }),
      { numRuns: Math.min(RUNS, 1000) },
    );
  });
});

// ---------- base64url and recovery words ----------

describe("core and the independent reader agree on encodings", () => {
  it("on base64url", () => {
    fc.assert(
      fc.property(
        fc.string({ unit: fc.constantFrom(..."AQgw_-=+/ \n".split("")), maxLength: 24 }),
        (s) =>
          same(
            outcome(() => core.fromB64u(s)),
            outcome(() => reader.fromB64u(s)),
            JSON.stringify(s),
          ),
      ),
      { numRuns: RUNS },
    );
  });

  it("on recovery words", () => {
    const words = inputs.recoveryWords.split(" ");
    const variant = fc.record({
      at: fc.nat({ max: 23 }),
      kind: fc.constantFrom(
        "prefix4",
        "prefix3",
        "upper",
        "swap",
        "drop",
        "add",
        "space",
        "junk",
        "nfd",
      ),
      other: fc.nat({ max: 23 }),
    });
    fc.assert(
      fc.property(fc.array(variant, { maxLength: 3 }), (vs) => {
        let w = [...words];
        let sep = " ";
        for (const v of vs) {
          const x = w[v.at % w.length] ?? "";
          if (v.kind === "prefix4") w[v.at % w.length] = x.slice(0, 4);
          else if (v.kind === "prefix3") w[v.at % w.length] = x.slice(0, 3);
          else if (v.kind === "upper") w[v.at % w.length] = x.toUpperCase();
          else if (v.kind === "swap") w[v.at % w.length] = words[v.other]!;
          else if (v.kind === "drop") w.splice(v.at % w.length, 1);
          else if (v.kind === "add") w.push(words[v.other]!);
          else if (v.kind === "space") sep = " \t\n ";
          else if (v.kind === "junk") w[v.at % w.length] = "zzzz";
          else w = w.map((s) => s.normalize("NFD"));
        }
        const input = w.join(sep);
        const left = outcome(() => core.wordsToRecoveryKey(input).bytes);
        const right = outcome(() => reader.wordsToRecoveryKey(input));
        same(left, right, input);
      }),
      { numRuns: RUNS },
    );
  });
});
