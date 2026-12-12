/**
 * Differential test: @nautilus/core's parsers and the independent reader must agree on what they
 * accept and reject. Inputs start valid (built from the spec's CDDL) and are then damaged, both as
 * values (a field replaced, removed or added) and as bytes (flipped, cut or extended), so most of
 * them land near the edge of what the spec allows.
 */
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import * as core from "@nautilus/core";
import * as reader from "../src/reader/index.js";

const RUNS = Number(process.env.DIFF_RUNS ?? 1500);

type Outcome = { ok: true } | { ok: false; error: string };
function outcome(fn: () => unknown): Outcome {
  try {
    fn();
    return { ok: true };
  } catch (e) {
    const name = (e as Error).name;
    // Anything but the spec's error classes is a crash in that parser.
    if (!["FormatError", "UnsupportedError"].includes(name))
      throw new Error(`parser threw ${name}: ${(e as Error).message}`);
    return { ok: false, error: name };
  }
}

/** Both sides on the same bytes: same verdict, and the same error class when both refuse. */
function agree(bytes: Uint8Array, a: (b: Uint8Array) => unknown, b: (b: Uint8Array) => unknown) {
  const left = outcome(() => a(bytes));
  const right = outcome(() => b(bytes));
  expect(
    right,
    `core: ${JSON.stringify(left)} input: ${Buffer.from(bytes).toString("hex")}`,
  ).toEqual(left);
}

// ---------- valid values ----------

const bytes = (n: number) => fc.uint8Array({ minLength: n, maxLength: n });
const id32 = bytes(32);
const chunkType = fc.constantFrom(0x10, 0x11, 0x12);
const recordLen = fc.integer({ min: 41, max: 5000 });

/** chunk-locs that tile [0, end) (spec §8.2). */
const tiledLocs = fc
  .array(fc.tuple(id32, chunkType, recordLen), { minLength: 1, maxLength: 6 })
  .map((xs) => {
    let offset = 0;
    return xs.map(([id, type, length]) => {
      const loc = [id, type, offset, length];
      offset += length;
      return loc;
    });
  });
const endOf = (locs: unknown[][]) => {
  const last = locs[locs.length - 1]!;
  return (last[2] as number) + (last[3] as number);
};

const trailer = tiledLocs.map((chunks) => ({ v: 1, chunks }));
const index = fc.record(
  {
    v: fc.constant(1),
    packs: fc.array(fc.record({ pack: id32, chunks: tiledLocs }), { maxLength: 3 }),
    supersedes: fc.array(id32, { maxLength: 3 }),
  },
  { requiredKeys: ["v", "packs"], noNullPrototype: true },
);
const name = fc.oneof(
  fc
    .string({ minLength: 1, maxLength: 8 })
    .filter((s) => !s.includes("/") && !s.includes("\0") && s !== "." && s !== ".."),
  fc.uint8Array({ minLength: 1, maxLength: 6 }).filter((b) => !b.includes(0x2f) && !b.includes(0)),
);
const mtime = fc.tuple(
  fc.integer({ min: -2e9, max: 4e9 }),
  fc.integer({ min: 0, max: 999_999_999 }),
);
const common = { id: bytes(16), mode: fc.integer({ min: 0, max: 0o7777 }), mtime };
const entry = fc.oneof(
  fc.record({
    ...common,
    kind: fc.constant("file"),
    size: fc.nat(),
    chunks: fc.array(id32, { maxLength: 3 }),
  }),
  fc.record({
    ...common,
    kind: fc.constant("file"),
    size: fc.nat(),
    chunkLists: fc.array(id32, { minLength: 1, maxLength: 2 }),
  }),
  fc.record({
    ...common,
    kind: fc.constant("dir"),
    tree: fc.array(id32, { minLength: 1, maxLength: 2 }),
  }),
  fc.record({
    ...common,
    kind: fc.constant("symlink"),
    target: fc.oneof(fc.string(), fc.uint8Array({ maxLength: 4 })),
  }),
);
const nameKey = (n: string | Uint8Array) => Buffer.from(n as string);
const treePage = fc.array(fc.tuple(name, entry), { maxLength: 5 }).map((xs) => {
  const seen = new Set<string>();
  const entries = xs
    .filter(([n]) => !seen.has(nameKey(n).toString("hex")) && seen.add(nameKey(n).toString("hex")))
    .map(([n, e]) => ({ name: n, ...e }))
    .sort((a, b) => Buffer.compare(nameKey(a.name), nameKey(b.name)));
  return { v: 1, entries };
});
const chunkList = fc
  .array(id32, { minLength: 1, maxLength: 4 })
  .map((chunks) => ({ v: 1, chunks }));
const snapshot = fc.record(
  {
    v: fc.constant(1),
    time: fc.nat(),
    device: bytes(16),
    roots: fc.array(
      fc.record({
        path: fc.oneof(fc.string(), fc.uint8Array({ maxLength: 4 })),
        tree: fc.array(id32, { minLength: 1, maxLength: 2 }),
      }),
      { minLength: 1, maxLength: 2 },
    ),
    parent: id32,
    tags: fc.array(fc.string({ maxLength: 4 }), { maxLength: 2 }),
    stats: fc.record({ files: fc.nat(), bytes: fc.nat(), newBytes: fc.nat() }),
  },
  { requiredKeys: ["v", "time", "device", "roots"], noNullPrototype: true },
);

// ---------- damage ----------

/** Values a field might be replaced with: the edges of every CDDL type in play. */
const odd = fc.oneof(
  fc.constantFrom(
    0,
    1,
    -1,
    2,
    0x10,
    0x11,
    0x12,
    0x20,
    0x99,
    40,
    41,
    0o7777,
    0o10000,
    999_999_999,
    1_000_000_000,
    2 ** 53 - 1,
    "",
    ".",
    "..",
    "a/b",
    "a\0b",
    "file",
    "dir",
    "symlink",
    "other",
    true,
    false,
    null,
  ),
  fc.constantFrom(0, 1, 15, 16, 17, 31, 32, 33).map((n) => new Uint8Array(n)),
  fc.constantFrom([], [new Uint8Array(32)], [0, 0], [[]], {}, { v: 1 }),
);

type Op = { path: number[]; kind: "set" | "delete" | "add"; value: unknown; key: string };
const op: fc.Arbitrary<Op> = fc.record({
  path: fc.array(fc.nat(), { minLength: 1, maxLength: 5 }),
  kind: fc.constantFrom("set", "set", "delete", "add"),
  value: odd,
  key: fc.constantFrom(
    "v",
    "x",
    "chunks",
    "size",
    "tree",
    "target",
    "chunkLists",
    "supersedes",
    "parent",
    "tags",
    "stats",
    "name",
  ),
});

const isContainer = (x: unknown): x is Record<string, unknown> | unknown[] =>
  !!x && typeof x === "object" && !(x instanceof Uint8Array);

/** Applies one structural change somewhere inside `root`, chosen by `path`. */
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

/** Byte damage: flip, cut, or append. */
const byteOp = fc.record({
  at: fc.nat(),
  kind: fc.constantFrom("flip", "cut", "append"),
  bit: fc.integer({ min: 0, max: 7 }),
});
function damageBytes(b: Uint8Array, o: { at: number; kind: string; bit: number }): Uint8Array {
  if (b.length === 0) return b;
  const at = o.at % b.length;
  if (o.kind === "cut") return b.subarray(0, at);
  if (o.kind === "append") return Buffer.concat([b, Buffer.from([o.at & 0xff])]);
  const c = Buffer.from(b);
  c[at] = c[at]! ^ (1 << o.bit);
  return c;
}

// structuredClone gives fast-check's null-prototype records the plain prototype CBOR maps have.
const encode = (v: unknown) =>
  core.cborEncode(structuredClone(v) as Parameters<typeof core.cborEncode>[0]);

/**
 * Inputs for one kind: valid ones, ones with 1-3 structural changes, and ones with a byte damaged.
 */
function inputs<T>(valid: fc.Arbitrary<T>): fc.Arbitrary<{ value: T; bytes: Uint8Array }> {
  return fc.oneof(
    valid.map((v) => ({ value: v, bytes: encode(v) })),
    fc.tuple(valid, fc.array(op, { minLength: 1, maxLength: 3 })).map(([v, ops]) => {
      const m = ops.reduce<unknown>((x, o) => mutate(x, o), v);
      return { value: v, bytes: encode(m) };
    }),
    fc.tuple(valid, byteOp).map(([v, o]) => ({ value: v, bytes: damageBytes(encode(v), o) })),
    // Two faults in siblings: the same path but for its last step, so the parsers must agree on
    // which fault they report, not just that there is one.
    fc.tuple(valid, op, op, fc.integer({ min: 1, max: 3 })).map(([v, a, b, d]) => {
      const last = a.path.length - 1;
      const sibling = { ...b, path: [...a.path.slice(0, last), a.path[last]! + d] };
      return { value: v, bytes: encode(mutate(mutate(v, a), sibling)) };
    }),
  );
}

describe("core and the independent reader agree", () => {
  it("on CBOR", () => {
    fc.assert(
      fc.property(
        fc.oneof(
          fc.uint8Array({ maxLength: 40 }),
          inputs(snapshot).map((x) => x.bytes),
        ),
        (b) => agree(b, core.cborDecode, reader.cborDecode),
      ),
      { numRuns: RUNS },
    );
  });

  it("on pack trailers", () => {
    fc.assert(
      fc.property(inputs(trailer), fc.integer({ min: -2, max: 2 }), ({ value, bytes }, skew) => {
        // The trailer's own end, or one near it, as where the pack says the records stop.
        const end = Math.max(0, endOf(value.chunks) + (skew === 2 ? 41 : skew));
        agree(
          bytes,
          (b) => core.parsePackTrailer(b, end),
          (b) => reader.parseTrailer(b, end),
        );
      }),
      { numRuns: RUNS },
    );
  });

  it("on where a pack's trailer lies", () => {
    fc.assert(
      fc.property(
        fc.oneof(
          fc.nat({ max: 200 }),
          fc.constant(2 ** 30),
          fc.constant(2 ** 30 + 1),
          fc.nat({ max: 2 ** 31 }),
        ),
        bytes(4),
        fc.nat({ max: 200 }),
        (size, last4, small) => {
          // Half the time a trailerLen that nearly fits, so both sides do more than refuse.
          if (small % 2) Buffer.from(last4.buffer).writeUInt32BE(Math.max(0, size - small), 0);
          const l = outcome(() => core.packTrailerSpan(size, last4));
          const r = outcome(() => reader.trailerSpan(size, last4));
          expect(r, `size ${size} last4 ${Buffer.from(last4).toString("hex")}`).toEqual(l);
          if (l.ok)
            expect(reader.trailerSpan(size, last4)).toEqual(core.packTrailerSpan(size, last4));
        },
      ),
      { numRuns: RUNS },
    );
  });

  it("on index files", () => {
    fc.assert(
      fc.property(inputs(index), ({ bytes }) =>
        agree(bytes, core.parseIndexFile, reader.parseIndex),
      ),
      { numRuns: RUNS },
    );
  });

  it("on tree pages", () => {
    fc.assert(
      fc.property(inputs(treePage), ({ bytes }) =>
        agree(bytes, core.parseTreePage, reader.parseTreePage),
      ),
      { numRuns: RUNS },
    );
  });

  it("on chunk lists", () => {
    fc.assert(
      fc.property(inputs(chunkList), ({ bytes }) =>
        agree(bytes, core.parseChunkList, reader.parseChunkList),
      ),
      { numRuns: RUNS },
    );
  });

  it("on snapshots", () => {
    fc.assert(
      fc.property(inputs(snapshot), ({ bytes }) =>
        agree(bytes, core.parseSnapshot, reader.parseSnapshot),
      ),
      { numRuns: RUNS },
    );
  });

  it("on which of two faults wins: an unknown type before a short record", () => {
    // Found by review: the reader once reported the second loc's length before the third's type.
    const id = new Uint8Array(32);
    const t = encode({
      v: 1,
      chunks: [
        [id, 0x10, 0, 5],
        [id, 0x99, 5, 100],
      ],
    });
    agree(
      t,
      (b) => core.parsePackTrailer(b, 105),
      (b) => reader.parseTrailer(b, 105),
    );
    expect(outcome(() => reader.parseTrailer(t, 105))).toEqual({
      ok: false,
      error: "UnsupportedError",
    });
    const i = encode({
      v: 1,
      packs: [
        {
          pack: id,
          chunks: [
            [id, 0x10, 0, 5],
            [id, 0x99, 5, 100],
          ],
        },
      ],
    });
    agree(i, core.parseIndexFile, reader.parseIndex);
  });

  it("and the generators mostly produce what both accept, so the edges get exercised", () => {
    let accepted = 0;
    fc.assert(
      fc.property(inputs(treePage), ({ bytes }) => {
        if (outcome(() => reader.parseTreePage(bytes)).ok) accepted++;
      }),
      { numRuns: 300 },
    );
    expect(accepted).toBeGreaterThan(60);
    expect(accepted).toBeLessThan(290);
  });
});
