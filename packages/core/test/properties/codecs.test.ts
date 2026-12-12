/**
 * Properties of the M1 codecs (spec §8.2–§11.4): what the encoders write, the parsers accept and
 * re-encode byte for byte; arbitrary bytes, CBOR values and corruptions of valid bodies give only
 * typed errors. The fuzz targets carry the invariants, so the same checks run under Jazzer.
 */
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  cborEncode,
  encodeChunkList,
  encodeIndexFile,
  encodeLock,
  encodePackTrailer,
  encodeSnapshot,
  encodeTreePage,
  nameBytes,
  parseIndexFile,
  parsePackTrailer,
  parseSnapshot,
  parseTreePage,
  type ChunkLoc,
  type ChunkType,
  type TreeEntry,
} from "../../src/index.js";
import { chunkList, indexFile, lock, packTrailer, snapshot, treePage } from "../../fuzz/targets.js";

// ---- generators ----

const bytes = (n: number) =>
  fc.uint8Array({ minLength: n, maxLength: n }).map((b) => new Uint8Array(b));
const id32 = bytes(32);
const time = fc.nat({ max: 2 ** 45 });
const chunkType = fc.constantFrom<ChunkType>(0x10, 0x11, 0x12);
const extraKey = fc
  .string({ minLength: 1, maxLength: 12 })
  .map((k) => `x-${k}`)
  .filter((k) => Buffer.byteLength(k) < 24);
const extras = fc.dictionary(extraKey, fc.oneof(fc.nat(), fc.string(), fc.boolean()), {
  maxKeys: 2,
  noNullPrototype: true,
});
const pathValue = fc.oneof(
  fc.string(),
  fc.uint8Array({ maxLength: 20 }).map((b) => new Uint8Array(b)),
);

/** Records that tile a pack: lengths of at least 41 bytes, laid end to end from 0. */
const tiled = fc
  .array(fc.tuple(id32, chunkType, fc.integer({ min: 41, max: 1 << 26 })), {
    minLength: 1,
    maxLength: 20,
  })
  .map((rs) => {
    let at = 0;
    const chunks: ChunkLoc[] = rs.map(([id, type, length]) => {
      const c = { id, type, offset: at, length };
      at += length;
      return c;
    });
    return { chunks, recordsEnd: at };
  });

/** Chunk-locs in increasing offset order with gaps, as an index file holds them. */
const indexed = fc
  .array(fc.tuple(id32, chunkType, fc.nat({ max: 5000 }), fc.integer({ min: 41, max: 1 << 24 })), {
    minLength: 1,
    maxLength: 10,
  })
  .map((rs) => {
    let at = 0;
    return rs.map(([id, type, gap, length]) => {
      const c: ChunkLoc = { id, type, offset: at + gap, length };
      at += gap + length;
      return c;
    });
  });

const validName = fc
  .oneof(fc.string({ minLength: 1, maxLength: 12 }), fc.uint8Array({ minLength: 1, maxLength: 12 }))
  .map((n) => (typeof n === "string" ? n : new Uint8Array(n)))
  .filter((n) => {
    const b = nameBytes(n);
    return !b.includes(0) && !b.includes(0x2f) && !["2e", "2e2e"].includes(b.toString("hex"));
  });

const entryBody = fc.oneof(
  fc.record({
    kind: fc.constant("file" as const),
    size: fc.maxSafeNat(),
    chunks: fc.array(id32, { maxLength: 4 }),
  }),
  fc.record({
    kind: fc.constant("file" as const),
    size: fc.maxSafeNat(),
    chunkLists: fc.array(id32, { minLength: 1, maxLength: 3 }),
  }),
  fc.record({
    kind: fc.constant("dir" as const),
    tree: fc.array(id32, { minLength: 1, maxLength: 3 }),
  }),
  fc.record({ kind: fc.constant("symlink" as const), target: pathValue }),
);

const treeEntries = fc
  .uniqueArray(validName, {
    maxLength: 12,
    selector: (n) => nameBytes(n).toString("hex"),
  })
  .chain((names) =>
    fc.tuple(
      ...names
        .slice()
        .sort((a, b) => Buffer.compare(nameBytes(a), nameBytes(b)))
        .map((name) =>
          fc
            .tuple(
              entryBody,
              bytes(16),
              fc.integer({ min: 0, max: 0o7777 }),
              fc.maxSafeInteger(),
              fc.integer({ min: 0, max: 999_999_999 }),
              extras,
            )
            .map(
              ([body, id, mode, s, ns, x]) =>
                ({ ...x, name, id, mode, mtime: [s, ns], ...body }) as TreeEntry,
            ),
        ),
    ),
  );

const snapshotValue = fc
  .tuple(
    fc.record(
      {
        time,
        device: bytes(16),
        roots: fc.array(
          fc.record(
            { path: pathValue, tree: fc.array(id32, { minLength: 1, maxLength: 3 }) },
            { noNullPrototype: true },
          ),
          { minLength: 1, maxLength: 3 },
        ),
        parent: id32,
        tags: fc.array(fc.string(), { maxLength: 3 }),
        stats: fc.record(
          { files: fc.maxSafeNat(), bytes: fc.maxSafeNat(), newBytes: fc.maxSafeNat() },
          { noNullPrototype: true },
        ),
      },
      { requiredKeys: ["time", "device", "roots"], noNullPrototype: true },
    ),
    extras,
  )
  .map(([s, x]) => ({ ...x, ...s }));

const lockValue = fc.record({
  device: bytes(16),
  kind: fc.constantFrom("shared" as const, "exclusive" as const),
  purpose: fc.constantFrom("backup", "prune", "repack", "check", "later"),
  time,
  expires: time,
});

/** The packTrailer target's input: trailerLen and pack length that place records at recordsEnd. */
function trailerInput(payload: Uint8Array, recordsEnd: number): Buffer {
  const head = Buffer.alloc(8);
  head.writeUInt32BE(200, 0);
  head.writeUInt32BE(recordsEnd + 204, 4);
  return Buffer.concat([head, payload]);
}

/** One byte of `b` replaced, or one byte removed or inserted. */
const corrupt = (b: Buffer) =>
  fc
    .tuple(fc.nat({ max: Math.max(0, b.length - 1) }), fc.integer({ min: 0, max: 255 }), fc.nat(2))
    .map(([i, v, how]) => {
      if (how === 0) {
        const c = Buffer.from(b);
        c[i] = v;
        return c;
      }
      if (how === 1) return Buffer.concat([b.subarray(0, i), b.subarray(i + 1)]);
      return Buffer.concat([b.subarray(0, i), Buffer.from([v]), b.subarray(i)]);
    });

// ---- properties ----

describe("codec round trips", () => {
  it("pack trailer", () => {
    fc.assert(
      fc.property(tiled, extras, ({ chunks, recordsEnd }, x) => {
        const enc = encodePackTrailer({ ...x, chunks }, recordsEnd);
        expect(parsePackTrailer(enc, recordsEnd).chunks).toEqual(chunks);
        expect(packTrailer(trailerInput(enc, recordsEnd))).toBe(true);
      }),
    );
  });

  it("index file", () => {
    fc.assert(
      fc.property(
        fc.array(fc.record({ pack: id32, chunks: indexed }), { maxLength: 4 }),
        fc.option(fc.array(id32, { maxLength: 3 }), { nil: undefined }),
        (packs, supersedes) => {
          const enc = encodeIndexFile({ packs, ...(supersedes && { supersedes }) });
          expect(parseIndexFile(enc).packs.map((p) => p.chunks)).toEqual(
            packs.map((p) => p.chunks),
          );
          expect(indexFile(enc)).toBe(true);
        },
      ),
    );
  });

  it("tree page", () => {
    fc.assert(
      fc.property(treeEntries, (entries) => {
        const enc = encodeTreePage({ entries });
        expect(parseTreePage(enc).entries).toHaveLength(entries.length);
        expect(treePage(enc)).toBe(true);
      }),
    );
  });

  it("chunk list", () => {
    fc.assert(
      fc.property(fc.array(id32, { minLength: 1, maxLength: 50 }), (chunks) => {
        expect(chunkList(encodeChunkList({ chunks }))).toBe(true);
      }),
    );
  });

  it("snapshot", () => {
    fc.assert(
      fc.property(snapshotValue, (s) => {
        const enc = encodeSnapshot(s);
        expect(parseSnapshot(enc).roots).toHaveLength(s.roots.length);
        expect(snapshot(enc)).toBe(true);
      }),
    );
  });

  it("lock", () => {
    fc.assert(
      fc.property(lockValue, (l) => {
        expect(lock(encodeLock(l))).toBe(true);
      }),
    );
  });
});

describe("codecs on hostile input give typed errors only", () => {
  const targets = { packTrailer, indexFile, treePage, chunkList, snapshot, lock };

  it("arbitrary bytes", () => {
    for (const t of Object.values(targets))
      fc.assert(fc.property(fc.uint8Array({ maxLength: 512 }), (b) => void t(Buffer.from(b))));
  });

  it("arbitrary CBOR maps carrying v: 1", () => {
    const value = fc.letrec((tie) => ({
      v: fc.oneof(
        { depthSize: "small" },
        fc.maxSafeInteger(),
        fc.string({ maxLength: 8 }),
        fc.constantFrom("file", "dir", "symlink", "shared", "exclusive", ".", ".."),
        fc.uint8Array({ maxLength: 40 }).map((b) => new Uint8Array(b)),
        id32,
        fc.boolean(),
        fc.constant(null),
        fc.array(tie("v"), { maxLength: 4 }),
        fc.dictionary(
          fc.constantFrom(
            "name",
            "kind",
            "id",
            "mode",
            "mtime",
            "size",
            "chunks",
            "tree",
            "pack",
            "path",
          ),
          tie("v"),
          { maxKeys: 4, noNullPrototype: true },
        ),
      ),
    })).v;
    const keys = [
      "chunks",
      "packs",
      "entries",
      "supersedes",
      "roots",
      "time",
      "device",
      "kind",
      "purpose",
      "expires",
      "parent",
      "tags",
      "stats",
      "chunkLists",
      "target",
    ];
    const body = fc
      .dictionary(fc.constantFrom(...keys), value, { maxKeys: 6, noNullPrototype: true })
      .map((m) => cborEncode({ ...m, v: 1 }));
    for (const t of Object.values(targets)) fc.assert(fc.property(body, (b) => void t(b)));
  });

  it("corruptions of valid bodies", () => {
    const valid = fc.oneof(
      tiled.map(({ chunks, recordsEnd }) => ({
        t: "packTrailer" as const,
        b: trailerInput(encodePackTrailer({ chunks }, recordsEnd), recordsEnd),
      })),
      fc.array(fc.record({ pack: id32, chunks: indexed }), { maxLength: 2 }).map((packs) => ({
        t: "indexFile" as const,
        b: encodeIndexFile({ packs }),
      })),
      treeEntries.map((entries) => ({ t: "treePage" as const, b: encodeTreePage({ entries }) })),
      snapshotValue.map((s) => ({ t: "snapshot" as const, b: encodeSnapshot(s) })),
      lockValue.map((l) => ({ t: "lock" as const, b: encodeLock(l) })),
    );
    fc.assert(
      fc.property(
        valid.chain(({ t, b }) => corrupt(b).map((c) => ({ t, c }))),
        ({ t, c }) => void targets[t](c),
      ),
    );
  });
});
