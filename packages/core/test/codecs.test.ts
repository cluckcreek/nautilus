/**
 * The M1 codecs: pack trailer (spec §8.2), index file (§8.3), tree page (§9), chunk list (§9.1),
 * snapshot (§10) and lock (§11.4). The vectors in pack.json and trees.json come from the
 * independent generator; the cases below cover the reader rules they don't.
 */
import { describe, expect, it } from "vitest";
import {
  cborEncode,
  chunkBindingName,
  deriveSubkeys,
  encodeChunkList,
  encodeIndexFile,
  encodeLock,
  encodePackTrailer,
  encodeSnapshot,
  encodeTreePage,
  EnvelopeType,
  fileChunkIds,
  liveIndexNames,
  openEnvelope,
  openRecord,
  packTrailerSpan,
  parseChunkList,
  parseIndexFile,
  parseLock,
  parsePackTrailer,
  parseSnapshot,
  parseTreePage,
  readDirectory,
  splitPack,
  toHex,
  type ChunkLoc,
  type IndexFile,
  type LoadTreeChunk,
  type TreeEntry,
} from "../src/index.js";
import { errorName, hex, keyFromHex, vector } from "./helpers.js";

const prim = vector("primitives.json");
const keys = deriveSubkeys(keyFromHex(prim.subkeys.vk));
const id32 = (b: number) => new Uint8Array(32).fill(b);
const loc = (b: number, offset: number, length = 1024, type = 0x10): ChunkLoc =>
  ({ id: id32(b), type, offset, length }) as ChunkLoc;

/** Encodes a body as given, bypassing the encoders' checks, to build what readers must reject. */
const raw = (body: Record<string, unknown>) => cborEncode({ v: 1, ...body });
const locCbor = (l: ChunkLoc) => [l.id, l.type, l.offset, l.length];

// ---------- vectors ----------

/** Reads a whole tree as the vectors describe it: total entries, and chunks per top-level file. */
async function readVectorTree(c: {
  root: string[];
  pages: Record<string, string>;
  chunkLists: Record<string, string>;
}): Promise<{ entries: number; chunks: number[] }> {
  const load: LoadTreeChunk = (id, type) => {
    const p = (type === EnvelopeType.TreePage ? c.pages : c.chunkLists)[hex(id)];
    if (p === undefined) throw new Error("the vector has no such page");
    return Buffer.from(p, "hex");
  };
  const walk = async (ids: Uint8Array[], above?: ReadonlySet<string>): Promise<number> => {
    const dir = await readDirectory(ids, load, above);
    let n = 0;
    for (const [i, e] of dir.entries.entries()) {
      n++;
      if (e.kind === "dir") n += await walk(e.tree!, dir.ancestorsFor(i));
      if (e.kind === "file") await fileChunkIds(e, load);
    }
    return n;
  };
  const rootIds = c.root.map((h) => Buffer.from(h, "hex"));
  const top = await readDirectory(rootIds, load);
  const chunks: number[] = [];
  for (const e of top.entries)
    if (e.kind === "file") chunks.push((await fileChunkIds(e, load)).length);
  return { entries: await walk(rootIds), chunks };
}

describe("trees.json", () => {
  const tr = vector("trees.json");
  for (const c of tr.accepted)
    it(`accepts ${c.label}`, async () => {
      const t = await readVectorTree(c);
      expect(t.entries).toBe(c.entries);
      if (c.chunks) expect(t.chunks).toEqual(c.chunks);
    });
  for (const c of tr.rejected)
    it(`rejects ${c.label}`, async () => {
      expect(await errorName(() => readVectorTree(c))).toBe(c.error);
    });
});

describe("pack.json", () => {
  const pk = vector("pack.json");
  const vaultId = Buffer.from(pk.vaultId, "hex");

  /** Reads the trailer and opens every record, as the vector's malformed cases describe. */
  function readPack(bytes: Buffer) {
    const { trailer, recordsEnd } = splitPack(bytes);
    const payload = openEnvelope(trailer, {
      expectedType: EnvelopeType.PackTrailer,
      key: keys.meta,
      vaultId,
      name: pk.pack.key,
    });
    const t = parsePackTrailer(payload, recordsEnd);
    for (const c of t.chunks)
      openRecord(bytes.subarray(c.offset, c.offset + c.length), {
        expectedType: c.type,
        key: c.type === EnvelopeType.DataChunk ? keys.data : keys.meta,
        vaultId,
        name: chunkBindingName(c.id),
        chunkIdKey: keys.chunkId,
      });
    return { t, payload, recordsEnd };
  }

  it("reads the trailer, which re-encodes byte for byte", () => {
    const { t, payload, recordsEnd } = readPack(Buffer.from(pk.pack.bytes, "hex"));
    expect(t.chunks.map((c) => hex(c.id))).toEqual([
      pk.pack.chunkIds.hello,
      pk.pack.chunkIds.big,
      pk.pack.chunkIds.tree,
    ]);
    expect(encodePackTrailer(t, recordsEnd).equals(payload)).toBe(true);
  });

  for (const c of pk.malformed)
    it(`rejects ${c.label}`, async () => {
      expect(await errorName(() => readPack(Buffer.from(c.bytes, "hex")))).toBe(c.error);
    });

  it("parses the index, which matches the trailer", () => {
    const payload = Buffer.from(pk.index.payload, "hex");
    const idx = parseIndexFile(payload);
    expect(`packs/${hex(idx.packs[0]!.pack).slice(0, 2)}/${hex(idx.packs[0]!.pack)}`).toBe(
      pk.pack.key,
    );
    const { t } = readPack(Buffer.from(pk.pack.bytes, "hex"));
    expect(idx.packs[0]!.chunks).toEqual(t.chunks);
    expect(encodeIndexFile(idx).equals(payload)).toBe(true);
  });

  for (const c of pk.malformedIndexes)
    it(`rejects an index file with ${c.label}`, async () => {
      expect(await errorName(() => parseIndexFile(Buffer.from(c.payload, "hex")))).toBe(c.error);
    });

  for (const c of pk.malformedSnapshots)
    it(`rejects a snapshot with ${c.label}`, async () => {
      expect(await errorName(() => parseSnapshot(Buffer.from(c.payload, "hex")))).toBe(c.error);
    });

  it("parses the snapshot and its tree page", () => {
    const payload = Buffer.from(pk.snapshot.payload, "hex");
    const s = parseSnapshot(payload);
    expect(s.roots[0]!.path).toBe("/home/user/Documents");
    expect(hex(s.roots[0]!.tree[0]!)).toBe(pk.pack.chunkIds.tree);
    expect(encodeSnapshot(s).equals(payload)).toBe(true);
    const tree = Buffer.from(pk.treePayload, "hex");
    expect(encodeTreePage(parseTreePage(tree)).equals(tree)).toBe(true);
  });
});

// ---------- pack trailer ----------

describe("pack trailer", () => {
  const three = [loc(1, 0), loc(2, 1024, 2048, 0x11), loc(3, 3072, 1024, 0x12)];

  it("round-trips and keeps unknown keys", () => {
    const enc = encodePackTrailer({ chunks: three, later: "x" }, 4096);
    const t = parsePackTrailer(enc, 4096);
    expect(t.chunks).toEqual(three);
    expect(t.later).toBe("x");
  });

  it.each([
    ["no records", { chunks: [] }, 0, "FormatError"],
    ["a gap at the start", { chunks: [locCbor(loc(1, 1))] }, 1025, "FormatError"],
    [
      "a gap between records",
      { chunks: [locCbor(loc(1, 0)), locCbor(loc(2, 1025))] },
      2049,
      "FormatError",
    ],
    [
      "overlapping records",
      { chunks: [locCbor(loc(1, 0)), locCbor(loc(2, 1000))] },
      2024,
      "FormatError",
    ],
    ["bytes before the trailer", { chunks: [locCbor(loc(1, 0))] }, 1025, "FormatError"],
    ["a record into the trailer", { chunks: [locCbor(loc(1, 0))] }, 1000, "FormatError"],
    ["a record too short", { chunks: [[id32(1), 0x10, 0, 40]] }, 40, "FormatError"],
    ["a 31-byte ID", { chunks: [[Buffer.alloc(31), 0x10, 0, 1024]] }, 1024, "FormatError"],
    ["a chunk-loc of 5", { chunks: [[id32(1), 0x10, 0, 1024, 0]] }, 1024, "FormatError"],
    ["a negative offset", { chunks: [[id32(1), 0x10, -1, 1024]] }, 1023, "FormatError"],
    ["a non-chunk type", { chunks: [[id32(1), 0x40, 0, 1024]] }, 1024, "FormatError"],
    ["an unknown type", { chunks: [[id32(1), 0x13, 0, 1024]] }, 1024, "UnsupportedError"],
    ["chunks not an array", { chunks: {} }, 1024, "FormatError"],
  ])("rejects %s", async (_, body, recordsEnd, err) => {
    expect(await errorName(() => parsePackTrailer(raw(body), recordsEnd))).toBe(err);
  });

  it("rejects version 2 as unsupported", async () => {
    const b = cborEncode({ v: 2, chunks: [locCbor(loc(1, 0))] });
    expect(await errorName(() => parsePackTrailer(b, 1024))).toBe("UnsupportedError");
  });

  it("encoder refuses what readers would reject", async () => {
    expect(await errorName(() => encodePackTrailer({ chunks: [] }, 0))).toBe("FormatError");
    expect(await errorName(() => encodePackTrailer({ chunks: [loc(1, 0)] }, 2048))).toBe(
      "FormatError",
    );
  });

  it("finds the trailer from trailerLen", async () => {
    const len = (n: number) => Buffer.from([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
    expect(packTrailerSpan(5000, len(500))).toEqual({ recordsEnd: 4496, trailerEnd: 4996 });
    // Too small to be an envelope, larger than the pack, or leaving no room for a record.
    for (const [size, n] of [
      [5000, 0],
      [5000, 42],
      [5000, 4997],
      [5000, 4996 - 40],
      [2 ** 30 + 1, 500],
    ])
      expect(await errorName(() => packTrailerSpan(size!, len(n!)))).toBe("FormatError");
    expect(await errorName(() => splitPack(Buffer.alloc(3)))).toBe("FormatError");
  });
});

// ---------- index file ----------

describe("index file", () => {
  it("round-trips, allows gaps between chunks, and keeps unknown keys", () => {
    const f = {
      packs: [{ pack: id32(9), chunks: [loc(1, 0), loc(2, 5000)], note: 1 }],
      supersedes: [id32(7)],
      later: true,
    };
    const enc = encodeIndexFile(f);
    const idx = parseIndexFile(enc);
    expect(idx.packs[0]!.chunks).toEqual(f.packs[0]!.chunks);
    expect(idx.packs[0]!.note).toBe(1);
    expect(idx.later).toBe(true);
    expect(encodeIndexFile(idx).equals(enc)).toBe(true);
    expect(parseIndexFile(encodeIndexFile({ packs: [] })).packs).toEqual([]);
  });

  it.each([
    [
      "chunks out of order",
      { packs: [{ pack: id32(1), chunks: [locCbor(loc(1, 2048)), locCbor(loc(2, 0))] }] },
    ],
    [
      "overlapping chunks",
      { packs: [{ pack: id32(1), chunks: [locCbor(loc(1, 0)), locCbor(loc(2, 1000))] }] },
    ],
    [
      "the same chunk twice",
      { packs: [{ pack: id32(1), chunks: [locCbor(loc(1, 0)), locCbor(loc(1, 0))] }] },
    ],
    ["a pack with no chunks", { packs: [{ pack: id32(1), chunks: [] }] }],
    ["a 31-byte pack name", { packs: [{ pack: Buffer.alloc(31), chunks: [locCbor(loc(1, 0))] }] }],
    ["a pack that isn't a map", { packs: [[id32(1)]] }],
    ["no packs", {}],
    ["a 31-byte superseded name", { packs: [], supersedes: [Buffer.alloc(31)] }],
    ["supersedes not an array", { packs: [], supersedes: id32(1) }],
  ])("rejects %s", async (_, body) => {
    expect(await errorName(() => parseIndexFile(raw(body)))).toBe("FormatError");
  });

  it("counts every file but those another present file supersedes", () => {
    const f = (...sup: number[]): IndexFile => ({
      v: 1,
      packs: [],
      supersedes: sup.map(id32),
    });
    const files = new Map<string, IndexFile>([
      [toHex(id32(1)), f()],
      [toHex(id32(2)), f()],
      [toHex(id32(3)), f(1, 2, 9)], // compacts 1 and 2; 9 is already gone
      [toHex(id32(4)), f(4)], // naming itself hides nothing
    ]);
    expect([...liveIndexNames(files)].sort()).toEqual([toHex(id32(3)), toHex(id32(4))]);
    files.delete(toHex(id32(3)));
    expect(liveIndexNames(files).size).toBe(3);
  });
});

// ---------- trees ----------

/** A file entry by default; a field set to undefined in `more` is left out. */
function entry(name: string | Uint8Array, more: Record<string, unknown> = {}): TreeEntry {
  const e: Record<string, unknown> = {
    name,
    kind: "file",
    id: Buffer.alloc(16, 1),
    mode: 0o644,
    mtime: [1, 2],
    size: 0,
    chunks: [],
    ...more,
  };
  for (const k of Object.keys(e)) if (e[k] === undefined) delete e[k];
  return e as TreeEntry;
}

describe("tree page", () => {
  it("round-trips every kind, keeping unknown keys", () => {
    const page = {
      entries: [
        entry("a", { later: [1] }),
        { ...entry("b", { kind: "dir", tree: [id32(1)] }), size: undefined, chunks: undefined },
        {
          name: "l",
          kind: "symlink",
          id: Buffer.alloc(16),
          mode: 0,
          mtime: [-5, 0],
          target: Buffer.from([0xff]),
        },
        entry(Buffer.from([0xc3]), { chunks: undefined, chunkLists: [id32(2)], size: 2 ** 40 }),
      ] as TreeEntry[],
    };
    for (const e of page.entries)
      for (const k of Object.keys(e)) if (e[k] === undefined) delete e[k];
    const enc = encodeTreePage(page);
    const p = parseTreePage(enc);
    expect(p.entries).toHaveLength(4);
    expect(p.entries[0]!.later).toEqual([1]);
    expect(encodeTreePage(p).equals(enc)).toBe(true);
  });

  it.each([
    [
      "a dir with chunks of the wrong size",
      entry("a", { kind: "dir", tree: [id32(1)], chunks: [Buffer.alloc(3)] }),
    ],
    [
      "a symlink whose size is text",
      { ...entry("a", { kind: "symlink", target: "x" }), size: "1" },
    ],
    [
      "a dir whose target is a number",
      entry("a", { kind: "dir", tree: [id32(1)], target: 1 as never }),
    ],
    ["mtime seconds that aren't an integer", entry("a", { mtime: ["1", 0] as never })],
    ["a name with a slash in bytes", entry(Buffer.from("a/b"))],
  ])("rejects %s", async (_, e) => {
    expect(await errorName(() => parseTreePage(raw({ entries: [e] })))).toBe("FormatError");
  });

  it("encoder refuses unsorted names", async () => {
    expect(await errorName(() => encodeTreePage({ entries: [entry("b"), entry("a")] }))).toBe(
      "FormatError",
    );
  });

  it("detects a cycle through a subfolder, but allows shared pages", async () => {
    const shared = encodeTreePage({ entries: [entry("f")] });
    const pages = new Map<string, Buffer>([[hex(id32(2)), shared]]);
    pages.set(
      hex(id32(1)),
      encodeTreePage({
        entries: [
          entry("x", { kind: "dir", tree: [id32(2)], size: undefined, chunks: undefined }),
          entry("y", { kind: "dir", tree: [id32(2)], size: undefined, chunks: undefined }),
        ].map((e) => {
          delete e.size;
          delete e.chunks;
          return e;
        }),
      }),
    );
    const load: LoadTreeChunk = (id) => pages.get(hex(id))!;
    const top = await readDirectory([id32(1)], load);
    for (const [i, e] of top.entries.entries())
      await readDirectory(e.tree!, load, top.ancestorsFor(i));
    expect(await errorName(() => readDirectory([id32(1)], load, top.ancestorsFor(0)))).toBe(
      "FormatError",
    );
    expect(await errorName(() => readDirectory([], load))).toBe("FormatError");
  });
});

describe("tree page, writer rules and ancestors", () => {
  it("a subfolder may share a page of its parent that doesn't hold its entry", async () => {
    // Folder X has pages [P1, P2]; its subfolder Y, listed on P1, is P2. P2 isn't Y's ancestor.
    const p2 = encodeTreePage({ entries: [entry("z")] });
    const p1 = encodeTreePage({
      entries: [entry("a", { kind: "dir", tree: [id32(2)], size: undefined, chunks: undefined })],
    });
    const pages = new Map([
      [hex(id32(1)), p1],
      [hex(id32(2)), p2],
    ]);
    const load: LoadTreeChunk = (id) => pages.get(hex(id))!;
    const x = await readDirectory([id32(1), id32(2)], load);
    const y = await readDirectory(x.entries[0]!.tree!, load, x.ancestorsFor(0));
    expect(y.entries.map((e) => e.name)).toEqual(["z"]);
    // But the page holding Y's entry is its ancestor.
    expect(await errorName(() => readDirectory([id32(1)], load, x.ancestorsFor(0)))).toBe(
      "FormatError",
    );
  });

  it("encoders leave out fields set to undefined", () => {
    const e = { ...entry("a"), chunkLists: undefined, target: undefined };
    expect(
      parseTreePage(encodeTreePage({ entries: [e as unknown as TreeEntry] })).entries[0],
    ).not.toHaveProperty("chunkLists");
    const s = encodeSnapshot({
      time: 1,
      device: Buffer.alloc(16),
      roots: [{ path: "/", tree: [id32(1)], later: undefined }],
      parent: undefined,
    });
    expect(parseSnapshot(s)).not.toHaveProperty("parent");
  });

  it("a writer must use chunk lists past 4096 chunks; a reader accepts either", async () => {
    const big = entry("a", { chunks: Array.from({ length: 4097 }, () => id32(1)) });
    expect(await errorName(() => encodeTreePage({ entries: [big] }))).toBe("FormatError");
    expect(parseTreePage(raw({ entries: [big] })).entries[0]!.chunks).toHaveLength(4097);
  });
});

describe("chunk list", () => {
  it("round-trips and reads through a file entry", async () => {
    const enc = encodeChunkList({ chunks: [id32(1), id32(2)] });
    expect(parseChunkList(enc).chunks).toHaveLength(2);
    const e = entry("a", { chunkLists: [id32(9), id32(9)] });
    delete e.chunks;
    const ids = await fileChunkIds(e, () => enc);
    expect(ids.map(hex)).toEqual([id32(1), id32(2), id32(1), id32(2)].map(hex));
  });

  it.each([
    ["empty", { chunks: [] }],
    ["missing chunks", {}],
    ["a 33-byte ID", { chunks: [Buffer.alloc(33)] }],
  ])("rejects %s", async (_, body) => {
    expect(await errorName(() => parseChunkList(raw(body)))).toBe("FormatError");
  });
});

// ---------- snapshot ----------

describe("snapshot", () => {
  const minimal = { time: 1, device: Buffer.alloc(16), roots: [{ path: "/", tree: [id32(1)] }] };

  it("round-trips with and without optional fields", () => {
    for (const s of [
      minimal,
      { ...minimal, parent: id32(2), tags: ["a"], stats: { files: 1, bytes: 2, newBytes: 0 } },
    ]) {
      const enc = encodeSnapshot(s);
      expect(encodeSnapshot(parseSnapshot(enc)).equals(enc)).toBe(true);
    }
  });

  it.each([
    ["no roots", { ...minimal, roots: [] }],
    ["a root without pages", { ...minimal, roots: [{ path: "/", tree: [] }] }],
    ["a root path that is a number", { ...minimal, roots: [{ path: 1, tree: [id32(1)] }] }],
    ["a 15-byte device", { ...minimal, device: Buffer.alloc(15) }],
    ["a negative time", { ...minimal, time: -1 }],
    ["a 31-byte parent", { ...minimal, parent: Buffer.alloc(31) }],
    ["a tag that is bytes", { ...minimal, tags: [Buffer.alloc(1)] }],
    ["stats without newBytes", { ...minimal, stats: { files: 1, bytes: 1 } }],
  ])("rejects %s", async (_, body) => {
    expect(await errorName(() => parseSnapshot(raw(body)))).toBe("FormatError");
  });
});

// ---------- lock ----------

describe("lock", () => {
  const l = {
    device: Buffer.alloc(16, 1),
    kind: "shared" as const,
    purpose: "backup",
    time: 10,
    expires: 1_800_010,
  };

  it("round-trips", () => {
    const enc = encodeLock(l);
    expect(parseLock(enc).kind).toBe("shared");
    expect(encodeLock(parseLock(enc)).equals(enc)).toBe(true);
  });

  it.each([
    ["an unknown kind", { ...l, kind: "read" }],
    ["no purpose", { ...l, purpose: undefined }],
    ["a 17-byte device", { ...l, device: Buffer.alloc(17) }],
    ["expires as text", { ...l, expires: "soon" }],
  ])("rejects %s", async (_, body) => {
    const b = Object.fromEntries(Object.entries(body).filter(([, v]) => v !== undefined));
    expect(await errorName(() => parseLock(raw(b)))).toBe("FormatError");
  });
});
