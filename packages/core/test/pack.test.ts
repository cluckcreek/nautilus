import { mkdtempSync, readdirSync, statSync } from "node:fs";
import { rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  chunkId,
  deriveSubkeys,
  EnvelopeType,
  forEachChunk,
  MAX_RECORD,
  MemoryStore,
  MIN_RECORD,
  PackWriter,
  PackWriterError,
  packKey,
  randomBytes,
  readChunks,
  readPackTrailer,
  readSpooledPack,
  readWholePack,
  SecretKey,
  TRAILER_PROBE_BYTES,
  uploadPack,
  type ChunkLoc,
  type ChunkType,
  type ObjectStore,
  type SpooledPack,
} from "../src/index.js";
import { errorName } from "./helpers.js";

const keys = deriveSubkeys(SecretKey.random());
const vaultId = randomBytes(16);
const spool = () => mkdtempSync(join(tmpdir(), "nautilus-spool-"));

interface Chunk {
  type: ChunkType;
  id: Buffer;
  payload: Buffer;
}
function chunk(payload: Buffer, type: ChunkType = EnvelopeType.DataChunk): Chunk {
  return { type, id: chunkId(keys.chunkId, type, payload), payload };
}

/** Writes chunks through a writer and uploads every pack it closes. */
async function writeAll(store: ObjectStore, chunks: Chunk[], targetBytes: number, dir = spool()) {
  const w = new PackWriter({ keys, vaultId, spoolDir: dir, targetBytes, maxBytes: 1 << 30 });
  const packs: SpooledPack[] = [];
  for (const c of chunks) packs.push(...(await w.add(c.type, c.payload, c.id)).closed);
  const last = await w.finish();
  if (last) packs.push(last);
  for (const p of packs) await uploadPack(store, p);
  return { packs, dir };
}

/** chunk-locs in a form that compares equal whether IDs are Buffers or Uint8Arrays. */
const plain = (locs: readonly ChunkLoc[]) =>
  locs.map((l) => ({ ...l, id: Buffer.from(l.id).toString("hex") }));

/** A store that counts ranged reads. */
function counting(inner: MemoryStore) {
  const s = Object.assign(Object.create(null) as object, {
    ranges: 0,
    get: inner.get.bind(inner),
    head: inner.head.bind(inner),
    list: inner.list.bind(inner),
    delete: inner.delete.bind(inner),
    putIfAbsent: inner.putIfAbsent.bind(inner),
    putIfMatch: inner.putIfMatch.bind(inner),
    getRange: ((k, r) => {
      s.ranges++;
      return inner.getRange(k, r);
    }) as ObjectStore["getRange"],
  });
  return s as ObjectStore & { ranges: number };
}

describe("packs", () => {
  it("round-trips chunks from many files through shared packs", async () => {
    const store = new MemoryStore();
    // Many small files' chunks, a few larger ones, and some tree pages and chunk lists.
    const chunks: Chunk[] = [];
    for (let i = 0; i < 60; i++) chunks.push(chunk(randomBytes(1 + ((i * 397) % 3000))));
    for (let i = 0; i < 3; i++) chunks.push(chunk(Buffer.alloc(40_000, i)));
    chunks.push(chunk(randomBytes(200), EnvelopeType.TreePage));
    chunks.push(chunk(randomBytes(300), EnvelopeType.ChunkList));
    const { packs, dir } = await writeAll(store, chunks, 48 * 1024);

    expect(packs.length).toBeGreaterThan(1);
    // Packs are shared: far fewer packs than chunks.
    expect(packs.length).toBeLessThan(chunks.length / 4);
    expect(packs.flatMap((p) => p.chunks).length).toBe(chunks.length);
    // Only complete spool files remain, owner-only.
    expect(readdirSync(dir).sort()).toEqual(packs.map((p) => `${p.name}.pack`).sort());
    for (const p of packs) {
      expect(statSync(p.path).size).toBe(p.size);
      // Windows has no POSIX permission bits.
      if (process.platform !== "win32") expect(statSync(p.path).mode & 0o777).toBe(0o600);
    }

    const byId = new Map(chunks.map((c) => [c.id.toString("hex"), c]));
    for (const p of packs) {
      const t = await readPackTrailer(store, p.name, keys, vaultId);
      expect(t.size).toBe(p.size);
      expect(plain(t.chunks)).toEqual(plain(p.chunks));
      // Every record is a whole number of KiB, so a pack's size doesn't count its records (§6.1).
      for (const loc of t.chunks) expect(loc.length % 1024).toBe(0);
      const payloads = await readChunks(store, p.name, t.chunks, keys, vaultId);
      t.chunks.forEach((loc, i) => {
        const c = byId.get(Buffer.from(loc.id).toString("hex"))!;
        expect(loc.type).toBe(c.type);
        expect(payloads[i]!.equals(c.payload)).toBe(true);
      });
      expect((await readWholePack(store, p.name, keys, vaultId)).size).toBe(p.chunks.length);
    }
  });

  it("writes a chunk once per writer", async () => {
    const w = new PackWriter({ keys, vaultId, spoolDir: spool() });
    const c = chunk(randomBytes(100));
    await w.add(c.type, c.payload, c.id);
    expect(w.has(c.id)).toBe(true);
    await w.add(c.type, c.payload, c.id);
    expect((await w.finish())!.chunks).toHaveLength(1);
    expect(await w.finish()).toBeUndefined();
  });

  it("keeps every pack under its maximum", async () => {
    const store = new MemoryStore();
    const chunks = Array.from({ length: 40 }, () => chunk(randomBytes(5000)));
    const dir = spool();
    const w = new PackWriter({
      keys,
      vaultId,
      spoolDir: dir,
      targetBytes: 64 * 1024,
      maxBytes: 64 * 1024,
      allowSmallPacks: true,
    });
    const packs: SpooledPack[] = [];
    for (const c of chunks) packs.push(...(await w.add(c.type, c.payload, c.id)).closed);
    packs.push((await w.finish())!);
    for (const p of packs) {
      expect(p.size).toBeLessThanOrEqual(64 * 1024);
      await uploadPack(store, p);
      expect(plain((await readPackTrailer(store, p.name, keys, vaultId)).chunks)).toEqual(
        plain(p.chunks),
      );
    }
    expect(packs.length).toBeGreaterThan(3);
    await expect(w.add(EnvelopeType.DataChunk, randomBytes(70_000))).rejects.toThrow(RangeError);
  });

  it("an oversized record leaves the open pack and the writer as they were", async () => {
    const store = new MemoryStore();
    const w = new PackWriter({
      keys,
      vaultId,
      spoolDir: spool(),
      targetBytes: 64 * 1024,
      maxBytes: 64 * 1024,
      allowSmallPacks: true,
    });
    const before = [chunk(randomBytes(20_000)), chunk(randomBytes(20_000))];
    for (const c of before) expect((await w.add(c.type, c.payload)).closed).toEqual([]);
    await expect(w.add(EnvelopeType.DataChunk, randomBytes(70_000))).rejects.toThrow(RangeError);
    const after = chunk(randomBytes(100));
    await w.add(after.type, after.payload);
    const p = (await w.finish())!;
    expect(p.chunks.map((l) => Buffer.from(l.id).toString("hex"))).toEqual(
      [...before, after].map((c) => c.id.toString("hex")),
    );
    await uploadPack(store, p);
    expect(await readChunks(store, p.name, p.chunks, keys, vaultId)).toHaveLength(3);
  });

  it("refuses sizes that can't work", () => {
    const o = { keys, vaultId, spoolDir: spool() };
    expect(() => new PackWriter({ ...o, targetBytes: 2 << 20, maxBytes: 1 << 20 })).toThrow(
      RangeError,
    );
    expect(() => new PackWriter({ ...o, maxBytes: 1 << 20 })).toThrow(/largest chunk/);
    expect(() => new PackWriter({ ...o, maxBytes: 2 * 1024 ** 3 })).toThrow(/1 GiB/);
    expect(() => new PackWriter({ ...o, maxBytes: 9 << 20 })).not.toThrow();
  });

  it("keeps every chunk when adds are issued concurrently", async () => {
    const store = new MemoryStore();
    const w = new PackWriter({
      keys,
      vaultId,
      spoolDir: spool(),
      targetBytes: 16 * 1024,
      maxBytes: 1 << 30,
    });
    const chunks = Array.from({ length: 50 }, (_, i) => chunk(randomBytes(500 + i * 37)));
    // The same chunk twice in one batch is still written once.
    const results = await Promise.all([...chunks, chunks[0]!].map((c) => w.add(c.type, c.payload)));
    expect(results.filter((r) => r.added)).toHaveLength(50);
    const packs = results.flatMap((r) => r.closed);
    packs.push((await w.finish())!);
    const seen = new Set<string>();
    for (const p of packs) {
      await uploadPack(store, p);
      const t = await readPackTrailer(store, p.name, keys, vaultId);
      const got = await readChunks(store, p.name, t.chunks, keys, vaultId);
      t.chunks.forEach((l, i) => {
        const c = chunks.find((x) => x.id.equals(l.id))!;
        expect(got[i]!.equals(c.payload)).toBe(true);
        seen.add(c.id.toString("hex"));
      });
    }
    expect(seen.size).toBe(50);
  });

  it("checks a given chunk ID, and readers check the ID of every record", async () => {
    const w = new PackWriter({ keys, vaultId, spoolDir: spool() });
    const c = chunk(randomBytes(100));
    await expect(w.add(c.type, c.payload, randomBytes(32))).rejects.toThrow(/doesn't match/);
    expect((await w.add(c.type, c.payload)).id.equals(c.id)).toBe(true);
    // A writer with the wrong chunk-ID key binds records to IDs a reader won't reproduce.
    const store = new MemoryStore();
    const wrong = new PackWriter({
      keys: { ...keys, chunkId: SecretKey.random() },
      vaultId,
      spoolDir: spool(),
    });
    await wrong.add(c.type, c.payload);
    const p = (await wrong.finish())!;
    await uploadPack(store, p);
    await expect(readChunks(store, p.name, p.chunks, keys, vaultId)).rejects.toThrow(
      /chunk ID mismatch/,
    );
  });

  it("closes packs of the default size at 32–64 MiB", async () => {
    const w = new PackWriter({ keys, vaultId, spoolDir: spool() });
    const packs: SpooledPack[] = [];
    const mib = randomBytes(1 << 20);
    for (let i = 0; i < 40; i++) {
      mib.writeUInt32BE(i, 0); // distinct, incompressible chunks
      packs.push(...(await w.add(EnvelopeType.DataChunk, mib)).closed);
    }
    expect(packs).toHaveLength(1);
    expect(packs[0]!.size).toBeGreaterThanOrEqual(32 << 20);
    expect(packs[0]!.size).toBeLessThanOrEqual(64 << 20);
    const rest = (await w.finish())!;
    expect(packs[0]!.chunks.length + rest.chunks.length).toBe(40);
    await rm(packs[0]!.path);
    await rm(rest.path);
  });

  it("a failed close forgets the pack's chunks and fails the writer", async () => {
    const dir = spool();
    const w = new PackWriter({ keys, vaultId, spoolDir: dir });
    const c = chunk(randomBytes(100));
    await w.add(c.type, c.payload);
    // Lose the spool file under the writer: the rename on close fails.
    await rm(join(dir, readdirSync(dir)[0]!));
    const e = await w.finish().catch((x: unknown) => x);
    expect(e).toBeInstanceOf(PackWriterError);
    expect(w.has(c.id)).toBe(false);
    await expect(w.add(c.type, c.payload)).rejects.toThrow(PackWriterError);
    await w.abort();
    await w.abort();
    expect(readdirSync(dir)).toEqual([]);
  });

  it("abort after a close keeps the closed pack and fails later calls", async () => {
    const dir = spool();
    const w = new PackWriter({ keys, vaultId, spoolDir: dir });
    await w.add(EnvelopeType.DataChunk, randomBytes(100));
    const p = (await w.finish())!;
    await w.abort();
    expect(readdirSync(dir)).toEqual([`${p.name}.pack`]);
    await expect(w.add(EnvelopeType.DataChunk, randomBytes(100))).rejects.toThrow(/aborted/);
  });

  it("reads back a spooled pack after a restart, and refuses a foreign one", async () => {
    const chunks = Array.from({ length: 5 }, () => chunk(randomBytes(3000)));
    const { packs } = await writeAll(new MemoryStore(), chunks, 1 << 30);
    const p = packs[0]!;
    const again = await readSpooledPack(p.path, keys, vaultId, { checkRecords: true });
    expect({ ...again, chunks: plain(again.chunks) }).toEqual({ ...p, chunks: plain(p.chunks) });
    expect(
      await errorName(() => readSpooledPack(p.path, deriveSubkeys(SecretKey.random()), vaultId)),
    ).toBe("AuthError");
    const renamed = join(dirname(p.path), `${randomBytes(32).toString("hex")}.pack`);
    await rename(p.path, renamed);
    expect(await errorName(() => readSpooledPack(renamed, keys, vaultId))).toBe("AuthError");
    await writeFile(p.path, randomBytes(10));
    expect(await errorName(() => readSpooledPack(p.path, keys, vaultId))).toBe("FormatError");
  });

  it("refuses the wrong vault or keys", async () => {
    const store = new MemoryStore();
    const { packs } = await writeAll(store, [chunk(randomBytes(100))], 1 << 30);
    const p = packs[0]!;
    const other = deriveSubkeys(SecretKey.random());
    expect(await errorName(() => readPackTrailer(store, p.name, keys, randomBytes(16)))).toBe(
      "AuthError",
    );
    expect(await errorName(() => readPackTrailer(store, p.name, other, vaultId))).toBe("AuthError");
    expect(await errorName(() => readChunks(store, p.name, p.chunks, keys, randomBytes(16)))).toBe(
      "AuthError",
    );
    expect(
      await errorName(() =>
        readChunks(store, p.name, p.chunks, { ...keys, data: other.data }, vaultId),
      ),
    ).toBe("AuthError");
  });

  it("streams chunks in pack order and refuses impossible record lengths", async () => {
    const store = new MemoryStore();
    const chunks = Array.from({ length: 6 }, () => chunk(randomBytes(900)));
    const [p] = (await writeAll(store, chunks, 1 << 30)).packs;
    const seen: number[] = [];
    await forEachChunk(store, p!.name, [...p!.chunks].reverse(), keys, vaultId, (b, l, i) => {
      seen.push(i);
      expect(b.equals(chunks.find((c) => c.id.equals(l.id))!.payload)).toBe(true);
    });
    expect(seen).toEqual([5, 4, 3, 2, 1, 0]);
    const loc = p!.chunks[0]!;
    for (const length of [MIN_RECORD - 1, MAX_RECORD + 1])
      expect(
        await errorName(() => readChunks(store, p!.name, [{ ...loc, length }], keys, vaultId)),
      ).toBe("FormatError");
  });

  it("reads a small pack's trailer in one request and a long trailer in two", async () => {
    const inner = new MemoryStore();
    const store = counting(inner);
    const [small] = (await writeAll(inner, [chunk(randomBytes(10))], 1 << 30)).packs;
    await readPackTrailer(store, small!.name, keys, vaultId);
    expect(store.ranges).toBe(1);
    // Enough records that the trailer outgrows the first read.
    const many = Array.from({ length: 2400 }, () => chunk(randomBytes(8)));
    const [big] = (await writeAll(inner, many, 1 << 30)).packs;
    const t = await readPackTrailer(store, big!.name, keys, vaultId);
    expect(t.size - t.recordsEnd).toBeGreaterThan(TRAILER_PROBE_BYTES);
    expect(store.ranges).toBe(3);
    expect(t.chunks).toHaveLength(2400);
  });

  it("coalesces nearby records into one ranged read", async () => {
    const inner = new MemoryStore();
    const chunks = Array.from({ length: 20 }, () => chunk(randomBytes(500)));
    const [p] = (await writeAll(inner, chunks, 1 << 30)).packs;
    const store = counting(inner);
    const locs = p!.chunks;
    const every3rd = locs.filter((_, i) => i % 3 === 0).reverse(); // any order
    const got = await readChunks(store, p!.name, every3rd, keys, vaultId);
    expect(store.ranges).toBe(1);
    got.forEach((b, i) => {
      const c = chunks.find((x) => x.id.equals(every3rd[i]!.id))!;
      expect(b.equals(c.payload)).toBe(true);
    });
    store.ranges = 0;
    await readChunks(store, p!.name, every3rd, keys, vaultId, { maxGap: 0 });
    expect(store.ranges).toBe(every3rd.length);
    store.ranges = 0;
    await readChunks(store, p!.name, locs, keys, vaultId, { maxSpan: 4096 });
    expect(store.ranges).toBe(Math.ceil(locs.length / 4));
  });

  describe("tampering", () => {
    async function onePack() {
      const store = new MemoryStore();
      const chunks = [chunk(randomBytes(700)), chunk(randomBytes(900)), chunk(randomBytes(300))];
      const [p] = (await writeAll(store, chunks, 1 << 30)).packs;
      const bytes = Buffer.from(store.peek(p!.key)!);
      const replace = async (b: Buffer) => {
        await store.delete(p!.key);
        await store.putIfAbsent(p!.key, b);
      };
      return { store, p: p!, bytes, replace };
    }

    it("a flipped bit in a record fails with AuthError", async () => {
      const { store, p, bytes, replace } = await onePack();
      const loc = p.chunks[1]!;
      bytes[loc.offset + 100]! ^= 0x01;
      await replace(bytes);
      expect(await errorName(() => readChunks(store, p.name, [loc], keys, vaultId))).toBe(
        "AuthError",
      );
      // The others still read.
      await readChunks(store, p.name, [p.chunks[0]!, p.chunks[2]!], keys, vaultId);
    });

    it("a record read where another one lies fails with AuthError", async () => {
      const { store, p } = await onePack();
      const [a, b] = p.chunks as [ChunkLoc, ChunkLoc];
      // Same length, so only the binding to the chunk ID can tell them apart.
      const swapped = { ...a, offset: b.offset, length: b.length };
      expect(a.length).toBe(b.length);
      expect(await errorName(() => readChunks(store, p.name, [swapped], keys, vaultId))).toBe(
        "AuthError",
      );
    });

    it("swapping two records in the pack fails with AuthError", async () => {
      const { store, p, bytes, replace } = await onePack();
      const [a, b] = p.chunks as [ChunkLoc, ChunkLoc];
      const ra = Buffer.from(bytes.subarray(a.offset, a.offset + a.length));
      const rb = Buffer.from(bytes.subarray(b.offset, b.offset + b.length));
      rb.copy(bytes, a.offset);
      ra.copy(bytes, b.offset);
      await replace(bytes);
      expect(await errorName(() => readChunks(store, p.name, [a], keys, vaultId))).toBe(
        "AuthError",
      );
    });

    it("a record opened as another chunk type fails with AuthError", async () => {
      const { store, p } = await onePack();
      const wrong = { ...p.chunks[0]!, type: EnvelopeType.TreePage as ChunkType };
      expect(await errorName(() => readChunks(store, p.name, [wrong], keys, vaultId))).toBe(
        "AuthError",
      );
    });

    it("a truncated pack or a damaged trailer is refused", async () => {
      const { store, p, bytes, replace } = await onePack();
      await replace(bytes.subarray(0, bytes.length - 1));
      expect(await errorName(() => readPackTrailer(store, p.name, keys, vaultId))).toMatch(
        /FormatError|AuthError/,
      );
      const flipped = Buffer.from(bytes);
      flipped[flipped.length - 10]! ^= 0x80; // inside the trailer's ciphertext
      await replace(flipped);
      expect(await errorName(() => readPackTrailer(store, p.name, keys, vaultId))).toBe(
        "AuthError",
      );
      const huge = Buffer.from(bytes);
      huge.writeUInt32BE(bytes.length, bytes.length - 4); // trailerLen past the pack's start
      await replace(huge);
      expect(await errorName(() => readPackTrailer(store, p.name, keys, vaultId))).toBe(
        "FormatError",
      );
      const inside = Buffer.from(bytes);
      const len = bytes.readUInt32BE(bytes.length - 4);
      inside.writeUInt32BE(len - 1, bytes.length - 4); // starts inside the trailer
      await replace(inside);
      expect(await errorName(() => readPackTrailer(store, p.name, keys, vaultId))).toMatch(
        /FormatError|UnsupportedError|AuthError/,
      );
      const most = Buffer.from(bytes);
      most.writeUInt32BE(bytes.length - 4 - 1, bytes.length - 4); // leaves no room for records
      await replace(most);
      expect(await errorName(() => readPackTrailer(store, p.name, keys, vaultId))).toBe(
        "FormatError",
      );
      await replace(Buffer.alloc(3));
      expect(await errorName(() => readPackTrailer(store, p.name, keys, vaultId))).toBe(
        "FormatError",
      );
    });

    it("a pack copied under another name fails with AuthError", async () => {
      const { store, p, bytes } = await onePack();
      const other = randomBytes(32).toString("hex");
      await store.putIfAbsent(packKey(other), bytes);
      expect(await errorName(() => readPackTrailer(store, other, keys, vaultId))).toBe("AuthError");
      // Its records are bound to chunk IDs, not to the pack, so they still read.
      await readChunks(store, other, p.chunks, keys, vaultId);
    });

    it("a short ranged read is refused", async () => {
      const { store: inner, p } = await onePack();
      const store = counting(inner);
      store.getRange = async (k, r) => {
        const got = await inner.getRange(k, r);
        return { ...got, body: got.body.subarray(0, got.body.length - 1) };
      };
      expect(await errorName(() => readChunks(store, p.name, p.chunks, keys, vaultId))).toBe(
        "FormatError",
      );
    });

    it("a short or changed second trailer read is refused", async () => {
      const inner = new MemoryStore();
      const many = Array.from({ length: 2400 }, () => chunk(randomBytes(8)));
      const [p] = (await writeAll(inner, many, 1 << 30)).packs;
      const store = counting(inner);
      store.getRange = async (k, r) => {
        const got = await inner.getRange(k, r);
        return "start" in r ? { ...got, body: got.body.subarray(1) } : got;
      };
      expect(await errorName(() => readPackTrailer(store, p!.name, keys, vaultId))).toBe(
        "FormatError",
      );
      store.getRange = async (k, r) => {
        const got = await inner.getRange(k, r);
        return "start" in r ? { ...got, size: got.size + 1 } : got;
      };
      expect(await errorName(() => readPackTrailer(store, p!.name, keys, vaultId))).toBe(
        "FormatError",
      );
    });
  });

  it("uploads idempotently and refuses different bytes under the same name", async () => {
    const store = new MemoryStore();
    const { packs } = await writeAll(store, [chunk(randomBytes(100))], 1 << 30);
    const p = packs[0]!;
    await uploadPack(store, p); // a retry: the same bytes are there
    await store.delete(p.key);
    await store.putIfAbsent(p.key, randomBytes(p.size));
    expect(await errorName(() => uploadPack(store, p))).toBe("ConflictError");
  });

  it("spools to disk as it goes and leaves nothing behind when aborted", async () => {
    const dir = spool();
    const w = new PackWriter({ keys, vaultId, spoolDir: dir });
    const c = chunk(randomBytes(50_000));
    await w.add(c.type, c.payload, c.id);
    const [partial] = readdirSync(dir);
    expect(partial).toMatch(/^[0-9a-f]{64}\.pack\.partial$/);
    expect(statSync(join(dir, partial!)).size).toBeGreaterThan(40_000);
    await w.abort();
    expect(readdirSync(dir)).toEqual([]);
  });
});
