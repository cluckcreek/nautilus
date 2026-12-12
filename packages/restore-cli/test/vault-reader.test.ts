/**
 * The independent reader reads a vault that @nautilus/core wrote: unlocks it, lists snapshots,
 * walks trees (several pages, chunk lists, symlinks) and restores files through packs and the
 * index, or through the pack trailers alone. Core is only the writer here.
 */
import { PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { describe, expect, it } from "vitest";
import {
  ARGON2_TEST_PARAMS,
  chunkBindingName,
  chunkId,
  createVault,
  encodeChunkList,
  encodeIndexFile,
  encodePackTrailer,
  encodeSnapshot,
  encodeTreePage,
  EnvelopeType,
  indexKey,
  MemoryStore,
  packKey,
  randomBytes,
  randomObjectName,
  sealEnvelope,
  sealRecord,
  snapshotKey,
  type ChunkLoc,
  type ChunkType,
  type TreeEntry,
} from "@nautilus/core";
import { MemorySource, S3Source, VaultReader, toHex, type DirEntry } from "../src/reader/index.js";

const PASS = "correct horse";

type Vault = Awaited<ReturnType<typeof createVault>>["vault"];

/** Writes a small vault with core and returns its objects and what restoring it must give. */
async function writeVault() {
  const store = new MemoryStore();
  const { vault, recoveryWords } = await createVault({
    store,
    passphrase: PASS,
    kdf: ARGON2_TEST_PARAMS,
  });
  const objects = new Map<string, Uint8Array>();
  const w = new Writer(vault, objects);

  // Files: two data chunks; a file whose chunks are in two chunk lists; an empty file.
  const a = [Buffer.from("hello "), Buffer.from("world\n")];
  const big = [randomBytes(3000), randomBytes(5000), randomBytes(100)];
  const aIds = a.map((c) => w.chunk(EnvelopeType.DataChunk, c));
  const bigIds = big.map((c) => w.chunk(EnvelopeType.DataChunk, c));
  const lists = [bigIds.slice(0, 2), bigIds.slice(2)].map((ids) =>
    w.chunk(EnvelopeType.ChunkList, encodeChunkList({ chunks: ids })),
  );
  const meta = (name: string): Pick<TreeEntry, "name" | "id" | "mode" | "mtime"> => ({
    name,
    id: randomBytes(16),
    mode: 0o644,
    mtime: [1_700_000_000, 5],
  });
  const sub = w.chunk(
    EnvelopeType.TreePage,
    encodeTreePage({
      entries: [{ ...meta("big.bin"), kind: "file", size: 8100, chunkLists: lists }],
    }),
  );
  // The root folder takes two pages; names sort across them.
  const page1 = w.chunk(
    EnvelopeType.TreePage,
    encodeTreePage({
      entries: [
        { ...meta("a.txt"), kind: "file", size: 12, chunks: aIds },
        { ...meta("empty"), kind: "file", size: 0, chunks: [] },
      ],
    }),
  );
  const page2 = w.chunk(
    EnvelopeType.TreePage,
    encodeTreePage({
      entries: [
        { ...meta("link"), kind: "symlink", target: "a.txt" },
        { ...meta("sub"), kind: "dir", tree: [sub] },
      ],
    }),
  );
  const packs = w.flush(); // two packs: half the chunks each
  const snapName = w.snapshot([page1, page2]);
  return {
    store,
    vault,
    recoveryWords,
    objects,
    packs,
    snapName,
    files: {
      "a.txt": Buffer.concat(a),
      empty: Buffer.alloc(0),
      "sub/big.bin": Buffer.concat(big),
    },
  };
}

class Writer {
  pending: { type: ChunkType; payload: Uint8Array; id: Uint8Array }[] = [];
  index: { pack: Uint8Array; chunks: ChunkLoc[] }[] = [];
  constructor(
    readonly vault: Vault,
    readonly objects: Map<string, Uint8Array>,
  ) {}

  chunk(type: ChunkType, payload: Uint8Array): Uint8Array {
    const id = chunkId(this.vault.keys.chunkId, type, payload);
    this.pending.push({ type, payload, id });
    return id;
  }

  /** Writes the pending chunks into two packs and one index file; returns the pack names. */
  flush(): string[] {
    const half = Math.ceil(this.pending.length / 2);
    const names = [this.pending.slice(0, half), this.pending.slice(half)].map((c) => this.pack(c));
    this.pending = [];
    const name = randomObjectName();
    const key = indexKey(name);
    this.objects.set(
      key,
      sealEnvelope({
        type: EnvelopeType.Index,
        key: this.vault.keys.meta,
        vaultId: this.vault.vaultId,
        name: key,
        payload: encodeIndexFile({ packs: this.index }),
      }),
    );
    return names;
  }

  pack(chunks: { type: ChunkType; payload: Uint8Array; id: Uint8Array }[]): string {
    const name = randomObjectName();
    const key = packKey(name);
    const records: Buffer[] = [];
    const locs: ChunkLoc[] = [];
    let offset = 0;
    for (const c of chunks) {
      const r = sealRecord({
        type: c.type,
        key: c.type === EnvelopeType.DataChunk ? this.vault.keys.data : this.vault.keys.meta,
        vaultId: this.vault.vaultId,
        name: chunkBindingName(c.id),
        payload: c.payload,
      });
      records.push(r);
      locs.push({ id: c.id, type: c.type, offset, length: r.length });
      offset += r.length;
    }
    const trailer = sealEnvelope({
      type: EnvelopeType.PackTrailer,
      key: this.vault.keys.meta,
      vaultId: this.vault.vaultId,
      name: key,
      payload: encodePackTrailer({ chunks: locs }, offset),
    });
    const len = Buffer.alloc(4);
    len.writeUInt32BE(trailer.length);
    this.objects.set(key, Buffer.concat([...records, trailer, len]));
    this.index.push({ pack: Buffer.from(name, "hex"), chunks: locs });
    return name;
  }

  snapshot(tree: Uint8Array[]): string {
    const name = randomObjectName();
    const key = snapshotKey(name);
    this.objects.set(
      key,
      sealEnvelope({
        type: EnvelopeType.Snapshot,
        key: this.vault.keys.meta,
        vaultId: this.vault.vaultId,
        name: key,
        payload: encodeSnapshot({
          time: 1_700_000_000_000,
          device: randomBytes(16),
          roots: [{ path: "/home/me", tree }],
        }),
      }),
    );
    return name;
  }
}

async function sourceFor(v: Awaited<ReturnType<typeof writeVault>>): Promise<MemorySource> {
  const objects = new Map(v.objects);
  for await (const o of v.store.list("")) objects.set(o.key, (await v.store.get(o.key)).body);
  return new MemorySource(objects);
}

/** Restores every file under the snapshot's first root into a map of path to contents. */
async function restoreAll(r: VaultReader, name: string) {
  const snap = await r.snapshot(name);
  const out: Record<string, Buffer> = {};
  const links: Record<string, string> = {};
  const walk = async (entries: DirEntry[], prefix: string): Promise<void> => {
    for (const e of entries) {
      const path = prefix + (e.name as string);
      if (e.kind === "dir") await walk(await r.readDir(e.tree!, e.ancestors), `${path}/`);
      else if (e.kind === "symlink") links[path] = e.target as string;
      else {
        const parts: Buffer[] = [];
        for await (const c of r.readFile(e)) parts.push(c);
        out[path] = Buffer.concat(parts);
      }
    }
  };
  await walk(await r.readDir(snap.roots[0]!.tree), "");
  return { out, links };
}

describe("VaultReader on a vault core wrote", () => {
  it("unlocks with the passphrase or the recovery words and restores every file", async () => {
    const v = await writeVault();
    const source = await sourceFor(v);
    for (const secret of [{ passphrase: PASS }, { words: v.recoveryWords }]) {
      const r = await VaultReader.open(source, secret);
      expect(r.damagedSlots).toEqual([]);
      const { snapshots, unreadable } = await r.snapshots();
      expect(unreadable).toEqual([]);
      expect(snapshots.map((s) => s.name)).toEqual([v.snapName]);
      expect(snapshots[0]!.snapshot.roots[0]!.path).toBe("/home/me");
      const { out, links } = await restoreAll(r, v.snapName);
      expect(out).toEqual(v.files);
      expect(links).toEqual({ link: "a.txt" });
    }
    await expect(VaultReader.open(source, { passphrase: "wrong" })).rejects.toThrow(
      expect.objectContaining({ name: "AuthError" }),
    );
  });

  it("restores from the pack trailers alone when the index is gone", async () => {
    const v = await writeVault();
    const source = await sourceFor(v);
    for (const k of [...source.objects.keys()])
      if (k.startsWith("index/")) source.objects.delete(k);
    const r = await VaultReader.open(source, { passphrase: PASS });
    expect((await r.loadIndex()).files).toBe(0);
    // Finding no index entry, the reader scans the packs' trailers once, by itself.
    expect((await restoreAll(r, v.snapName)).out).toEqual(v.files);
    expect(r.unreadablePacks).toEqual([]);
    // Loading the index again keeps what the trailers gave.
    await r.loadIndex();
    expect((await restoreAll(r, v.snapName)).out).toEqual(v.files);
  });

  it("falls back to the trailers when an index entry names a pack that is gone", async () => {
    const v = await writeVault();
    const source = await sourceFor(v);
    // A second copy of every chunk of the first pack, known only from its trailer.
    const first = v.packs[0]!;
    const intact = await VaultReader.open(source, { passphrase: PASS });
    const locs = await intact.packTrailer(first);
    const chunks = [];
    for (const loc of locs)
      chunks.push({
        type: loc.type as ChunkType,
        id: loc.id,
        payload: await intact.chunk(loc.id, loc.type as 0x10 | 0x11 | 0x12),
      });
    new Writer(v.vault, source.objects).pack(chunks);
    source.objects.delete(packKey(first));
    const r = await VaultReader.open(source, { passphrase: PASS });
    expect((await restoreAll(r, v.snapName)).out).toEqual(v.files);
    expect(r.devices.size).toBe(v.vault.body.devices.length);
  });

  it("uses another copy of a chunk when one is damaged, and fails when none opens", async () => {
    const v = await writeVault();
    const source = await sourceFor(v);
    const first = v.packs[0]!;
    const firstKey = packKey(first);
    // Read the first pack's chunks while it is intact, to copy them into another pack later.
    const intact = await VaultReader.open(source, { passphrase: PASS });
    const locs = await intact.packTrailer(first);
    const chunks = [];
    for (const loc of locs)
      chunks.push({
        type: loc.type as ChunkType,
        id: loc.id,
        payload: await intact.chunk(loc.id, loc.type as 0x10 | 0x11 | 0x12),
      });
    // Flip one ciphertext byte in every record of the first pack: its only copy of each chunk.
    const damaged = Buffer.from(source.objects.get(firstKey)!);
    for (const loc of locs) damaged[loc.offset + 30]! ^= 1;
    source.objects.set(firstKey, damaged);
    const r = await VaultReader.open(source, { passphrase: PASS });
    await expect(restoreAll(r, v.snapName)).rejects.toThrow(
      expect.objectContaining({ name: "AuthError" }),
    );
    // A second copy in a new pack, found through its trailer, is used instead.
    new Writer(v.vault, source.objects).pack(chunks);
    // Only the records are damaged: every trailer, the first pack's too, still reads.
    expect(await r.indexFromPacks()).toEqual({ packs: 3, unreadable: [] });
    expect((await restoreAll(r, v.snapName)).out).toEqual(v.files);
  });

  it("refuses a file whose chunks don't add up to its size", async () => {
    const store = new MemoryStore();
    const { vault } = await createVault({ store, passphrase: PASS, kdf: ARGON2_TEST_PARAMS });
    const objects = new Map<string, Uint8Array>();
    const w = new Writer(vault, objects);
    const c = w.chunk(EnvelopeType.DataChunk, Buffer.from("12345"));
    const page = w.chunk(
      EnvelopeType.TreePage,
      encodeTreePage({
        entries: [
          {
            name: "f",
            kind: "file",
            id: randomBytes(16),
            mode: 0,
            mtime: [0, 0],
            size: 6,
            chunks: [c],
          },
        ],
      }),
    );
    w.flush();
    const snap = w.snapshot([page]);
    for await (const o of store.list("")) objects.set(o.key, (await store.get(o.key)).body);
    const r = await VaultReader.open(new MemorySource(objects), { passphrase: PASS });
    await expect(restoreAll(r, snap)).rejects.toThrow(/5 bytes, not 6/);
  });
});

const bucket = process.env.NAUTILUS_TEST_S3_BUCKET;
const endpoint = process.env.NAUTILUS_TEST_S3_ENDPOINT;
describe.skipIf(!bucket || !endpoint)("S3Source (S3 emulator)", () => {
  it("restores a vault from a bucket with GET and LIST only", async () => {
    const v = await writeVault();
    const client = new S3Client({
      region: process.env.NAUTILUS_TEST_S3_REGION ?? "us-east-1",
      endpoint: endpoint!,
      forcePathStyle: true,
    });
    const prefix = `restore-${toHex(randomBytes(6))}/`;
    for (const [k, body] of (await sourceFor(v)).objects)
      await client.send(new PutObjectCommand({ Bucket: bucket!, Key: prefix + k, Body: body }));
    // The vault lives under a prefix here; a real vault is the whole bucket.
    const source = new S3Source({ bucket: bucket!, region: "us-east-1", client, prefix });
    const s3 = new S3Source({ bucket: bucket!, region: "us-east-1", client });
    const r = await VaultReader.open(source, { passphrase: PASS });
    expect((await restoreAll(r, v.snapName)).out).toEqual(v.files);
    await expect(s3.getRange(prefix + "vault.json", { start: 0, end: 10 ** 9 })).rejects.toThrow(
      expect.objectContaining({ name: "FormatError" }),
    );
  });
});
