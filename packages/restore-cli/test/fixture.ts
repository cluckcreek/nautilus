/**
 * Builds vaults for the CLI tests with @nautilus/core as the writer: a tree described in plain data
 * becomes chunks, one pack, one index file and a snapshot, in a map of S3 objects.
 */
import { GetObjectCommand, ListObjectsV2Command, type S3Client } from "@aws-sdk/client-s3";
import {
  ARGON2_TEST_PARAMS,
  chunkBindingName,
  chunkId,
  createVault,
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

export const PASS = "correct horse";

export interface Node {
  name: string | Uint8Array;
  mode?: number;
  mtime?: [number, number];
  /** A file's contents, split into chunks of at most 1000 bytes. */
  file?: Buffer;
  link?: string | Uint8Array;
  dir?: Node[];
}

const nameBytes = (n: string | Uint8Array) =>
  typeof n === "string" ? Buffer.from(n, "utf8") : Buffer.from(n);

export async function makeVault() {
  const store = new MemoryStore();
  const { vault, recoveryWords } = await createVault({
    store,
    passphrase: PASS,
    kdf: ARGON2_TEST_PARAMS,
  });
  const objects = new Map<string, Uint8Array>();
  for await (const o of store.list("")) objects.set(o.key, (await store.get(o.key)).body);
  const pending: { type: ChunkType; payload: Uint8Array; id: Buffer }[] = [];
  const add = (type: ChunkType, payload: Uint8Array) => {
    const id = chunkId(vault.keys.chunkId, type, payload);
    pending.push({ type, payload, id });
    return id;
  };
  const page = (nodes: Node[]): Buffer => {
    const entries: TreeEntry[] = [...nodes]
      .sort((a, b) => Buffer.compare(nameBytes(a.name), nameBytes(b.name)))
      .map((n) => {
        const base = {
          name: n.name,
          id: randomBytes(16),
          mode: n.mode ?? (n.dir ? 0o755 : 0o644),
          mtime: n.mtime ?? ([1_700_000_000, 0] as [number, number]),
        };
        if (n.dir) return { ...base, kind: "dir", tree: [page(n.dir)] };
        if (n.link !== undefined) return { ...base, kind: "symlink", target: n.link };
        const data = n.file!;
        const chunks: Buffer[] = [];
        for (let i = 0; i < data.length; i += 1000)
          chunks.push(add(EnvelopeType.DataChunk, data.subarray(i, i + 1000)));
        return { ...base, kind: "file", size: data.length, chunks };
      });
    return add(EnvelopeType.TreePage, encodeTreePage({ entries }));
  };

  /** Writes a snapshot of these roots; returns its name. */
  const snapshot = (roots: { path: string; tree: Node[] }[], time = 1_700_000_000_000) => {
    const trees = roots.map((r) => ({ path: r.path, tree: [page(r.tree)] }));
    // One pack and one index file for what this snapshot added.
    const name = randomObjectName();
    const key = packKey(name);
    const records: Buffer[] = [];
    const locs: ChunkLoc[] = [];
    let offset = 0;
    for (const c of pending.splice(0)) {
      const r = sealRecord({
        type: c.type,
        key: c.type === EnvelopeType.DataChunk ? vault.keys.data : vault.keys.meta,
        vaultId: vault.vaultId,
        name: chunkBindingName(c.id),
        payload: c.payload,
      });
      records.push(r);
      locs.push({ id: c.id, type: c.type, offset, length: r.length });
      offset += r.length;
    }
    const trailer = sealEnvelope({
      type: EnvelopeType.PackTrailer,
      key: vault.keys.meta,
      vaultId: vault.vaultId,
      name: key,
      payload: encodePackTrailer({ chunks: locs }, offset),
    });
    const len = Buffer.alloc(4);
    len.writeUInt32BE(trailer.length);
    objects.set(key, Buffer.concat([...records, trailer, len]));
    const ik = indexKey(randomObjectName());
    objects.set(
      ik,
      sealEnvelope({
        type: EnvelopeType.Index,
        key: vault.keys.meta,
        vaultId: vault.vaultId,
        name: ik,
        payload: encodeIndexFile({ packs: [{ pack: Buffer.from(name, "hex"), chunks: locs }] }),
      }),
    );
    const snap = randomObjectName();
    const sk = snapshotKey(snap);
    objects.set(
      sk,
      sealEnvelope({
        type: EnvelopeType.Snapshot,
        key: vault.keys.meta,
        vaultId: vault.vaultId,
        name: sk,
        payload: encodeSnapshot({ time, device: randomBytes(16), roots: trees }),
      }),
    );
    return { name: snap, pack: name, locs };
  };

  return { objects, recoveryWords, snapshot };
}

/** A fake S3 client over a map of objects: GET (with ranges) and LIST only. */
export function fakeS3(objects: Map<string, Uint8Array>) {
  const sent: string[] = [];
  const client = {
    send: async (cmd: unknown) => {
      sent.push((cmd as object).constructor.name);
      if (cmd instanceof GetObjectCommand) {
        const body = objects.get(cmd.input.Key!);
        if (!body) throw Object.assign(new Error("NoSuchKey"), { name: "NoSuchKey" });
        let start = 0;
        let end = body.length;
        const range = cmd.input.Range;
        const m = range && /^bytes=(\d*)-(\d*)$/.exec(range);
        if (m) {
          if (m[1] === "") start = Math.max(0, body.length - Number(m[2]));
          else {
            start = Number(m[1]);
            end = Math.min(body.length, Number(m[2]) + 1);
          }
        }
        const bytes = body.subarray(start, end);
        return {
          Body: { transformToByteArray: async () => bytes, destroy: () => {} },
          ContentLength: bytes.length,
          ...(m && { ContentRange: `bytes ${start}-${end - 1}/${body.length}` }),
        };
      }
      if (cmd instanceof ListObjectsV2Command) {
        const keys = [...objects.keys()].filter((k) => k.startsWith(cmd.input.Prefix ?? "")).sort();
        return { Contents: keys.map((Key) => ({ Key })), IsTruncated: false };
      }
      throw new Error(`refused: ${(cmd as object).constructor.name} is a write`);
    },
  };
  return { client: client as unknown as S3Client, sent };
}
