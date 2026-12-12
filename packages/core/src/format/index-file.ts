import { FormatError } from "../errors.js";
import {
  array,
  bstr,
  cborEncode,
  decodeBody,
  isMap,
  type CborMap,
  type Unversioned,
  withoutUndefined,
} from "./cbor.js";
import { toHex } from "./encoding.js";
import { MIN_RECORD, chunkLocToCbor, parseChunkLoc, type ChunkLoc } from "./pack.js";

/** The chunks one index file locates in one pack (spec §8.3). Unknown keys are preserved. */
export interface IndexPack extends CborMap {
  /** The pack's name, 32 raw bytes. */
  pack: Uint8Array;
  /** In increasing offset order, without overlaps. */
  chunks: ChunkLoc[];
}

/** An index file (spec §8.3). Unknown keys are preserved. */
export interface IndexFile extends CborMap {
  v: 1;
  packs: IndexPack[];
  /** Names (32 raw bytes) of the index files this one replaces. */
  supersedes?: Uint8Array[];
}

function checkIndexPack(p: unknown, i: number): IndexPack {
  const where = `packs[${i}]`;
  if (!isMap(p)) throw new FormatError(`${where} must be a map`);
  bstr(p, "pack", 32);
  const raw = array(p, "chunks");
  if (raw.length === 0) throw new FormatError(`${where}: chunks must not be empty`);
  const chunks = raw.map((c, j) => parseChunkLoc(c, `${where}.chunks[${j}]`));
  let end = 0;
  for (const [j, c] of chunks.entries()) {
    if (c.offset < end)
      throw new FormatError(`${where}.chunks[${j}]: out of offset order or overlapping`);
    if (c.length < MIN_RECORD) throw new FormatError(`${where}.chunks[${j}]: record too short`);
    end = c.offset + c.length;
  }
  return { ...p, chunks } as IndexPack;
}

function checkSupersedes(m: CborMap): Uint8Array[] | undefined {
  if (m.supersedes === undefined) return undefined;
  return array(m, "supersedes").map((s, i) => {
    if (!(s instanceof Uint8Array) || s.length !== 32)
      throw new FormatError(`supersedes[${i}] must be 32 bytes`);
    return s;
  });
}

export function parseIndexFile(payload: Uint8Array): IndexFile {
  const m = decodeBody(payload, "index file");
  const packs = array(m, "packs").map(checkIndexPack);
  const supersedes = checkSupersedes(m);
  return { ...m, v: 1, packs, ...(supersedes && { supersedes }) };
}

/** Encodes an index file payload. Throws FormatError for one readers would reject. */
export function encodeIndexFile(f: Unversioned<IndexFile>): Buffer {
  const packs = f.packs.map((p, i) => {
    const cbor = { ...withoutUndefined(p), chunks: p.chunks.map(chunkLocToCbor) };
    checkIndexPack(cbor, i);
    return cbor;
  });
  const out = { ...withoutUndefined(f), v: 1, packs };
  checkSupersedes(out);
  return cborEncode(out);
}

/**
 * The index files that count (spec §8.3): every present file except those named in the
 * `supersedes` of some other present file. `files` maps each index name (hex) to its parsed file.
 */
export function liveIndexNames(files: ReadonlyMap<string, IndexFile>): Set<string> {
  const hidden = new Set<string>();
  for (const [name, f] of files)
    for (const s of f.supersedes ?? []) {
      const sHex = toHex(s);
      if (sHex !== name) hidden.add(sHex);
    }
  return new Set([...files.keys()].filter((n) => !hidden.has(n)));
}
