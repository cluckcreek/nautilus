/**
 * Reads packs (spec §8.2) with ranged GETs: the trailer from the end of the pack, and records in
 * coalesced ranges. Every record is opened with the type the index gives and its chunk ID is
 * checked against the payload (spec §8.1), so a swapped, retyped or altered record fails with
 * AuthError.
 */
import type { SecretKey } from "../crypto/secret.js";
import { FormatError } from "../errors.js";
import { toHex } from "../format/encoding.js";
import { EnvelopeType, openEnvelope, openRecord } from "../format/envelope.js";
import { chunkBindingName, packKey } from "../format/names.js";
import {
  MAX_RECORD,
  MIN_RECORD,
  packTrailerSpan,
  parsePackTrailer,
  TRAILER_LEN_BYTES,
  type ChunkLoc,
} from "../format/pack.js";
import type { ObjectStore } from "../store/object-store.js";

export interface PackKeys {
  data: SecretKey;
  meta: SecretKey;
  chunkId: SecretKey;
}

/** How much of a pack's end the first read takes: small packs' trailers come in one request. */
export const TRAILER_PROBE_BYTES = 64 * 1024;

export interface PackTrailerRead {
  /** The pack's size in bytes. */
  size: number;
  /** Where the records end and the trailer starts. */
  recordsEnd: number;
  /** Every record, in pack order. */
  chunks: ChunkLoc[];
}

/**
 * Reads and checks a pack's trailer: one ranged GET of the pack's end, and a second only if the
 * trailer is longer than that read. The trailer is bound to the pack's key, so a trailer copied
 * from another pack fails with AuthError.
 */
export async function readPackTrailer(
  store: ObjectStore,
  name: string,
  keys: Pick<PackKeys, "meta">,
  vaultId: Uint8Array,
): Promise<PackTrailerRead> {
  const key = packKey(name);
  const tail = await store.getRange(key, { suffix: TRAILER_PROBE_BYTES, clamp: true });
  if (tail.body.length < TRAILER_LEN_BYTES || tail.body.length > tail.size)
    throw new FormatError(`${key}: pack too short`);
  const { recordsEnd, trailerEnd } = packTrailerSpan(
    tail.size,
    tail.body.subarray(tail.body.length - TRAILER_LEN_BYTES),
  );
  const tailStart = tail.size - tail.body.length;
  let envelope: Uint8Array;
  if (recordsEnd >= tailStart) {
    envelope = tail.body.subarray(recordsEnd - tailStart, trailerEnd - tailStart);
  } else {
    const rest = await store.getRange(key, { start: recordsEnd, end: trailerEnd });
    // The pack is immutable: a different size means a different object under the same key.
    if (rest.size !== tail.size) throw new FormatError(`${key}: changed size between reads`);
    if (rest.body.length !== trailerEnd - recordsEnd) throw new FormatError(`${key}: short read`);
    envelope = rest.body;
  }
  const payload = openEnvelope(envelope, {
    expectedType: EnvelopeType.PackTrailer,
    key: keys.meta,
    vaultId,
    name: key,
  });
  return { size: tail.size, recordsEnd, chunks: parsePackTrailer(payload, recordsEnd).chunks };
}

/** Opens one record of a pack, as `loc` places and types it, and checks its chunk ID. */
export function openPackRecord(
  record: Uint8Array,
  loc: Pick<ChunkLoc, "id" | "type">,
  keys: PackKeys,
  vaultId: Uint8Array,
): Buffer {
  return openRecord(record, {
    expectedType: loc.type,
    key: loc.type === EnvelopeType.DataChunk ? keys.data : keys.meta,
    vaultId,
    name: chunkBindingName(loc.id),
    chunkIdKey: keys.chunkId,
  });
}

export interface ReadChunksOptions {
  /** Records closer than this are read in one request, the bytes between them discarded. */
  maxGap?: number;
  /** But no request spans more than this. */
  maxSpan?: number;
}

/**
 * Reads chunks from one pack, given where the index places them, and hands each payload to
 * `onChunk` as soon as its request arrives, in pack order (so memory stays bounded by `maxSpan`).
 * Nearby records share a ranged GET. A record that doesn't open, or whose ID doesn't match,
 * fails the call (AuthError or FormatError) and is never passed to `onChunk`; records before it
 * in pack order may already have been.
 */
export async function forEachChunk(
  store: ObjectStore,
  name: string,
  locs: readonly ChunkLoc[],
  keys: PackKeys,
  vaultId: Uint8Array,
  onChunk: (payload: Buffer, loc: ChunkLoc, index: number) => void | Promise<void>,
  opts: ReadChunksOptions = {},
): Promise<void> {
  const maxGap = opts.maxGap ?? 256 * 1024;
  const maxSpan = opts.maxSpan ?? 16 * 1024 * 1024;
  const key = packKey(name);
  for (const l of locs) {
    if (l.length < MIN_RECORD || l.length > MAX_RECORD)
      throw new FormatError(`${key}: record length ${l.length} out of range`);
  }
  const order = locs.map((_, i) => i).sort((a, b) => locs[a]!.offset - locs[b]!.offset);
  for (let i = 0; i < order.length;) {
    const first = locs[order[i]!]!;
    const start = first.offset;
    let end = first.offset + first.length;
    let j = i + 1;
    for (; j < order.length; j++) {
      const l = locs[order[j]!]!;
      const e = Math.max(end, l.offset + l.length);
      if (l.offset - end > maxGap || e - start > maxSpan) break;
      end = e;
    }
    const { body } = await store.getRange(key, { start, end });
    if (body.length !== end - start) throw new FormatError(`${key}: short read`);
    for (const k of order.slice(i, j)) {
      const l = locs[k]!;
      const record = body.subarray(l.offset - start, l.offset - start + l.length);
      await onChunk(openPackRecord(record, l, keys, vaultId), l, k);
    }
    i = j;
  }
}

/**
 * Reads chunks from one pack into memory (see `forEachChunk`). Returns the payloads in the order
 * of `locs`.
 */
export async function readChunks(
  store: ObjectStore,
  name: string,
  locs: readonly ChunkLoc[],
  keys: PackKeys,
  vaultId: Uint8Array,
  opts: ReadChunksOptions = {},
): Promise<Buffer[]> {
  const out: Buffer[] = new Array<Buffer>(locs.length);
  await forEachChunk(store, name, locs, keys, vaultId, (p, _l, i) => void (out[i] = p), opts);
  return out;
}

/** Reads every chunk of a pack through its trailer, keyed by "type:id hex" (index rebuild, check). */
export async function readWholePack(
  store: ObjectStore,
  name: string,
  keys: PackKeys,
  vaultId: Uint8Array,
): Promise<Map<string, Buffer>> {
  const { chunks } = await readPackTrailer(store, name, keys, vaultId);
  const payloads = await readChunks(store, name, chunks, keys, vaultId);
  return new Map(chunks.map((c, i) => [`${c.type}:${toHex(c.id)}`, payloads[i]!]));
}
