/** Packs (spec §8.2): the trailer, and reading records out of a pack. */
import { body, bstr, list, toHex, uint } from "./encoding.js";
import {
  CHUNK_TYPES,
  MAX_PAYLOAD,
  MIN_ENVELOPE,
  isRegisteredType,
  openEnvelope,
  openRecord,
} from "./envelope.js";
import { FormatError, UnsupportedError } from "./errors.js";
import type { Keys } from "./keys.js";

/** A pack MUST NOT exceed 1 GiB (spec §8.2). */
export const MAX_PACK = 2 ** 30;
/** A record is an envelope less its first two bytes, so this is the shortest one can be. */
export const MIN_RECORD = MIN_ENVELOPE - 2;
/** The longest trailer envelope worth reading: its 16 MiB payload limit, padded, and then some. */
export const MAX_TRAILER = 2 * MAX_PAYLOAD[0x20]!;

/** Where one record lies in a pack (`chunk-loc`). */
export interface Loc {
  id: Uint8Array;
  type: number;
  offset: number;
  length: number;
}

/** The S3 key of the pack with this name (hex). */
export const packKey = (nameHex: string): string => `packs/${nameHex.slice(0, 2)}/${nameHex}`;

/**
 * A `chunk-loc`. Its type must be a chunk type: an unregistered one is UnsupportedError and any
 * other registered type FormatError, as §6.2 step 3 would rule when the record is opened. Where
 * it lies is checked once every chunk-loc of the list has parsed, so an unknown type anywhere in
 * the list wins over a bad offset or length.
 */
export function parseLoc(x: unknown, what: string): Loc {
  const l = list(x, what);
  if (l.length !== 4) throw new FormatError(`${what}: chunk-loc must have 4 items`);
  const id = bstr(l[0], 32, `${what} id`);
  const type = uint(l[1], `${what} type`);
  const offset = uint(l[2], `${what} offset`);
  const length = uint(l[3], `${what} length`);
  if (!isRegisteredType(type))
    throw new UnsupportedError(`${what}: record type 0x${type.toString(16)}`);
  if (!CHUNK_TYPES.has(type))
    throw new FormatError(`${what}: 0x${type.toString(16)} is not a chunk type`);
  return { id, type, offset, length };
}

/**
 * From a pack's size and its last four bytes (`trailerLen`): where the records end and the trailer
 * starts. The trailer must be at least an envelope, and leave room for at least one record.
 */
export function trailerSpan(
  packSize: number,
  last4: Uint8Array,
): { recordsEnd: number; trailerEnd: number } {
  if (packSize > MAX_PACK) throw new FormatError("pack over 1 GiB");
  if (packSize < 4 || last4.length !== 4) throw new FormatError("pack too short");
  const len = Buffer.from(last4).readUInt32BE(0);
  const trailerEnd = packSize - 4;
  const recordsEnd = trailerEnd - len;
  if (len < MIN_ENVELOPE || len > MAX_TRAILER || recordsEnd < MIN_RECORD)
    throw new FormatError(`trailerLen ${len} doesn't fit a pack of ${packSize} bytes`);
  return { recordsEnd, trailerEnd };
}

/**
 * The trailer payload: every record, in pack order, filling the pack from offset 0 up to the
 * trailer at `recordsEnd` with no gap or overlap (spec §8.2).
 */
export function parseTrailer(payload: Uint8Array, recordsEnd: number): Loc[] {
  const t = body(payload, "trailer");
  const raw = list(t.chunks, "trailer chunks");
  if (raw.length === 0) throw new FormatError("trailer lists no records");
  const locs = raw.map((x, i) => parseLoc(x, `trailer chunks[${i}]`));
  let end = 0;
  for (const loc of locs) {
    if (loc.offset !== end) throw new FormatError("records leave a gap or overlap");
    if (loc.length < MIN_RECORD) throw new FormatError("a record shorter than an envelope");
    end = loc.offset + loc.length;
    if (end > recordsEnd) throw new FormatError("a record runs into the trailer");
  }
  if (end !== recordsEnd) throw new FormatError("bytes before the trailer");
  return locs;
}

/** Opens a pack's trailer envelope, bound to the pack's S3 key. */
export function openTrailer(
  envelope: Uint8Array,
  key: string,
  recordsEnd: number,
  keys: Keys,
  vaultId: Uint8Array,
): Loc[] {
  return parseTrailer(
    openEnvelope({ envelope, expectedType: 0x20, key: keys.meta, vaultId, name: key }),
    recordsEnd,
  );
}

/** Opens one record: data chunks under the data key, tree pages and chunk lists under meta. */
export function openChunk(
  record: Uint8Array,
  loc: Pick<Loc, "id" | "type">,
  keys: Keys,
  vaultId: Uint8Array,
): Buffer {
  return openRecord(record, loc.type, {
    key: loc.type === 0x10 ? keys.data : keys.meta,
    vaultId,
    name: `chunk/${toHex(loc.id)}`,
    chunkIdKey: keys.chunkId,
  });
}

/** Reads a whole pack held in memory: every record, opened, keyed by "type:id". */
export function readPack(
  pack: Uint8Array,
  key: string,
  keys: Keys,
  vaultId: Uint8Array,
): Map<string, Buffer> {
  const p = Buffer.from(pack.buffer, pack.byteOffset, pack.length);
  const { recordsEnd, trailerEnd } = trailerSpan(p.length, p.subarray(Math.max(0, p.length - 4)));
  const locs = openTrailer(p.subarray(recordsEnd, trailerEnd), key, recordsEnd, keys, vaultId);
  const chunks = new Map<string, Buffer>();
  for (const loc of locs)
    chunks.set(
      `${loc.type}:${toHex(loc.id)}`,
      openChunk(p.subarray(loc.offset, loc.offset + loc.length), loc, keys, vaultId),
    );
  return chunks;
}
