import { FormatError, UnsupportedError } from "../errors.js";
import {
  array,
  cborEncode,
  decodeBody,
  type CborMap,
  type Unversioned,
  withoutUndefined,
} from "./cbor.js";
import { EnvelopeType, MAX_PAYLOAD, MIN_ENVELOPE, isChunkType, paddedLength } from "./envelope.js";

/** The envelope types a pack record can hold (spec §8.1). */
export type ChunkType =
  typeof EnvelopeType.DataChunk | typeof EnvelopeType.TreePage | typeof EnvelopeType.ChunkList;

/** Where one record lies in a pack (spec §8.2 `chunk-loc`). */
export interface ChunkLoc {
  /** The chunk ID, 32 bytes. */
  id: Uint8Array;
  type: ChunkType;
  /** Byte offset of the record from the start of the pack. */
  offset: number;
  /** Byte length of the record: nonce and ciphertext. */
  length: number;
}

/** The decrypted trailer of a pack (spec §8.2). Unknown keys are preserved. */
export interface PackTrailer extends CborMap {
  v: 1;
  /** Every record, in pack order. */
  chunks: ChunkLoc[];
}

/** Bytes of the `trailerLen` field at the end of a pack. */
export const TRAILER_LEN_BYTES = 4;
/** A pack MUST NOT exceed this (spec §8.2). */
export const MAX_PACK_BYTES = 1024 * 1024 * 1024;
/** The shortest record: an envelope (§6.2 step 1) without its version and type bytes. */
export const MIN_RECORD = MIN_ENVELOPE - 2;
/**
 * The longest record: the largest chunk payload (8 MiB, stored uncompressed) with its flags byte
 * and 0x80 marker, padded (spec §6.1), plus the 24-byte nonce and 16-byte tag.
 */
export const MAX_RECORD =
  24 + paddedLength(EnvelopeType.DataChunk, MAX_PAYLOAD[EnvelopeType.DataChunk] + 2) + 16;
/** The longest trailer envelope a reader can accept: 16 MiB of payload, padded, plus overhead. */
const MAX_TRAILER_ENVELOPE = MAX_PAYLOAD[EnvelopeType.PackTrailer] * 2;

/**
 * Checks a `chunk-loc` (spec §8.2): `[id, type, offset, length]` with a 32-byte ID and a chunk type.
 * An unregistered type is UnsupportedError, a registered type that isn't a chunk FormatError
 * (spec §6.2 step 3).
 */
export function parseChunkLoc(x: unknown, where: string): ChunkLoc {
  if (!Array.isArray(x) || x.length !== 4)
    throw new FormatError(`${where}: chunk-loc must be an array of 4`);
  const [id, type, offset, length] = x as unknown[];
  if (!(id instanceof Uint8Array) || id.length !== 32)
    throw new FormatError(`${where}: chunk ID must be 32 bytes`);
  for (const [n, label] of [
    [type, "type"],
    [offset, "offset"],
    [length, "length"],
  ] as const) {
    if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0)
      throw new FormatError(`${where}: ${label} must be an unsigned integer`);
  }
  const t = type as number;
  if (!Object.hasOwn(MAX_PAYLOAD, t))
    throw new UnsupportedError(`${where}: unknown record type 0x${t.toString(16)}`);
  if (!isChunkType(t))
    throw new FormatError(`${where}: type 0x${t.toString(16)} is not a chunk type`);
  return { id, type: t as ChunkType, offset: offset as number, length: length as number };
}

export const chunkLocToCbor = (l: ChunkLoc): [Uint8Array, number, number, number] => [
  l.id,
  l.type,
  l.offset,
  l.length,
];

/**
 * Where the trailer of a pack of `packLength` bytes lies, from the pack's last 4 bytes
 * (`trailerLen`, spec §8.2). `recordsEnd` is where the records stop and the trailer starts.
 */
export function packTrailerSpan(
  packLength: number,
  trailerLen: Uint8Array,
): { recordsEnd: number; trailerEnd: number } {
  if (trailerLen.length !== TRAILER_LEN_BYTES) throw new FormatError("trailerLen is 4 bytes");
  if (packLength > MAX_PACK_BYTES) throw new FormatError("pack larger than 1 GiB");
  const len = Buffer.from(trailerLen.buffer, trailerLen.byteOffset, 4).readUInt32BE(0);
  const trailerEnd = packLength - TRAILER_LEN_BYTES;
  // A trailer is an envelope, so it is at least MIN_ENVELOPE; and the pack holds records too.
  if (len < MIN_ENVELOPE || len > MAX_TRAILER_ENVELOPE || len > trailerEnd - MIN_RECORD)
    throw new FormatError(`trailerLen ${len} doesn't fit in a pack of ${packLength} bytes`);
  return { recordsEnd: trailerEnd - len, trailerEnd };
}

/** Splits a whole pack held in memory into its trailer envelope and where the records end. */
export function splitPack(pack: Uint8Array): { trailer: Uint8Array; recordsEnd: number } {
  if (pack.length < TRAILER_LEN_BYTES) throw new FormatError("pack too short");
  const { recordsEnd, trailerEnd } = packTrailerSpan(
    pack.length,
    pack.subarray(pack.length - TRAILER_LEN_BYTES),
  );
  return { trailer: pack.subarray(recordsEnd, trailerEnd), recordsEnd };
}

/**
 * Parses a decrypted trailer payload (spec §8.2) and checks it against the pack: it lists at
 * least one record, and the records tile the pack from offset 0 to `recordsEnd`, where the trailer
 * starts, with no gaps or overlaps.
 */
export function parsePackTrailer(payload: Uint8Array, recordsEnd: number): PackTrailer {
  const m = decodeBody(payload, "pack trailer");
  const raw = array(m, "chunks");
  if (raw.length === 0) throw new FormatError("pack trailer lists no records");
  const chunks = raw.map((x, i) => parseChunkLoc(x, `chunks[${i}]`));
  checkTiling(chunks, recordsEnd);
  return { ...m, v: 1, chunks };
}

function checkTiling(chunks: readonly ChunkLoc[], recordsEnd: number): void {
  let next = 0;
  for (const [i, c] of chunks.entries()) {
    if (c.offset !== next)
      throw new FormatError(`chunks[${i}]: records must follow each other with no gap or overlap`);
    if (c.length < MIN_RECORD) throw new FormatError(`chunks[${i}]: record too short`);
    next = c.offset + c.length;
    if (next > recordsEnd) throw new FormatError(`chunks[${i}]: record runs into the trailer`);
  }
  if (next !== recordsEnd) throw new FormatError("records don't reach the trailer");
}

/**
 * Encodes a trailer payload. Throws FormatError for a trailer readers would reject, so `recordsEnd`
 * (the total length of the records) is checked as a reader would.
 */
export function encodePackTrailer(t: Unversioned<PackTrailer>, recordsEnd: number): Buffer {
  if (t.chunks.length === 0) throw new FormatError("pack trailer lists no records");
  t.chunks.forEach((c, i) => parseChunkLoc(chunkLocToCbor(c), `chunks[${i}]`));
  checkTiling(t.chunks, recordsEnd);
  return cborEncode({ ...withoutUndefined(t), v: 1, chunks: t.chunks.map(chunkLocToCbor) });
}
