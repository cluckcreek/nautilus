/** The object envelope (spec §6): opening, padding, bounded decompression, chunk binding. */
import { zstdDecompressSync } from "node:zlib";
import sodium from "sodium-native";
import { fromHex } from "./encoding.js";
import { AuthError, FormatError, UnsupportedError } from "./errors.js";
import { chunkId } from "./keys.js";

/** The registered types (spec §6.3) and the most payload each may carry (§6.2 step 6). */
export const MAX_PAYLOAD: Readonly<Record<number, number>> = {
  0x01: 32,
  0x02: 1 << 20,
  0x10: 8 << 20,
  0x11: 4 << 20,
  0x12: 4 << 20,
  0x20: 16 << 20,
  0x30: 64 << 20,
  0x40: 1 << 20,
  0x50: 16 << 20,
  0x60: 16 << 20,
  0x70: 1 << 20,
  0x80: 4 << 10,
};
export const isRegisteredType = (t: number): boolean => Object.hasOwn(MAX_PAYLOAD, t);
/** Chunk types: data, tree page, chunk list (spec §8.1). */
export const CHUNK_TYPES: ReadonlySet<number> = new Set([0x10, 0x11, 0x12]);
/** The shortest envelope §6.2 step 1 lets through. */
export const MIN_ENVELOPE = 2 + 24 + 16 + 1;

/**
 * One zstd frame and nothing else (spec §6.1), within the size and window limits of §6.2 step 6.
 * Parses the frame's structure by hand (RFC 8878 §3.1.1) before decompressing, and decompresses
 * with Node's own zstd rather than the binding core uses, so the two can disagree.
 */
export function decompressBounded(frame: Buffer, max: number): Buffer {
  let pos = 0;
  const take = (n: number): Buffer => {
    if (pos + n > frame.length) throw new FormatError("zstd: truncated frame");
    pos += n;
    return frame.subarray(pos - n, pos);
  };
  if (take(4).readUInt32LE() !== 0xfd2fb528) throw new FormatError("zstd: not a frame");
  const descriptor = take(1)[0]!;
  if (descriptor & 0x08) throw new FormatError("zstd: reserved bit set");
  if (descriptor & 0x03) throw new FormatError("zstd: dictionary ID");
  const singleSegment = (descriptor & 0x20) !== 0;
  let window = 0n;
  if (!singleSegment) {
    const w = take(1)[0]!;
    const base = 1n << BigInt(10 + (w >> 3));
    window = base + (base / 8n) * BigInt(w & 7);
  }
  const sizeBytes = [singleSegment ? 1 : 0, 2, 4, 8][descriptor >> 6]!;
  if (sizeBytes > 0) {
    const raw = Buffer.alloc(8);
    take(sizeBytes).copy(raw);
    const size = raw.readBigUInt64LE() + (sizeBytes === 2 ? 256n : 0n);
    if (size > BigInt(max)) throw new FormatError("zstd: content size exceeds limit");
    if (singleSegment) window = size;
  }
  const windowLimit = 2 ** Math.max(10, Math.ceil(Math.log2(max)));
  if (window > BigInt(windowLimit)) throw new FormatError("zstd: window exceeds limit");
  for (let last = false; !last;) {
    const header = take(3).readUIntLE(0, 3);
    last = (header & 1) === 1;
    const type = (header >> 1) & 3;
    if (type === 3) throw new FormatError("zstd: reserved block type");
    take(type === 1 ? 1 : header >> 3); // an RLE block stores one byte
  }
  if (descriptor & 0x04) take(4); // checksum
  if (pos !== frame.length) throw new FormatError("zstd: bytes after the frame");
  try {
    return zstdDecompressSync(frame, { maxOutputLength: max });
  } catch (e) {
    throw new FormatError(`zstd: ${(e as Error).message}`);
  }
}

export interface OpenArgs {
  envelope: Uint8Array;
  expectedType: number;
  key: Uint8Array;
  vaultId: Uint8Array;
  name: string;
  /** For chunk types: the chunk-ID key, to check the payload hash against the name. */
  chunkIdKey?: Uint8Array;
}

/** Opens an envelope following spec §6.2, step by step. */
export function openEnvelope(a: OpenArgs): Buffer {
  const env = Buffer.from(a.envelope);
  // 1. length
  if (env.length < MIN_ENVELOPE) throw new FormatError("envelope too short");
  // 2. version
  if (env[0] !== 0x01) throw new UnsupportedError(`envelope version ${env[0]}`);
  // 3. type
  const type = env[1]!;
  if (!isRegisteredType(type)) throw new UnsupportedError(`envelope type 0x${type.toString(16)}`);
  if (type !== a.expectedType) throw new FormatError(`type 0x${type.toString(16)} not valid here`);
  // 4. AEAD
  const name = Buffer.from(a.name, "utf8");
  const nameLen = Buffer.alloc(2);
  nameLen.writeUInt16BE(name.length);
  const aad = Buffer.concat([
    Buffer.from("nautilus", "ascii"),
    env.subarray(0, 2),
    Buffer.from(a.vaultId),
    nameLen,
    name,
  ]);
  const nonce = env.subarray(2, 26);
  const ct = env.subarray(26);
  const pt = Buffer.alloc(ct.length - 16);
  try {
    sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(pt, null, ct, aad, nonce, Buffer.from(a.key));
  } catch {
    throw new AuthError("authentication failed");
  }
  // 5. padding + flags
  let end = pt.length;
  while (end > 0 && pt[end - 1] === 0x00) end--;
  if (end === 0 || pt[end - 1] !== 0x80) throw new FormatError("missing padding marker");
  const padding = pt.length - (end - 1);
  if (padding > 4096 && padding > pt.length / 16) throw new FormatError("padding too long");
  const framed = pt.subarray(0, end - 1);
  if (framed.length < 1) throw new FormatError("missing flags byte");
  const flags = framed[0]!;
  if (flags & ~0x01) throw new FormatError("reserved flag bits set");
  // 6. decompression with limit
  const max = MAX_PAYLOAD[type]!;
  let payload: Buffer;
  try {
    payload =
      flags & 1 ? decompressBounded(framed.subarray(1), max) : Buffer.from(framed.subarray(1));
  } finally {
    sodium.sodium_memzero(pt); // the payload is a copy; don't leave plaintext behind
  }
  if (payload.length > max) throw new FormatError("payload exceeds limit");
  // Chunk binding: payload hash must match the chunk ID in the name (spec §8.1).
  if (CHUNK_TYPES.has(type)) {
    const m = /^chunk\/([0-9a-f]{64})$/.exec(a.name);
    if (!m || !a.chunkIdKey) throw new FormatError("chunk name");
    if (!chunkId(a.chunkIdKey, type, payload).equals(fromHex(m[1]!)))
      throw new AuthError("chunk ID mismatch");
  }
  return payload;
}

/** Opens a pack record (spec §8.2): the envelope of a chunk without its first two bytes. */
export function openRecord(
  record: Uint8Array,
  type: number,
  a: Omit<OpenArgs, "envelope" | "expectedType">,
): Buffer {
  const envelope = Buffer.concat([Buffer.from([0x01, type]), record]);
  // Only chunks are stored as records; §6.2 step 3 sorts out any other type.
  return openEnvelope({
    ...a,
    envelope,
    expectedType: type === 0x11 || type === 0x12 ? type : 0x10,
  });
}
