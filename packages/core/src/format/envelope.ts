import sodium from "sodium-native";
import { AuthError, FormatError, UnsupportedError } from "../errors.js";
import { chunkId } from "../crypto/hash.js";
import type { SecretKey } from "../crypto/secret.js";
import { u16be } from "./encoding.js";
import { zstdCompress, zstdDecompressBounded } from "./zstd.js";

export const ENVELOPE_VERSION = 0x01;

/** Envelope type registry (spec §6.3). */
export const EnvelopeType = {
  KeySlot: 0x01,
  VaultBody: 0x02,
  DataChunk: 0x10,
  TreePage: 0x11,
  ChunkList: 0x12,
  PackTrailer: 0x20,
  Index: 0x30,
  Snapshot: 0x40,
  SyncJournal: 0x50,
  AuditSegment: 0x60,
  SearchManifest: 0x70,
  Lock: 0x80,
} as const;
export type EnvelopeType = (typeof EnvelopeType)[keyof typeof EnvelopeType];

const KiB = 1024;
const MiB = 1024 * KiB;

/** Maximum payload per type, after decompression (spec §6.3). */
export const MAX_PAYLOAD: Readonly<Record<EnvelopeType, number>> = {
  [EnvelopeType.KeySlot]: 32,
  [EnvelopeType.VaultBody]: 1 * MiB,
  [EnvelopeType.DataChunk]: 8 * MiB,
  [EnvelopeType.TreePage]: 4 * MiB,
  [EnvelopeType.ChunkList]: 4 * MiB,
  [EnvelopeType.PackTrailer]: 16 * MiB,
  [EnvelopeType.Index]: 64 * MiB,
  [EnvelopeType.Snapshot]: 1 * MiB,
  [EnvelopeType.SyncJournal]: 16 * MiB,
  [EnvelopeType.AuditSegment]: 16 * MiB,
  [EnvelopeType.SearchManifest]: 1 * MiB,
  [EnvelopeType.Lock]: 4 * KiB,
};

const isKnownType = (t: number): t is EnvelopeType => Object.hasOwn(MAX_PAYLOAD, t);
/** The types stored as pack records, named by the hash of their content (spec §8.1). */
export const isChunkType = (t: number): boolean =>
  t === EnvelopeType.DataChunk || t === EnvelopeType.TreePage || t === EnvelopeType.ChunkList;

const HEADER = 2;
const NONCE = 24;
const TAG = 16;
/** Smallest acceptable envelope (spec §6.2 step 1). */
export const MIN_ENVELOPE = HEADER + NONCE + TAG + 1;
/** Padding a reader always accepts; beyond it, at most 1/16 of the plaintext (spec §6.1). */
const MIN_PADDING_LIMIT = 4096;
const FLAG_ZSTD = 0x01;
const MAGIC = Buffer.from("nautilus", "ascii");

/**
 * The padded plaintext length for `len` bytes of flags, body and the 0x80 marker (spec §6.1).
 * Key slots are always 64 bytes. Everything else is padded so that nonce, ciphertext and tag
 * together are a multiple of 1 KiB or, from 32 KiB, of the Padmé granularity 2^(E-S), which hides
 * the length to within about 6%. Counting the nonce and tag keeps a pack's size from giving away
 * how many records it holds.
 */
export function paddedLength(type: EnvelopeType, len: number): number {
  if (type === EnvelopeType.KeySlot) return Math.ceil(len / 64) * 64;
  const L = len + NONCE + TAG;
  const E = 31 - Math.clz32(L); // floor(log2 L)
  const S = 32 - Math.clz32(E); // floor(log2 E) + 1
  const g = Math.max(1024, 2 ** (E - S));
  return Math.ceil(L / g) * g - NONCE - TAG;
}

function aad(version: number, type: number, vaultId: Uint8Array, name: string): Buffer {
  if (vaultId.length !== 16) throw new FormatError("vault ID must be 16 bytes");
  const n = Buffer.from(name, "utf8");
  if (n.length > 0xffff) throw new FormatError("binding name too long");
  return Buffer.concat([MAGIC, Buffer.from([version, type]), vaultId, u16be(n.length), n]);
}

export interface SealOptions {
  type: EnvelopeType;
  key: SecretKey;
  vaultId: Uint8Array;
  /** Binding name (spec §6.3), e.g. the object's S3 key or `chunk/<id hex>`. */
  name: string;
  payload: Uint8Array;
  /**
   * `"auto"` (default) compresses when that makes the body smaller; `false` never compresses.
   * Key slots are never compressed.
   */
  compress?: "auto" | false;
}

export function sealEnvelope(o: SealOptions): Buffer {
  if (!isKnownType(o.type))
    throw new UnsupportedError(`envelope type 0x${(o.type as number).toString(16)}`);
  if (o.payload.length > MAX_PAYLOAD[o.type]) {
    throw new FormatError(
      `payload of ${o.payload.length} bytes exceeds the limit for type 0x${o.type.toString(16)}`,
    );
  }
  let flags = 0;
  let body: Uint8Array = o.payload;
  if (o.compress !== false && o.type !== EnvelopeType.KeySlot && o.payload.length >= 64) {
    const z = zstdCompress(o.payload);
    if (z.length < o.payload.length) {
      flags = FLAG_ZSTD;
      body = z;
    }
  }
  const unpadded = 1 + body.length;
  const plaintext = Buffer.alloc(paddedLength(o.type, unpadded + 1));
  plaintext[0] = flags;
  plaintext.set(body, 1);
  plaintext[unpadded] = 0x80;

  const nonce = Buffer.alloc(NONCE);
  sodium.randombytes_buf(nonce);
  const out = Buffer.alloc(HEADER + NONCE + plaintext.length + TAG);
  out[0] = ENVELOPE_VERSION;
  out[1] = o.type;
  nonce.copy(out, HEADER);
  sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    out.subarray(HEADER + NONCE),
    plaintext,
    aad(ENVELOPE_VERSION, o.type, o.vaultId, o.name),
    null,
    nonce,
    o.key.bytes,
  );
  if (o.type === EnvelopeType.KeySlot || o.type === EnvelopeType.VaultBody) {
    // These carry keys: the VK, and the private keys of file requests.
    sodium.sodium_memzero(plaintext);
    if (flags & FLAG_ZSTD) sodium.sodium_memzero(body as Buffer);
  }
  return out;
}

export interface OpenOptions {
  /** The type valid at this location; anything else is a FormatError (spec §6.2 step 3). */
  expectedType: EnvelopeType;
  key: SecretKey;
  vaultId: Uint8Array;
  name: string;
  /** Required for chunk types: the payload hash is checked against the ID in `name` (spec §8.1). */
  chunkIdKey?: SecretKey;
}

/** Opens an envelope, running the checks of spec §6.2 in order. Returns the payload. */
export function openEnvelope(envelope: Uint8Array, o: OpenOptions): Buffer {
  const env = Buffer.from(envelope.buffer, envelope.byteOffset, envelope.length);
  // 1. Length.
  if (env.length < MIN_ENVELOPE) throw new FormatError("envelope too short");
  // 2. Version.
  const version = env[0]!;
  if (version !== ENVELOPE_VERSION) throw new UnsupportedError(`envelope version ${version}`);
  // 3. Type.
  const type = env[1]!;
  if (!isKnownType(type)) throw new UnsupportedError(`envelope type 0x${type.toString(16)}`);
  if (type !== o.expectedType) {
    throw new FormatError(
      `envelope type 0x${type.toString(16)} is not valid here (expected 0x${o.expectedType.toString(16)})`,
    );
  }
  // 4. AEAD.
  const nonce = env.subarray(HEADER, HEADER + NONCE);
  const ct = env.subarray(HEADER + NONCE);
  const plaintext = Buffer.alloc(ct.length - TAG);
  try {
    sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      plaintext,
      null,
      ct,
      aad(version, type, o.vaultId, o.name),
      nonce,
      o.key.bytes,
    );
  } catch {
    throw new AuthError(`authentication failed for ${o.name}`);
  }
  try {
    // 5. Padding and flags.
    let end = plaintext.length;
    while (end > 0 && plaintext[end - 1] === 0x00) end--;
    if (end === 0 || plaintext[end - 1] !== 0x80) throw new FormatError("invalid padding");
    if (plaintext.length - (end - 1) > Math.max(MIN_PADDING_LIMIT, plaintext.length / 16))
      throw new FormatError("padding too long");
    if (end - 1 < 1) throw new FormatError("missing flags byte");
    const flags = plaintext[0]!;
    if (flags & ~FLAG_ZSTD) throw new FormatError("reserved flag bits set");
    const body = plaintext.subarray(1, end - 1);
    // 6. Bounded decompression.
    const max = MAX_PAYLOAD[type];
    const payload = flags & FLAG_ZSTD ? zstdDecompressBounded(body, max) : Buffer.from(body);
    if (payload.length > max) throw new FormatError("payload exceeds the limit for its type");
    // Chunk binding (spec §8.1).
    if (isChunkType(type)) {
      const m = /^chunk\/([0-9a-f]{64})$/.exec(o.name);
      if (!m) throw new FormatError("chunk binding name must be chunk/<64 hex>");
      if (!o.chunkIdKey) throw new FormatError("chunkIdKey is required to open a chunk");
      const actual = chunkId(o.chunkIdKey, type, payload);
      if (!sodium.sodium_memcmp(actual, Buffer.from(m[1]!, "hex")))
        throw new AuthError("chunk ID mismatch");
    }
    return payload;
  } finally {
    // The caller gets its own copy; scrub the working buffer (key slots carry the VK).
    sodium.sodium_memzero(plaintext);
  }
}

/**
 * Seals a chunk as a pack stores it (spec §8.2): an envelope without its two header bytes, so a
 * pack's bytes don't show where records begin. The trailer and index carry the type.
 */
export function sealRecord(o: SealOptions): Buffer {
  if (!isChunkType(o.type)) throw new FormatError("only chunks are stored as pack records");
  return sealEnvelope(o).subarray(HEADER);
}

/** Opens a pack record: puts the header back, so the AEAD checks the type, and opens it. */
export function openRecord(record: Uint8Array, o: OpenOptions): Buffer {
  if (!isChunkType(o.expectedType)) throw new FormatError("only chunks are stored as pack records");
  return openEnvelope(Buffer.concat([Buffer.from([ENVELOPE_VERSION, o.expectedType]), record]), o);
}
