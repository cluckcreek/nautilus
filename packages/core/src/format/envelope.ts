import sodium from "sodium-native";
import { compress } from "zstd-napi";
import binding from "zstd-napi/binding.js";
import { AuthError, FormatError, UnsupportedError } from "../errors.js";
import { chunkId } from "../crypto/hash.js";
import type { SecretKey } from "../crypto/secret.js";
import { u16be } from "./encoding.js";

export const ENVELOPE_VERSION = 0x01;

/** Envelope type registry (spec §6.3). */
export const EnvelopeType = {
  KeySlot: 0x01,
  VaultBody: 0x02,
  DataChunk: 0x10,
  TreePage: 0x11,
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
  [EnvelopeType.PackTrailer]: 16 * MiB,
  [EnvelopeType.Index]: 64 * MiB,
  [EnvelopeType.Snapshot]: 1 * MiB,
  [EnvelopeType.SyncJournal]: 16 * MiB,
  [EnvelopeType.AuditSegment]: 16 * MiB,
  [EnvelopeType.SearchManifest]: 1 * MiB,
  [EnvelopeType.Lock]: 4 * KiB,
};

const isKnownType = (t: number): t is EnvelopeType => Object.hasOwn(MAX_PAYLOAD, t);
const isChunkType = (t: number) => t === EnvelopeType.DataChunk || t === EnvelopeType.TreePage;

const HEADER = 2;
const NONCE = 24;
const TAG = 16;
/** Smallest acceptable envelope (spec §6.2 step 1). */
export const MIN_ENVELOPE = HEADER + NONCE + TAG + 1;
const MAX_PADDING = 4096;
const FLAG_ZSTD = 0x01;
const MAGIC = Buffer.from("nautilus", "ascii");

/** Writer block sizes (spec §6.1): 64 for chunks and key slots, 1024 for everything else. */
const blockSizeFor = (type: EnvelopeType) =>
  isChunkType(type) || type === EnvelopeType.KeySlot ? 64 : 1024;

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
    const z = compress(Buffer.from(o.payload.buffer, o.payload.byteOffset, o.payload.length));
    if (z.length < o.payload.length) {
      flags = FLAG_ZSTD;
      body = z;
    }
  }
  const block = blockSizeFor(o.type);
  const unpadded = 1 + body.length;
  const plaintext = Buffer.alloc(unpadded + (block - (unpadded % block)));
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
  if (o.type === EnvelopeType.KeySlot) sodium.sodium_memzero(plaintext);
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
    if (plaintext.length - (end - 1) > MAX_PADDING) throw new FormatError("padding too long");
    if (end - 1 < 1) throw new FormatError("missing flags byte");
    const flags = plaintext[0]!;
    if (flags & ~FLAG_ZSTD) throw new FormatError("reserved flag bits set");
    const body = plaintext.subarray(1, end - 1);
    // 6. Bounded decompression.
    const max = MAX_PAYLOAD[type];
    const payload = flags & FLAG_ZSTD ? decompressBounded(body, max) : Buffer.from(body);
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

const OUT_STEP = binding.dStreamOutSize();

/**
 * Decompresses exactly one zstd frame, failing as soon as output passes `max`
 * (spec §6.2 step 6), so a small frame can't make us allocate gigabytes.
 */
function decompressBounded(frame: Buffer, max: number): Buffer {
  const dctx = new binding.DCtx();
  const parts: Buffer[] = [];
  let total = 0;
  let pos = 0;
  const out = Buffer.alloc(Math.min(OUT_STEP, max + 1));
  for (;;) {
    let ret: number, produced: number, consumed: number;
    try {
      [ret, produced, consumed] = dctx.decompressStream(out, frame.subarray(pos));
    } catch (e) {
      throw new FormatError(`invalid zstd frame: ${(e as Error).message}`, { cause: e });
    }
    pos += consumed;
    total += produced;
    if (total > max) throw new FormatError("decompressed payload exceeds the limit for its type");
    if (produced > 0) parts.push(Buffer.from(out.subarray(0, produced)));
    if (ret === 0) break; // frame complete
    if (produced === 0 && consumed === 0) throw new FormatError("truncated zstd frame");
  }
  if (pos !== frame.length) throw new FormatError("trailing bytes after zstd frame");
  return Buffer.concat(parts, total);
}
