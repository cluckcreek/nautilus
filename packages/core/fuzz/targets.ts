/**
 * Fuzz targets for every parser that reads untrusted bytes (spec §3, §5.4, §6.2, §7, §8–§11.4).
 *
 * Each target takes raw input and returns whether the parser accepted it. Rejection must be
 * one of the format's typed errors (FormatError, AuthError, UnsupportedError). Anything else is a bug: an untyped
 * throw (TypeError, RangeError), a hang, or a broken invariant (InvariantError).
 *
 * The same functions run three ways:
 *  - Jazzer.js, coverage-guided: `pnpm fuzz <target>` (60 s per target on PRs, 1 h nightly);
 *  - fast-check, on random and structured input, in every test run (test/properties/);
 *  - the checked-in corpus, replayed by test/fuzz-corpus.test.ts.
 */
import { isDeepStrictEqual } from "node:util";
import sodium from "sodium-native";
import {
  AuthError,
  cborDecode,
  cborEncode,
  checkArgon2Params,
  chunkBindingName,
  chunkId,
  encodeChunkList,
  encodeIndexFile,
  encodeLock,
  encodePackTrailer,
  encodeSnapshot,
  encodeTreePage,
  encodeVaultBody,
  EnvelopeType,
  FormatError,
  fromB64u,
  fromHex,
  isChunkType,
  MAX_PAYLOAD,
  nameBytes,
  openEnvelope,
  packTrailerSpan,
  parseChunkList,
  parseIndexFile,
  parseLock,
  parsePackTrailer,
  parsePassphraseKdf,
  parseSnapshot,
  parseTreePage,
  parseVaultBody,
  recoveryKeyToWords,
  SecretKey,
  sealEnvelope,
  slotHash,
  toB64u,
  toHex,
  UnsupportedError,
  VaultDocument,
  wordsToRecoveryKey,
} from "@nautilus/core";

/** A broken invariant: the parser accepted input but misbehaved afterwards. Always a bug. */
export class InvariantError extends Error {
  override name = "InvariantError";
}

export const isTypedError = (e: unknown): boolean =>
  e instanceof FormatError || e instanceof AuthError || e instanceof UnsupportedError;

/** Runs a parser: its value, or undefined if it rejected the input with a typed error. */
function attempt<T>(fn: () => T): { value: T } | undefined {
  try {
    return { value: fn() };
  } catch (e) {
    if (isTypedError(e)) return undefined;
    throw e;
  }
}

function check(cond: boolean, msg: string): asserts cond {
  if (!cond) throw new InvariantError(msg);
}

// Fixed keys and binding, so the fuzzer can learn (and the corpus can hold) authentic envelopes.
export const FUZZ_KEY = SecretKey.from(Buffer.alloc(32, 0x4b));
export const FUZZ_CHUNK_ID_KEY = SecretKey.from(Buffer.alloc(32, 0x43));
export const FUZZ_VAULT_ID = Buffer.alloc(16, 0x56);
export const FUZZ_TYPES: readonly EnvelopeType[] = Object.values(EnvelopeType);
const FUZZ_NAME = "fuzz/object";

/** The binding name for an envelope of `type` holding `payload`; chunks are bound to its ID. */
export function fuzzName(type: EnvelopeType, payload: Uint8Array): string {
  return isChunkType(type)
    ? chunkBindingName(chunkId(FUZZ_CHUNK_ID_KEY, type, payload))
    : FUZZ_NAME;
}

const openOpts = (type: EnvelopeType, name: string) => ({
  expectedType: type,
  key: FUZZ_KEY,
  vaultId: FUZZ_VAULT_ID,
  name,
  chunkIdKey: FUZZ_CHUNK_ID_KEY,
});

/**
 * Encrypts `plaintext` exactly as given, bypassing the writer's framing, so the fuzzer can
 * reach the post-AEAD checks (padding, flags, zstd, size, chunk binding) with input an
 * implementation bug or a key holder could produce. AAD per spec §6.1, rebuilt here
 * independently of core.
 */
export function sealPlaintext(type: number, name: string, plaintext: Uint8Array): Buffer {
  const n = Buffer.from(name, "utf8");
  const len = Buffer.alloc(2);
  len.writeUInt16BE(n.length);
  const aad = Buffer.concat([
    Buffer.from("nautilus"),
    Buffer.from([1, type]),
    FUZZ_VAULT_ID,
    len,
    n,
  ]);
  const nonce = Buffer.alloc(24, 0x4e); // fixed: deterministic seeds; the key is test-only
  const out = Buffer.alloc(2 + 24 + plaintext.length + 16);
  out[0] = 1;
  out[1] = type;
  nonce.copy(out, 2);
  sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    out.subarray(26),
    Buffer.from(plaintext),
    aad,
    null,
    nonce,
    FUZZ_KEY.bytes,
  );
  return out;
}

/** What must hold for any payload openEnvelope returns. */
function checkPayload(type: EnvelopeType, payload: Buffer): void {
  check(payload.length <= MAX_PAYLOAD[type], `payload of ${payload.length} bytes over the limit`);
  const name = fuzzName(type, payload);
  for (const compress of ["auto", false] as const) {
    const env = sealEnvelope({
      type,
      key: FUZZ_KEY,
      vaultId: FUZZ_VAULT_ID,
      name,
      payload,
      compress,
    });
    check(openEnvelope(env, openOpts(type, name)).equals(payload), "re-seal does not round-trip");
  }
}

/**
 * Input framing shared by the envelope targets: one byte choosing the type; for chunk types,
 * the 32-byte chunk ID the envelope is bound to (spec §8.1); then the rest.
 */
export function frameEnvelopeInput(
  type: EnvelopeType,
  chunkIdBytes: Uint8Array | undefined,
  rest: Uint8Array,
): Buffer {
  const head = Buffer.from([FUZZ_TYPES.indexOf(type)]);
  return Buffer.concat(isChunkType(type) ? [head, chunkIdBytes!, rest] : [head, rest]);
}

function unframe(data: Buffer): { type: EnvelopeType; name: string; rest: Buffer } | undefined {
  if (data.length < 1) return undefined;
  const type = FUZZ_TYPES[data[0]! % FUZZ_TYPES.length]!;
  if (!isChunkType(type)) return { type, name: FUZZ_NAME, rest: data.subarray(1) };
  if (data.length < 33) return undefined;
  return { type, name: chunkBindingName(data.subarray(1, 33)), rest: data.subarray(33) };
}

/** Input: framing (above), then the envelope, opened under the fuzz key. */
export function envelope(data: Buffer): boolean {
  const f = unframe(data);
  if (!f) return false;
  const r = attempt(() => openEnvelope(f.rest, openOpts(f.type, f.name)));
  if (r) checkPayload(f.type, r.value);
  return !!r;
}

/**
 * Input: framing (above), then a plaintext that is sealed authentically and opened. Reaches
 * everything after the AEAD check: padding, flags, zstd, size limits and chunk binding.
 */
export function envelopePlaintext(data: Buffer): boolean {
  const f = unframe(data);
  if (!f) return false;
  const env = sealPlaintext(f.type, f.name, f.rest);
  const r = attempt(() => openEnvelope(env, openOpts(f.type, f.name)));
  if (r) checkPayload(f.type, r.value);
  return !!r;
}

/** Strict deterministic CBOR (spec §3): anything accepted re-encodes to the same bytes. */
export function cbor(data: Buffer): boolean {
  const r = attempt(() => cborDecode(data));
  if (!r) return false;
  check(cborEncode(r.value).equals(data), "accepted CBOR does not re-encode identically");
  check(isDeepStrictEqual(cborDecode(cborEncode(r.value)), r.value), "decode is not stable");
  return true;
}

/** The vault body (spec §7.3): accepted bodies re-encode byte-identically, unknown keys kept. */
export function vaultBody(data: Buffer): boolean {
  const r = attempt(() => parseVaultBody(data));
  if (!r) return false;
  check(encodeVaultBody(r.value).equals(data), "accepted body does not re-encode identically");
  return true;
}

/**
 * vault.json (spec §7.1, §7.2): accepted documents serialize stably, and every operation a
 * writer performs on them either works or fails with a typed error.
 */
export function vaultJson(data: Buffer): boolean {
  const r = attempt(() => VaultDocument.parse(data));
  if (!r) return false;
  const doc = r.value;
  check(doc.vaultId.length === 16, "vaultId is not 16 bytes");
  void doc.body;
  const once = doc.serialize();
  check(VaultDocument.parse(once).serialize().equals(once), "serialize is not stable");

  for (const slot of doc.keySlots) {
    check(slotHash(slot).length === 32, "a slot can't be hashed");
    if (slot.type !== "passphrase") continue;
    const kdf = attempt(() => parsePassphraseKdf(slot));
    if (kdf) attempt(() => checkArgon2Params(kdf.value.params));
  }
  // The writes changePassphrase and updateBody make.
  const unused = ["AAAAAAAAAAA", "AAAAAAAAAAE"].find(
    (id) => !doc.keySlots.some((s) => s.id === id),
  )!;
  const slot = { id: unused, type: "passphrase", wrappedKey: toB64u(Buffer.alloc(75)) };
  const replaced = doc.withSlotsReplaced("passphrase", slot);
  check(replaced.slotsOfType("passphrase").length === 1, "slot replacement left extra slots");
  check(replaced.keySlots.length <= doc.keySlots.length + 1, "slot replacement added slots");
  check(doc.withBody(toB64u(Buffer.from("body"))).body.equals(Buffer.from("body")), "withBody");
  return true;
}

/** Recovery words (spec §5.4): anything accepted maps back to words that give the same key. */
export function recoveryWords(data: Buffer): boolean {
  const r = attempt(() => wordsToRecoveryKey(data.toString("utf8")));
  if (!r) return false;
  const again = wordsToRecoveryKey(recoveryKeyToWords(r.value));
  check(again.equals(r.value), "recovery words do not round-trip");
  again.dispose();
  r.value.dispose();
  return true;
}

/** Strict text encodings (spec §3): anything accepted is the canonical encoding. */
export function encoding(data: Buffer): boolean {
  const s = data.toString("utf8");
  const b = attempt(() => fromB64u(s));
  if (b) check(toB64u(b.value) === s, "accepted non-canonical base64url");
  const h = attempt(() => fromHex(s));
  if (h) check(toHex(h.value) === s, "accepted non-canonical hex");
  return !!(b || h);
}

/**
 * A pack trailer (spec §8.2). Input: the pack's last 4 bytes and its length as a u32 (8 bytes),
 * then the trailer payload. Accepted trailers tile the records exactly and re-encode identically.
 */
export function packTrailer(data: Buffer): boolean {
  if (data.length < 8) return false;
  const span = attempt(() => packTrailerSpan(data.readUInt32BE(4), data.subarray(0, 4)));
  // Without a valid span, parse against the payload's own length so the parser still runs.
  const recordsEnd = span ? span.value.recordsEnd : data.length;
  const payload = data.subarray(8);
  const r = attempt(() => parsePackTrailer(payload, recordsEnd));
  if (!r) return false;
  let next = 0;
  for (const c of r.value.chunks) {
    check(c.offset === next && c.length > 0, "records don't tile the pack");
    next = c.offset + c.length;
  }
  check(next === recordsEnd, "records don't reach the trailer");
  check(
    encodePackTrailer(r.value, recordsEnd).equals(payload),
    "accepted trailer does not re-encode identically",
  );
  return true;
}

/** An index file (spec §8.3): chunk-locs in increasing offset order, re-encoding identically. */
export function indexFile(data: Buffer): boolean {
  const r = attempt(() => parseIndexFile(data));
  if (!r) return false;
  for (const p of r.value.packs) {
    let end = 0;
    for (const c of p.chunks) {
      check(c.offset >= end, "index chunks overlap or are out of order");
      end = c.offset + c.length;
    }
  }
  check(encodeIndexFile(r.value).equals(data), "accepted index does not re-encode identically");
  return true;
}

/** A tree page (spec §9): names valid, sorted and unique; re-encodes identically. */
export function treePage(data: Buffer): boolean {
  const r = attempt(() => parseTreePage(data));
  if (!r) return false;
  let prev: Buffer | undefined;
  for (const e of r.value.entries) {
    const name = nameBytes(e.name);
    check(!prev || Buffer.compare(prev, name) < 0, "tree names not strictly sorted");
    check(name.length > 0 && !name.includes(0x2f) && !name.includes(0), "bad name accepted");
    check(e.mode <= 0o7777 && e.mtime[1] < 1e9, "mode or mtime out of range");
    if (e.kind === "file")
      check((e.chunks === undefined) !== (e.chunkLists === undefined), "file chunk fields");
    prev = name;
  }
  check(encodeTreePage(r.value).equals(data), "accepted tree page does not re-encode identically");
  return true;
}

/** A chunk list (spec §9.1). */
export function chunkList(data: Buffer): boolean {
  const r = attempt(() => parseChunkList(data));
  if (!r) return false;
  check(r.value.chunks.length > 0, "empty chunk list accepted");
  check(encodeChunkList(r.value).equals(data), "accepted chunk list does not re-encode");
  return true;
}

/** A snapshot (spec §10). */
export function snapshot(data: Buffer): boolean {
  const r = attempt(() => parseSnapshot(data));
  if (!r) return false;
  check(r.value.roots.length > 0, "snapshot without roots accepted");
  check(encodeSnapshot(r.value).equals(data), "accepted snapshot does not re-encode identically");
  return true;
}

/** A lock (spec §11.4). */
export function lock(data: Buffer): boolean {
  const r = attempt(() => parseLock(data));
  if (!r) return false;
  check(["shared", "exclusive"].includes(r.value.kind), "lock kind");
  check(encodeLock(r.value).equals(data), "accepted lock does not re-encode identically");
  return true;
}

export const targets = {
  envelope,
  envelopePlaintext,
  cbor,
  vaultBody,
  vaultJson,
  recoveryWords,
  encoding,
  packTrailer,
  indexFile,
  treePage,
  chunkList,
  snapshot,
  lock,
} as const satisfies Record<string, (data: Buffer) => boolean>;

export type TargetName = keyof typeof targets;
