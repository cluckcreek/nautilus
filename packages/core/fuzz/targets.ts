/**
 * Fuzz targets for every parser that reads untrusted bytes (spec §3, §5.4, §6.2, §7).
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
  encodeVaultBody,
  EnvelopeType,
  FormatError,
  fromB64u,
  fromHex,
  MAX_PAYLOAD,
  openEnvelope,
  parsePassphraseKdf,
  parseVaultBody,
  recoveryKeyToWords,
  SecretKey,
  sealEnvelope,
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

const isChunkType = (t: EnvelopeType) =>
  t === EnvelopeType.DataChunk || t === EnvelopeType.TreePage;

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

export const targets = {
  envelope,
  envelopePlaintext,
  cbor,
  vaultBody,
  vaultJson,
  recoveryWords,
  encoding,
} as const satisfies Record<string, (data: Buffer) => boolean>;

export type TargetName = keyof typeof targets;
