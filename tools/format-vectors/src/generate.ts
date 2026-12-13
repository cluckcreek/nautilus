/**
 * Generates the format v1 test vectors in docs/format/test-vectors/.
 *
 * Written against docs/format/v1.md using libsodium directly, NOT @nautilus/core,
 * so the vectors are an independent check on the engine. Every "random" value is
 * derived from a fixed label, so regenerating produces identical files (zstd output
 * aside, which depends on the library version; see verify.ts).
 *
 * Usage: pnpm vectors   (from the repo root)
 */
import { hkdfSync } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import sodium from "sodium-native";
import { entropyToMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { encode as cborEncode, rfc8949EncodeOptions } from "cborg";
import { compress } from "zstd-napi";

const OUT_DIR = join(dirname(fileURLToPath(import.meta.url)), "../../../docs/format/test-vectors");

// ---------- helpers ----------

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const b64u = (b: Uint8Array): string => Buffer.from(b).toString("base64url");
const utf8 = (s: string): Buffer => Buffer.from(s, "utf8");
const cat = (...parts: Uint8Array[]): Buffer => Buffer.concat(parts);

/** Deterministic stand-in for randombytes_buf: BLAKE2b("nautilus-test-vectors/v1/" + label). */
function det(label: string, n: number): Buffer {
  if (n > 64) throw new Error("det() supports up to 64 bytes");
  const out = Buffer.alloc(Math.max(n, 32));
  sodium.crypto_generichash(out, utf8(`nautilus-test-vectors/v1/${label}`));
  return out.subarray(0, n);
}

function u16(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n);
  return b;
}
function u32(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
}

const cbor = (v: unknown): Buffer => Buffer.from(cborEncode(v, rfc8949EncodeOptions));

function hkdf(ikm: Uint8Array, info: string): Buffer {
  return Buffer.from(hkdfSync("sha256", ikm, Buffer.alloc(0), utf8(info), 32));
}

const SUBKEY_INFO = {
  data: "nautilus/v1/data",
  chunkId: "nautilus/v1/chunk-id",
  chunker: "nautilus/v1/chunker",
  meta: "nautilus/v1/meta",
  body: "nautilus/v1/body",
  localDb: "nautilus/v1/local-db",
} as const;

function subkeys(vk: Uint8Array) {
  return {
    data: hkdf(vk, SUBKEY_INFO.data),
    chunkId: hkdf(vk, SUBKEY_INFO.chunkId),
    chunker: hkdf(vk, SUBKEY_INFO.chunker),
    meta: hkdf(vk, SUBKEY_INFO.meta),
    body: hkdf(vk, SUBKEY_INFO.body),
    localDb: hkdf(vk, SUBKEY_INFO.localDb),
  };
}

const MiB = 1024 * 1024;
const ARGON_MIN = { opslimit: 2, memlimit: 64 * MiB };

function argon2id(
  passphrase: string,
  salt: Uint8Array,
  opslimit: number,
  memlimit: number,
): Buffer {
  const out = Buffer.alloc(32);
  sodium.crypto_pwhash(
    out,
    utf8(passphrase.normalize("NFKC")),
    Buffer.from(salt),
    opslimit,
    memlimit,
    sodium.crypto_pwhash_ALG_ARGON2ID13,
  );
  return out;
}

function chunkId(key: Uint8Array, type: number, payload: Uint8Array): Buffer {
  const out = Buffer.alloc(32);
  sodium.crypto_generichash(out, cat(Buffer.from([type]), payload), Buffer.from(key));
  return out;
}

/** Gear table entry i (spec §8.1): the first 8 bytes of HASH(key = chunker key, "gear" ‖ i). */
function gearEntry(i: number): Buffer {
  const out = Buffer.alloc(32);
  sodium.crypto_generichash(out, cat(utf8("gear"), Buffer.from([i])), keys.chunker);
  return out.subarray(0, 8);
}

/**
 * Cut points (spec §8.1), as the spec's pseudocode has them. `gear` as BigInts is slow, but this is
 * the reference the faster readers are checked against.
 */
function cutPoints(data: Uint8Array): number[] {
  const gear = Array.from({ length: 256 }, (_, i) => gearEntry(i).readBigUInt64BE());
  const cuts: number[] = [];
  let start = 0;
  while (start < data.length) {
    const len = data.length - start;
    const n = Math.min(len, 8388608);
    let cut = n;
    if (len > 262144) {
      let h = 0n;
      for (let i = 262144; i < n; i++) {
        h = (2n * h + gear[data[start + i]!]!) & 0xffffffffffffffffn;
        const bits = i < 1048576 ? 22n : 18n;
        if (h >> (64n - bits) === 0n) {
          cut = i + 1;
          break;
        }
      }
    }
    start += cut;
    cuts.push(start);
  }
  return cuts;
}

/** Test data for the chunker: HASH(seed ‖ u32(0)) ‖ HASH(seed ‖ u32(1)) ‖ … cut to `length`. */
function stream(seed: Buffer, length: number): Buffer {
  const out = Buffer.alloc(Math.ceil(length / 32) * 32);
  for (let i = 0; i * 32 < length; i++)
    sodium.crypto_generichash(out.subarray(i * 32, i * 32 + 32), cat(seed, u32(i)));
  return out.subarray(0, length);
}

/** Plaintext length (spec §6.1) for `len` bytes of flags, body and 0x80. */
function paddedLength(type: number, len: number): number {
  if (type === 0x01) return len + ((64 - (len % 64)) % 64);
  const L = len + 40; // the nonce and tag count too
  const E = Math.floor(Math.log2(L));
  const S = Math.floor(Math.log2(E)) + 1;
  const g = Math.max(1024, 2 ** (E - S));
  return L + ((g - (L % g)) % g) - 40;
}

/** ISO/IEC 7816-4: 0x80 then zeros up to the padded length. */
function pad(data: Uint8Array, type: number): Buffer {
  const out = Buffer.alloc(paddedLength(type, data.length + 1));
  Buffer.from(data).copy(out);
  out[data.length] = 0x80;
  return out;
}

function aad(version: number, type: number, vaultId: Uint8Array, name: string): Buffer {
  const n = utf8(name);
  return cat(utf8("nautilus"), Buffer.from([version, type]), vaultId, u16(n.length), n);
}

interface SealOpts {
  key: Uint8Array;
  type: number;
  vaultId: Uint8Array;
  name: string;
  nonce: Uint8Array;
  /** The plaintext bytes after `flags` (already compressed if flags & 1). */
  body: Uint8Array;
  flags?: number;
  version?: number;
  /** Override plaintext entirely (for malformed-padding negatives). */
  rawPlaintext?: Uint8Array;
}

function seal(o: SealOpts): Buffer {
  const version = o.version ?? 1;
  const flags = o.flags ?? 0;
  const plaintext = o.rawPlaintext
    ? Buffer.from(o.rawPlaintext)
    : pad(cat(Buffer.from([flags]), o.body), o.type);
  const ct = Buffer.alloc(plaintext.length + sodium.crypto_aead_xchacha20poly1305_ietf_ABYTES);
  sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    ct,
    plaintext,
    aad(version, o.type, o.vaultId, o.name),
    null,
    Buffer.from(o.nonce),
    Buffer.from(o.key),
  );
  return cat(Buffer.from([version, o.type]), o.nonce, ct);
}

const zstd = (b: Uint8Array): Buffer => compress(Buffer.from(b));

function write(file: string, value: unknown): void {
  writeFileSync(join(OUT_DIR, file), JSON.stringify(value, null, 2) + "\n");
  console.log(`wrote ${file}`);
}

// ---------- fixed inputs shared by all vectors ----------

const vaultId = det("vault-id", 16);
const vk = det("vault-key", 32);
const keys = subkeys(vk);
const recoveryKey = det("recovery-key", 32);
const recoveryWords = entropyToMnemonic(recoveryKey, wordlist);
const recoveryKek = hkdf(recoveryKey, "nautilus/v1/recovery-kek");
const created = "2026-11-24T12:00:00Z";
const createdMs = Date.parse(created);

// ---------- primitives.json ----------

function primitives() {
  const pwCases = [
    { label: "ascii", passphrase: "correct horse battery staple" },
    // NFKC: composed and decomposed forms, and a fullwidth digit, must give the same KEK.
    { label: "nfc", passphrase: "Ünïcödé pässphrase ２" },
    { label: "nfd", passphrase: "Ünïcödé pässphrase ２".normalize("NFD") },
  ];
  const salt = det("argon2id-salt", 16);
  const argon = pwCases.map((c) => ({
    label: c.label,
    passphraseUtf8: hex(utf8(c.passphrase)),
    normalizedUtf8: hex(utf8(c.passphrase.normalize("NFKC"))),
    salt: hex(salt),
    opslimit: ARGON_MIN.opslimit,
    memlimit: ARGON_MIN.memlimit,
    kek: hex(argon2id(c.passphrase, salt, ARGON_MIN.opslimit, ARGON_MIN.memlimit)),
  }));

  const words = recoveryWords.split(" ");
  const prefixed = words.map((w) => w.slice(0, 4).toUpperCase()).join("  \t");
  // Swap the last word for another valid word: checksum must then fail.
  const lastIdx = wordlist.indexOf(words[23]!);
  const badChecksum = [...words.slice(0, 23), wordlist[(lastIdx + 1) % 2048]!].join(" ");

  const dataPayload = utf8("Hello, Nautilus!\n");
  const treePayload = cbor({ v: 1, entries: [] });

  // Lengths around every place the rule changes: 1 KiB steps, then growing ones from 32 KiB.
  const lengths = [
    2, 984, 985, 1024, 2008, 2009, 16344, 16345, 32728, 32729, 34776, 34777, 65496, 65497, 262145,
    1048536, 1048537, 1234567, 8388610,
  ];
  const seed = det("chunker-data", 16);
  const random = stream(seed, 6_000_000);
  const cutCases = [
    { label: "empty file", length: 0 },
    { label: "one byte", length: 1 },
    { label: "exactly the minimum", length: 262144 },
    { label: "one byte over the minimum", length: 262145 },
    { label: "6 MB of random data", length: random.length },
  ].map((c) => ({ ...c, seed: hex(seed), cuts: cutPoints(random.subarray(0, c.length)) }));

  return {
    description: "Format v1 primitives. All byte strings are hex.",
    subkeys: {
      vk: hex(vk),
      info: SUBKEY_INFO,
      data: hex(keys.data),
      chunkId: hex(keys.chunkId),
      chunker: hex(keys.chunker),
      meta: hex(keys.meta),
      body: hex(keys.body),
      localDb: hex(keys.localDb),
    },
    recovery: {
      entropy: hex(recoveryKey),
      words: recoveryWords,
      recoveryKek: hex(recoveryKek),
      acceptedInputs: [
        { input: recoveryWords, entropy: hex(recoveryKey) },
        {
          input: prefixed,
          entropy: hex(recoveryKey),
          note: "4-letter uppercase prefixes, mixed whitespace",
        },
      ],
      rejectedInputs: [
        { input: badChecksum, reason: "checksum" },
        { input: words.slice(0, 23).join(" "), reason: "word count" },
        { input: [...words.slice(0, 23), "nautilus"].join(" "), reason: "unknown word" },
      ],
    },
    argon2id: argon,
    argon2idBounds: [
      { opslimit: 2, memlimit: 64 * MiB, ok: true },
      { opslimit: 10, memlimit: 1024 * MiB, ok: true },
      { opslimit: 1, memlimit: 64 * MiB, ok: false },
      { opslimit: 11, memlimit: 64 * MiB, ok: false },
      { opslimit: 2, memlimit: 64 * MiB - 1024, ok: false },
      { opslimit: 2, memlimit: 1024 * MiB + 1024, ok: false },
      { opslimit: 2, memlimit: 64 * MiB + 1, ok: false },
    ],
    paddedLengths: [
      { type: 0x01, unpadded: 34, padded: paddedLength(0x01, 34) },
      ...lengths.map((L) => ({ type: 0x10, unpadded: L, padded: paddedLength(0x10, L) })),
    ],
    gearTable: {
      key: hex(keys.chunker),
      entries: Array.from({ length: 256 }, (_, i) => hex(gearEntry(i))),
    },
    cutPoints: {
      description:
        "Chunk ends for a file, under the gear table above. With seed, the file is HASH(seed ‖ u32(0)) ‖ HASH(seed ‖ u32(1)) ‖ … cut to length, unkeyed. With byte, it is that byte repeated.",
      cases: [
        ...cutCases,
        {
          label: "constant data: never cut before the maximum",
          byte: 0x61,
          length: 8388609,
          cuts: cutPoints(Buffer.alloc(8388609, 0x61)),
        },
      ],
    },
    chunkIds: [
      {
        key: hex(keys.chunkId),
        type: 0x10,
        payload: hex(dataPayload),
        id: hex(chunkId(keys.chunkId, 0x10, dataPayload)),
      },
      {
        key: hex(keys.chunkId),
        type: 0x11,
        payload: hex(treePayload),
        id: hex(chunkId(keys.chunkId, 0x11, treePayload)),
      },
      {
        key: hex(keys.chunkId),
        type: 0x12,
        payload: hex(treePayload),
        id: hex(chunkId(keys.chunkId, 0x12, treePayload)),
      },
    ],
  };
}

// ---------- envelope.json ----------

/**
 * A hand-built zstd frame holding "A" in one raw block: magic, descriptor, window descriptor
 * (2^windowLog), then optionally a 1-byte dictionary ID.
 */
const rawFrame = (windowLog: number, dictionaryId?: number): Buffer =>
  cat(
    Buffer.from("28b52ffd", "hex"),
    Buffer.from([dictionaryId === undefined ? 0x00 : 0x01, (windowLog - 10) << 3]),
    Buffer.from(dictionaryId === undefined ? [] : [dictionaryId]),
    Buffer.from([0x09, 0x00, 0x00, 0x41]),
  );
/**
 * The same, but the header also gives the content size (4 bytes), so that libzstd can decompress it
 * in one pass without looking at the window.
 */
const sizedFrame = (windowLog: number): Buffer =>
  Buffer.concat([
    Buffer.from("28b52ffd80", "hex"),
    Buffer.from([(windowLog - 10) << 3]),
    Buffer.from("01000000" + "090000" + "41", "hex"),
  ]);
/** A skippable frame (RFC 8878 §3.1.2) with 4 bytes of user data. */
const SKIPPABLE = Buffer.from("502a4d180400000074657374", "hex");

function envelopes() {
  const snapName = `snapshots/${hex(det("env-snapshot-name", 32))}`;
  const snapPayload = cbor({
    v: 1,
    time: createdMs,
    device: det("device-laptop", 16),
    roots: [{ path: "/home/user/Documents", tree: [det("env-root-tree", 32)] }],
  });
  const dataPayload = utf8("Hello, Nautilus!\n");
  const dataId = chunkId(keys.chunkId, 0x10, dataPayload);
  const bigPayload = utf8("All work and no play makes a dull backup.\n".repeat(200));
  const bigId = chunkId(keys.chunkId, 0x10, bigPayload);
  const bigCompressed = zstd(bigPayload);

  const positive = [
    {
      label: "snapshot, uncompressed",
      type: 0x40,
      key: "meta",
      name: snapName,
      nonce: det("env-nonce-1", 24),
      flags: 0,
      body: snapPayload,
      payload: snapPayload,
    },
    {
      label: "data chunk, uncompressed",
      type: 0x10,
      key: "data",
      name: `chunk/${hex(dataId)}`,
      nonce: det("env-nonce-2", 24),
      flags: 0,
      body: dataPayload,
      payload: dataPayload,
    },
    {
      label: "data chunk, zstd",
      type: 0x10,
      key: "data",
      name: `chunk/${hex(bigId)}`,
      nonce: det("env-nonce-3", 24),
      flags: 1,
      body: bigCompressed,
      payload: bigPayload,
    },
    {
      label: "zstd frame with the largest window its type allows (1 MiB)",
      type: 0x40,
      key: "meta",
      name: snapName,
      nonce: det("env-nonce-4", 24),
      flags: 1,
      body: rawFrame(20),
      payload: utf8("A"),
    },
    {
      label: "the same, with the content size in the header",
      type: 0x40,
      key: "meta",
      name: snapName,
      nonce: det("env-nonce-5", 24),
      flags: 1,
      body: sizedFrame(20),
      payload: utf8("A"),
    },
  ].map((c) => {
    const key = keys[c.key as "meta" | "data"];
    const env = seal({
      key,
      type: c.type,
      vaultId,
      name: c.name,
      nonce: c.nonce,
      body: c.body,
      flags: c.flags,
    });
    return {
      label: c.label,
      type: c.type,
      key: c.key,
      name: c.name,
      nonce: hex(c.nonce),
      flags: c.flags,
      compressedBody: c.flags & 1 ? hex(c.body) : undefined,
      payload: hex(c.payload),
      envelope: hex(env),
    };
  });

  const good = Buffer.from(positive[0]!.envelope, "hex");
  const metaBase = { key: "meta", expectedType: 0x40, name: snapName };
  const flip = Buffer.from(good);
  flip[40] = flip[40]! ^ 0x01;
  const v2 = Buffer.from(good);
  v2[0] = 0x02;
  const unknownType = seal({
    key: keys.meta,
    type: 0x55,
    vaultId,
    name: snapName,
    nonce: det("neg-1", 24),
    body: snapPayload,
  });
  const wrongType = seal({
    key: keys.meta,
    type: 0x30,
    vaultId,
    name: snapName,
    nonce: det("neg-2", 24),
    body: snapPayload,
  });
  const badFlags = seal({
    key: keys.meta,
    type: 0x40,
    vaultId,
    name: snapName,
    nonce: det("neg-3", 24),
    body: snapPayload,
    flags: 0x02,
  });
  const noMarker = seal({
    key: keys.meta,
    type: 0x40,
    vaultId,
    name: snapName,
    nonce: det("neg-4", 24),
    body: snapPayload,
    rawPlaintext: cat(Buffer.from([0]), snapPayload, Buffer.alloc(16)),
  });
  const longPad = seal({
    key: keys.meta,
    type: 0x40,
    vaultId,
    name: snapName,
    nonce: det("neg-5", 24),
    body: snapPayload,
    rawPlaintext: cat(Buffer.from([0]), snapPayload, Buffer.from([0x80]), Buffer.alloc(4096)),
  });
  const lockName = `locks/${hex(det("neg-lock-name", 32))}`;
  const bomb = seal({
    key: keys.meta,
    type: 0x80,
    vaultId,
    name: lockName,
    nonce: det("neg-6", 24),
    body: zstd(Buffer.alloc(8192)),
    flags: 1,
  });
  const otherId = chunkId(keys.chunkId, 0x10, utf8("something else"));
  const idMismatch = seal({
    key: keys.data,
    type: 0x10,
    vaultId,
    name: `chunk/${hex(otherId)}`,
    nonce: det("neg-7", 24),
    body: dataPayload,
  });

  const typeSwapped = Buffer.from(good);
  typeSwapped[1] = 0x30;
  const noFlags = seal({
    key: keys.meta,
    type: 0x40,
    vaultId,
    name: snapName,
    nonce: det("neg-8", 24),
    body: snapPayload,
    rawPlaintext: cat(Buffer.from([0x80]), Buffer.alloc(1023)),
  });
  const frame = zstd(snapPayload.length >= 64 ? cat(snapPayload, snapPayload) : snapPayload);
  const badFrames = (
    [
      ["truncated zstd frame", frame.subarray(0, frame.length - 3)],
      ["zstd flag set, body is not a zstd frame", snapPayload],
      ["zstd flag set, body is empty", Buffer.alloc(0)],
      ["bytes after the zstd frame", cat(frame, Buffer.from([1, 2, 3]))],
      ["two zstd frames", cat(frame, frame)],
      ["a skippable frame alone", SKIPPABLE],
      ["a skippable frame before the zstd frame", cat(SKIPPABLE, frame)],
      ["a skippable frame after the zstd frame", cat(frame, SKIPPABLE)],
      ["zstd frame with a dictionary ID field", rawFrame(20, 0)],
      ["zstd frame needing a 2 MiB window, over its type's limit", rawFrame(21)],
      ["zstd frame needing a 128 MiB window", rawFrame(27)],
      ["zstd frame giving its content size and a 2 MiB window", sizedFrame(21)],
      ["zstd frame giving its content size and a 128 MiB window", sizedFrame(27)],
    ] as [string, Buffer][]
  ).map(([label, body], i) => ({
    label,
    ...metaBase,
    envelope: hex(
      seal({
        key: keys.meta,
        type: 0x40,
        vaultId,
        name: snapName,
        nonce: det(`neg-zstd-${i}`, 24),
        body,
        flags: 1,
      }),
    ),
    error: "FormatError",
  }));

  const negative = [
    {
      label: "type byte changed to the type the reader expects",
      key: "meta",
      expectedType: 0x30,
      name: snapName,
      envelope: hex(typeSwapped),
      error: "AuthError",
    },
    { label: "no flags byte", ...metaBase, envelope: hex(noFlags), error: "FormatError" },
    ...badFrames,
    { label: "too short", ...metaBase, envelope: hex(good.subarray(0, 42)), error: "FormatError" },
    { label: "version 2", ...metaBase, envelope: hex(v2), error: "UnsupportedError" },
    {
      label: "unknown type 0x55",
      ...metaBase,
      envelope: hex(unknownType),
      error: "UnsupportedError",
    },
    {
      label: "index type under snapshots/",
      ...metaBase,
      envelope: hex(wrongType),
      error: "FormatError",
    },
    {
      label: "one bit flipped in ciphertext",
      ...metaBase,
      envelope: hex(flip),
      error: "AuthError",
    },
    {
      label: "valid object read under another name",
      ...metaBase,
      name: `snapshots/${hex(det("some-other-name", 32))}`,
      envelope: hex(good),
      error: "AuthError",
    },
    { label: "reserved flag bit set", ...metaBase, envelope: hex(badFlags), error: "FormatError" },
    {
      label: "padding without 0x80 marker",
      ...metaBase,
      envelope: hex(noMarker),
      error: "FormatError",
    },
    {
      label: "padding longer than 4096 bytes",
      ...metaBase,
      envelope: hex(longPad),
      error: "FormatError",
    },
    {
      label: "lock decompresses past its 4 KiB limit",
      key: "meta",
      expectedType: 0x80,
      name: lockName,
      envelope: hex(bomb),
      error: "FormatError",
    },
    {
      label: "data chunk whose payload hash isn't its chunk ID",
      key: "data",
      expectedType: 0x10,
      name: `chunk/${hex(otherId)}`,
      envelope: hex(idMismatch),
      error: "AuthError",
    },
  ];

  return {
    description:
      "Envelope vectors. Keys are named subkeys of the VK in primitives.json; vaultId applies to all.",
    vaultId: hex(vaultId),
    positive,
    negative,
    notes:
      "The wrong-vault-ID case is covered by vault.json: reading any of these with another vaultId must give AuthError.",
  };
}

// ---------- vault.json, vault-inputs.json, vault-variants.json ----------

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = Record<string, any>;

function vault() {
  const passphrase = "correct horse battery staple";
  const salt = det("vault-passphrase-salt", 16);
  const passSlotId = b64u(det("slot-passphrase-id", 8));
  const recSlotId = b64u(det("slot-recovery-id", 8));
  const kek = argon2id(passphrase, salt, ARGON_MIN.opslimit, ARGON_MIN.memlimit);

  const wrap = (k: Buffer, type: string, id: string, label: string, payload: Buffer = vk) =>
    b64u(
      seal({
        key: k,
        type: 0x01,
        vaultId,
        name: `keyslot/${type}/${id}`,
        nonce: det(label, 24),
        body: payload,
      }),
    );

  const laptop = {
    id: det("device-laptop", 16),
    name: "Laptop",
    pub: det("device-laptop-pub", 32),
    added: createdMs,
  };
  const request = {
    id: det("file-request-1", 16),
    pub: det("file-request-1-pub", 32),
    priv: det("file-request-1-priv", 32),
    created: createdMs,
    expires: createdMs + 7 * 24 * 3600 * 1000,
    folder: "/home/user/Inbox",
  };

  const passSlot = {
    id: passSlotId,
    type: "passphrase",
    kdf: {
      alg: "argon2id13",
      opslimit: ARGON_MIN.opslimit,
      memlimit: ARGON_MIN.memlimit,
      salt: b64u(salt),
    },
    wrappedKey: wrap(kek, "passphrase", passSlotId, "slot-passphrase-nonce"),
  };
  const recSlot = {
    id: recSlotId,
    type: "recovery",
    wrappedKey: wrap(recoveryKek, "recovery", recSlotId, "slot-recovery-nonce"),
  };
  const memberSlot = {
    // Unknown slot types must be skipped and preserved (future shared vaults).
    id: b64u(det("slot-future-id", 8)),
    type: "member-x25519",
    recipient: b64u(det("slot-future-recipient", 32)),
    wrappedKey: b64u(det("slot-future-wrapped", 64)),
  };

  const slotHash = (slot: Json) => {
    const out = Buffer.alloc(32);
    sodium.crypto_generichash(out, cbor(slot));
    return out;
  };
  const slotRefs = (slots: Json[]) =>
    slots.map((s) => ({ id: s.id, type: s.type, created: createdMs, hash: slotHash(s) }));
  const history = (n: number) => Array.from({ length: n }, (_, i) => det(`history-${i}`, 32));
  const baseSlots: Json[] = [passSlot, recSlot, memberSlot];
  const baseBody: Json = {
    v: 1,
    rev: 3,
    history: history(2),
    requires: [],
    slots: slotRefs(baseSlots),
    devices: [laptop],
    fileRequests: [request],
    recoveryConfirmed: recSlotId,
  };
  const sealBody = (body: Json, label: string, key = keys.body) =>
    b64u(
      seal({
        key,
        type: 0x02,
        vaultId,
        name: "vault.json",
        nonce: det(label, 24),
        body: cbor(body),
      }),
    );

  const doc: Json = {
    format: "nautilus-vault",
    version: 1,
    requires: [],
    vaultId: b64u(vaultId),
    created,
    keySlots: baseSlots,
    body: sealBody(baseBody, "vault-body-nonce"),
    futureTopLevelField: {
      note: "Readers ignore unknown top-level fields and writers preserve them.",
    },
  };

  const hexify = (o: Record<string, unknown>) =>
    Object.fromEntries(
      Object.entries(o).map(([k, v]) => [k, v instanceof Uint8Array ? hex(v) : v]),
    );

  const inputs = {
    description: "Inputs and expected results for vault.json in this directory.",
    passphrase,
    wrongPassphrase: "correct horse battery stapler",
    recoveryWords,
    vaultId: hex(vaultId),
    vk: hex(vk),
    passphraseKek: hex(kek),
    recoveryKek: hex(recoveryKek),
    body: {
      payload: hex(cbor(baseBody)),
      decoded: {
        ...baseBody,
        history: baseBody.history.map(hex),
        slots: baseBody.slots.map(hexify),
        devices: [hexify(laptop)],
        fileRequests: [hexify(request)],
      },
    },
    expectations: [
      "Unlocking with passphrase or recoveryWords yields vk.",
      "Unlocking with wrongPassphrase fails with AuthError on the passphrase slot.",
      "The member-x25519 slot is skipped, not an error.",
      "Opening body with the body key derived from vk yields body.payload.",
      "The body's requires and slots match the document's, and no slot is damaged.",
      "Opening body with vaultId changed in any bit fails with AuthError.",
    ],
  };

  write("vault.json", doc);
  write("vault-inputs.json", inputs);

  // ----- variants -----

  type Unlock = "passphrase" | "recovery";
  const cases: Json[] = [];
  const add = (
    label: string,
    error: string | null,
    text: string,
    unlock: Unlock = "recovery",
    damaged: string[] = [],
  ) => cases.push({ label, unlock, text, error, ...(error ? {} : { damaged }) });
  /** A copy of the document, changed by someone without the vault key. */
  const edited = (
    label: string,
    error: string | null,
    change: (d: Json) => void,
    unlock?: Unlock,
    damaged?: string[],
  ) => {
    const d = structuredClone(doc);
    change(d);
    add(label, error, JSON.stringify(d), unlock, damaged);
  };
  /** Drops undefined fields, at any depth, so a case can say "without x" as x: undefined. */
  const withoutUndefined = (x: unknown): unknown =>
    Array.isArray(x)
      ? x.map(withoutUndefined)
      : x !== null && typeof x === "object" && !(x instanceof Uint8Array)
        ? Object.fromEntries(
            Object.entries(x)
              .filter(([, v]) => v !== undefined)
              .map(([k, v]) => [k, withoutUndefined(v)]),
          )
        : x;
  let n = 0;
  /** A document whose body was resealed, so that only the thing under test is wrong. */
  const resealed = (
    label: string,
    error: string | null,
    o: { slots?: Json[]; top?: Json; body?: Json; key?: Buffer },
    unlock?: Unlock,
  ) => {
    const slots = o.slots ?? baseSlots;
    const body: Json = { ...baseBody, slots: slotRefs(slots), ...o.body };
    const sealed = sealBody(withoutUndefined(body) as Json, `variant-body-${n++}`, o.key);
    add(label, error, JSON.stringify({ ...doc, keySlots: slots, ...o.top, body: sealed }), unlock);
  };
  const withKdf = (kdf: Json) => [
    { ...passSlot, kdf: { ...passSlot.kdf, ...kdf } },
    ...baseSlots.slice(1),
  ];
  const spare = (i: number, type = "recovery") => ({
    id: b64u(det(`variant-slot-${i}`, 8)),
    type,
    wrappedKey: b64u(det(`variant-wrapped-${i}`, 64)),
  });
  const spares = (count: number) => Array.from({ length: count }, (_, i) => spare(i));

  // Accepted.
  add("unchanged", null, JSON.stringify(doc), "passphrase");
  resealed(
    "a passphrase slot with out-of-bounds parameters, then a good one: the bad one is skipped",
    null,
    { slots: [{ ...withKdf({ memlimit: 8192 * MiB })[0]!, id: spare(90).id }, ...baseSlots] },
    "passphrase",
  );
  resealed("a recovery slot that doesn't authenticate, then a good one", null, {
    slots: [spare(91), ...baseSlots],
  });
  resealed("8 recovery slots, the last one good", null, { slots: [...spares(7), ...baseSlots] });
  resealed("unknown keys in the body", null, { body: { future: ["x", 1, null] } });
  const nested = (levels: number) =>
    JSON.stringify({ ...doc, deep: 0 }).replace(
      '"deep":0',
      `"deep":${"[".repeat(levels)}${"]".repeat(levels)}`,
    );
  add("arrays nested down to level 32", null, nested(31));
  add(
    "same key in two different objects",
    null,
    JSON.stringify({ ...doc, x: { a: 1 }, y: { a: 1 } }),
  );
  cases.push({
    label: "exactly 2 MiB, padded with spaces",
    unlock: "recovery",
    text: JSON.stringify(doc),
    padToBytes: 2 * MiB,
    error: null,
    damaged: [],
  });

  // Slots changed by someone without the vault key: the vault opens, and says which ones.
  const flipped = (key: string) => {
    const b = Buffer.from(key, "base64url");
    b[40] = b[40]! ^ 1;
    return b64u(b);
  };
  edited(
    "wrappedKey of the recovery slot changed",
    null,
    (d) => (d.keySlots[1].wrappedKey = flipped(d.keySlots[1].wrappedKey)),
    "passphrase",
    [recSlotId],
  );
  edited(
    "salt of the passphrase slot changed",
    null,
    (d) => (d.keySlots[0].kdf.salt = b64u(det("variant-salt", 16))),
    "recovery",
    [passSlotId],
  );
  edited(
    "a field added to the slot that unlocks it",
    null,
    (d) => (d.keySlots[1].note = "x"),
    "recovery",
    [recSlotId],
  );
  edited(
    "a field of an unknown slot changed",
    null,
    (d) => (d.keySlots[2].recipient = "AAAA"),
    "recovery",
    [memberSlot.id],
  );
  const odd = {
    ...memberSlot,
    nested: { b: [1, -2, null, true], a: "é", "a longer key, 23 bytes": 9007199254740991 },
  };
  resealed("a slot of every JSON type, hashed as CBOR", null, {
    slots: [passSlot, recSlot, odd],
  });
  resealed("revision 65, with a full history", null, { body: { rev: 65, history: history(64) } });
  resealed("revision 1000, with a full history", null, {
    body: { rev: 1000, history: history(64) },
  });

  // Encoding and structure.
  cases.push({
    label: "one byte over 2 MiB",
    unlock: "recovery",
    text: JSON.stringify(doc),
    padToBytes: 2 * MiB + 1,
    error: "FormatError",
  });
  add("byte order mark", "FormatError", `\ufeff${JSON.stringify(doc)}`);
  const badUtf8 = utf8(JSON.stringify({ ...doc, note: "@" }));
  badUtf8[badUtf8.lastIndexOf(0x40)] = 0xff;
  cases.push({
    label: "invalid UTF-8",
    unlock: "recovery",
    hex: hex(badUtf8),
    error: "FormatError",
  });
  add("arrays nested down to level 33", "FormatError", nested(32));
  const json = JSON.stringify(doc);
  add("repeated top-level key", "FormatError", json.replace("{", `{"body":"AAAA",`));
  add(
    "repeated key, one copy written with an escape",
    "FormatError",
    json.replace("{", `{"\\u0062ody":"AAAA",`),
  );
  add(
    "repeated key inside a key slot",
    "FormatError",
    json.replace(`"type":"recovery"`, `"type":"recovery","type":"recovery"`),
  );
  const withField = (value: string) => `${json.slice(0, -1)},"x":${value}}`;
  for (const n of ["0", "-1", "9007199254740991", "-9007199254740991"])
    add(`number ${n}`, null, withField(n));
  for (const n of [
    "1.0",
    "1.5",
    "1e3",
    "1E3",
    "-0",
    "9007199254740992",
    "-9007199254740992",
    "1e999",
  ])
    add(`number ${n}`, "FormatError", withField(n));
  add("unpaired surrogate in a string", "FormatError", withField(`"\\ud800"`));
  add("surrogate pair written with escapes", null, withField(`"\\ud83d\\udc19"`));
  add("unpaired surrogate in a key", "FormatError", withField(`{"\\udc19":1}`));
  add("object key of 23 bytes", null, withField(`{"${"k".repeat(23)}":1}`));
  add("object key of 24 bytes", "FormatError", withField(`{"${"k".repeat(24)}":1}`));
  add(
    "object key of 12 characters and 24 bytes",
    "FormatError",
    withField(`{"${"é".repeat(12)}":1}`),
  );
  add("object key __proto__", "FormatError", withField(`{"__proto__":1}`));
  edited("format is something else", "UnsupportedError", (d) => (d.format = "other"));
  edited("version 2", "UnsupportedError", (d) => (d.version = 2));
  edited("vaultId of 15 bytes", "FormatError", (d) => (d.vaultId = b64u(vaultId.subarray(0, 15))));
  edited("vaultId with base64 padding", "FormatError", (d) => (d.vaultId += "=="));
  edited("vaultId with non-zero trailing bits", "FormatError", (d) => {
    // 16 bytes leave 4 unused bits in the 22nd character.
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    d.vaultId = d.vaultId.slice(0, 21) + alphabet[alphabet.indexOf(d.vaultId[21]) + 1];
  });
  edited("no key slots", "FormatError", (d) => (d.keySlots = []));
  edited("key slot without wrappedKey", "FormatError", (d) => delete d.keySlots[2].wrappedKey);
  edited("two slots with the same id", "FormatError", (d) => (d.keySlots[2].id = d.keySlots[1].id));
  resealed("9 recovery slots", "FormatError", { slots: [...spares(8), ...baseSlots] });

  // Key slots.
  for (const [label, error, kdf] of [
    ["opslimit 1", "FormatError", { opslimit: 1 }],
    ["opslimit 11", "FormatError", { opslimit: 11 }],
    ["memlimit of 32 MiB", "FormatError", { memlimit: 32 * MiB }],
    ["memlimit just over 1 GiB", "FormatError", { memlimit: 1024 * MiB + 1024 }],
    ["memlimit not a multiple of 1024", "FormatError", { memlimit: 64 * MiB + 1 }],
    ["salt of 15 bytes", "FormatError", { salt: b64u(salt.subarray(0, 15)) }],
    ["unknown KDF", "UnsupportedError", { alg: "scrypt" }],
  ] as [string, string, Json][])
    resealed(label, error, { slots: withKdf(kdf) }, "passphrase");
  resealed(
    "no slot of the type being unlocked",
    "AuthError",
    { slots: [recSlot, memberSlot] },
    "passphrase",
  );
  for (const size of [31, 33]) {
    const payload = det("variant-odd-vk", size);
    const wrappedKey = wrap(recoveryKek, "recovery", recSlotId, `variant-vk-${size}`, payload);
    resealed(`wrapped key of ${size} bytes`, "FormatError", {
      slots: [passSlot, { ...recSlot, wrappedKey }],
    });
  }
  // A genuine wrap of the VK, padded to 128 bytes: it would open, but has the wrong length.
  const longWrap = seal({
    key: recoveryKek,
    type: 0x01,
    vaultId,
    name: `keyslot/recovery/${recSlotId}`,
    nonce: det("variant-long-slot", 24),
    body: Buffer.alloc(0),
    rawPlaintext: cat(Buffer.from([0]), vk, Buffer.from([0x80]), Buffer.alloc(128 - 34)),
  });
  resealed("wrapped key of 170 bytes, which would otherwise open", "FormatError", {
    slots: [passSlot, { ...recSlot, wrappedKey: b64u(longWrap) }],
  });
  resealed("recovery slot sealed under another slot type's binding name", "AuthError", {
    slots: [{ ...recSlot, wrappedKey: wrap(recoveryKek, "passphrase", recSlotId, "variant-type") }],
  });
  edited("slot id changed", "AuthError", (d) => (d.keySlots[1].id = spare(92).id));

  // What the body authenticates.
  edited("vaultId changed", "AuthError", (d) => {
    const id = Buffer.from(vaultId);
    id[0] = id[0]! ^ 0x80;
    d.vaultId = b64u(id);
  });
  resealed("unknown feature required", "UnsupportedError", {
    top: { requires: ["future-feature"] },
    body: { requires: ["future-feature"] },
  });
  resealed("unknown feature required by the body, removed from the JSON", "UnsupportedError", {
    body: { requires: ["future-feature"] },
  });
  edited("key slot added", "AuthError", (d) => d.keySlots.push(spare(93, "member-x25519")));
  edited("key slot removed", "AuthError", (d) => d.keySlots.pop());
  edited("key slots reordered", "AuthError", (d) => d.keySlots.reverse());
  edited("type of an unknown slot changed", "AuthError", (d) => (d.keySlots[2].type = "member-v2"));
  const older = [{ ...passSlot, id: spare(94).id }, recSlot, memberSlot];
  edited(
    "body from before a passphrase change",
    "AuthError",
    (d) =>
      (d.body = sealBody(
        { ...baseBody, rev: 2, history: history(1), slots: slotRefs(older) },
        "variant-splice",
      )),
    "passphrase",
  );
  resealed("body sealed with the data key", "AuthError", { key: keys.data });
  resealed("body sealed with the meta key", "AuthError", { key: keys.meta });
  resealed("body with v = 2", "UnsupportedError", { body: { v: 2 } });
  resealed("body without rev", "FormatError", { body: { rev: undefined } });
  resealed("body with rev 0", "FormatError", { body: { rev: 0, history: [] } });
  for (const [label, body] of [
    ["body without history", { history: undefined }],
    ["history one entry short", { history: history(1) }],
    ["history one entry too long", { history: history(3) }],
    ["history of 65 entries", { rev: 66, history: history(65) }],
    ["history with a 31-byte hash", { history: [det("h", 32), det("h", 31)] }],
    ["history with text", { history: [det("h", 32), "h"] }],
    [
      "slot record without hash",
      { slots: slotRefs(baseSlots).map((r) => ({ ...r, hash: undefined })) },
    ],
    [
      "slot record with a 31-byte hash",
      { slots: slotRefs(baseSlots).map((r) => ({ ...r, hash: det("h", 31) })) },
    ],
    [
      "slot record without created",
      { slots: slotRefs(baseSlots).map((r) => ({ ...r, created: undefined })) },
    ],
    ["requires with a number", { requires: [1] }],
    ["recoveryConfirmed is not text", { recoveryConfirmed: 1 }],
    ["devices is not an array", { devices: {} }],
    ["device is not a map", { devices: [1] }],
    ["device ID of 15 bytes", { devices: [{ ...laptop, id: det("d", 15) }] }],
    ["device without a name", { devices: [{ ...laptop, name: undefined }] }],
    ["device key of 33 bytes", { devices: [{ ...laptop, pub: det("d", 33) }] }],
    ["device added before 1970", { devices: [{ ...laptop, added: -1 }] }],
    ["device revoked at no time", { devices: [{ ...laptop, revoked: null }] }],
    ["file request without a private key", { fileRequests: [{ ...request, priv: undefined }] }],
    ["file request key of 31 bytes", { fileRequests: [{ ...request, pub: det("d", 31) }] }],
    ["file request ID as text", { fileRequests: [{ ...request, id: "x" }] }],
    ["file request without expires", { fileRequests: [{ ...request, expires: undefined }] }],
    ["file request without a folder", { fileRequests: [{ ...request, folder: undefined }] }],
  ] as [string, Json][])
    resealed(label, "FormatError", { body });
  resealed("body without slots", "FormatError", { body: { slots: undefined } });
  resealed("body without requires", "FormatError", { body: { requires: undefined } });

  write("vault-variants.json", {
    description:
      "Documents to read as vault.json and unlock with the passphrase or recovery words of vault-inputs.json. error is null if it must succeed and yield that file's vk; otherwise reading, unlocking or opening the body must fail with that class. The bytes are text as UTF-8, or hex. If padToBytes is present, append spaces (0x20) until the document is that long. damaged lists the ids of the slots whose hash must not match the body's record (spec §7.3).",
    cases,
  });
}

// ---------- cbor.json ----------

function cborCases() {
  return {
    description:
      "CBOR items, in hex, that the profile in spec §3 accepts or rejects. Long ones are given as parts, a list of [hex, count]: each hex repeated count times, joined. Cases under bodies are decoded as a CBOR body, which must carry v = 1 (§14).",
    accepted: [
      { label: "0", hex: "00" },
      { label: "largest one-byte integer, 23", hex: "17" },
      { label: "24", hex: "1818" },
      { label: "2^53 - 1", hex: "1b001fffffffffffff" },
      { label: "-(2^53 - 1)", hex: "3b001ffffffffffffe" },
      { label: "false, true, null", hex: "83f4f5f6" },
      { label: "empty text, bytes, array, map", hex: "84604080a0" },
      { label: "keys sorted by encoding: shorter first", hex: "a261620162616102" },
      { label: "key of 23 bytes", hex: `a177${"61".repeat(23)}00` },
      { label: "arrays 32 levels deep", hex: `${"81".repeat(31)}80` },
      { label: "maps 32 levels deep", hex: `${"a16161".repeat(31)}a0` },
      {
        label: "array of 200000 items",
        parts: [
          ["9a00030d40", 1],
          ["00", 200_000],
        ],
      },
    ],
    rejected: [
      { label: "23 in two bytes", hex: "1817" },
      { label: "255 in three bytes", hex: "1900ff" },
      { label: "65535 in five bytes", hex: "1a0000ffff" },
      { label: "2^32 - 1 in nine bytes", hex: "1b00000000ffffffff" },
      { label: "-1 in two bytes", hex: "3800" },
      { label: "text length in two bytes", hex: "780161" },
      { label: "2^53", hex: "1b0020000000000000" },
      { label: "2^64 - 1", hex: "1bffffffffffffffff" },
      { label: "-(2^53)", hex: "3b001fffffffffffff" },
      { label: "half float 1.0", hex: "f93c00" },
      { label: "double 1.5", hex: "fb3ff8000000000000" },
      { label: "NaN", hex: "f97e00" },
      { label: "undefined", hex: "f7" },
      { label: "simple value 16", hex: "f0" },
      { label: "tag 0 (date string)", hex: "c06130" },
      { label: "tag 2 (bignum)", hex: "c24101" },
      { label: "indefinite-length array", hex: "9f00ff" },
      { label: "indefinite-length map", hex: "bf616100ff" },
      { label: "indefinite-length text", hex: "7f6161ff" },
      { label: "indefinite-length bytes", hex: "5f4161ff" },
      { label: "keys out of order", hex: "a2616201616102" },
      { label: "duplicate key", hex: "a2616101616102" },
      { label: "integer map key", hex: "a10100" },
      { label: "key of 24 bytes", hex: `a17818${"61".repeat(24)}00` },
      { label: "key __proto__ with an integer", hex: "a1695f5f70726f746f5f5f01" },
      { label: "key __proto__ with a map", hex: "a1695f5f70726f746f5f5fa0" },
      { label: "key __proto__ with null", hex: "a1695f5f70726f746f5f5ff6" },
      { label: "text that isn't UTF-8", hex: "61ff" },
      { label: "truncated array", hex: "8200" },
      { label: "truncated bytes", hex: "420a" },
      { label: "bytes after the item", hex: "0000" },
      { label: "empty input", hex: "" },
      { label: "arrays 33 levels deep", hex: `${"81".repeat(32)}80` },
      { label: "maps 33 levels deep", hex: `${"a16161".repeat(32)}a0` },
      {
        label: "arrays 100000 levels deep",
        parts: [
          ["81", 100_000],
          ["80", 1],
        ],
      },
    ].map((c) => ({ ...c, error: "FormatError" })),
    bodies: [
      { label: "v = 1", hex: hex(cbor({ v: 1 })), error: null },
      { label: "v = 2", hex: hex(cbor({ v: 2 })), error: "UnsupportedError" },
      { label: "no v", hex: hex(cbor({ x: 1 })), error: "UnsupportedError" },
      { label: "not a map", hex: hex(cbor([1])), error: "FormatError" },
    ],
  };
}

// ---------- trees.json ----------

function trees() {
  const id = (label: string) => det(`tree-page-${label}`, 32);
  const common = { mode: 0o755, mtime: [0, 0] };
  let n = 0;
  const entryId = () => det(`tree-entry-${n++}`, 16);
  const file = (name: string | Buffer) => ({
    name,
    kind: "file",
    id: entryId(),
    ...common,
    size: 0,
    chunks: [],
  });
  const dir = (name: string, ...pages: string[]) => ({
    name,
    kind: "dir",
    id: entryId(),
    ...common,
    tree: pages.map(id),
  });
  const link = (name: string, target: string) => ({
    name,
    kind: "symlink",
    id: entryId(),
    ...common,
    target,
  });
  const without = (e: Json, key: string) => {
    const c = { ...e };
    delete c[key];
    return c;
  };
  /** A file whose chunk IDs are in the chunk lists named by `lists`. */
  const bigFile = (name: string, size: number, ...lists: string[]) => ({
    ...without(file(name), "chunks"),
    size,
    chunkLists: lists.map(id),
  });
  type Lists = Record<string, unknown>;
  /**
   * `pages` maps a label to a page's entries; the root folder is the pages in `root`. `lists` maps
   * a label to the body of a chunk list.
   */
  const tree = (
    label: string,
    pages: Record<string, Json[]>,
    root = ["root"],
    lists: Lists = {},
  ) => ({
    label,
    root: root.map((r) => hex(id(r))),
    pages: Object.fromEntries(
      Object.entries(pages).map(([k, entries]) => [hex(id(k)), hex(cbor({ v: 1, entries }))]),
    ),
    chunkLists: Object.fromEntries(
      Object.entries(lists).map(([k, body]) => [hex(id(k)), hex(cbor(body))]),
    ),
  });
  const bad = (label: string, pages: Record<string, Json[]>, root?: string[], lists?: Lists) => ({
    ...tree(label, pages, root, lists),
    error: "FormatError",
  });
  const chunks = (n: number) => Array.from({ length: n }, (_, i) => det(`tree-chunk-${i}`, 32));
  /** A one-file folder, with that file's entry changed. */
  const badFile = (label: string, change: Json) =>
    bad(label, { root: [{ ...file("a"), ...change }] });
  const notUtf8 = Buffer.from("61ff", "hex");

  return {
    description:
      "Directory trees as decrypted, decompressed tree pages (spec §9): root lists the root folder's page IDs, pages maps a page ID to its payload. The IDs are arbitrary labels, not hashes of the payloads, so feed these to the tree reader after the point where it checks chunk IDs. chunkLists does the same for chunk lists (§9.1). chunks, where present, is how many chunks each file has, in the order of the entries. entries is the total number of entries, counted at every place they appear.",
    accepted: [
      { ...tree("empty folder", { root: [] }), entries: 0 },
      {
        ...tree("files, a folder and a link", {
          root: [file("a"), dir("b", "sub"), link("c", "../outside")],
          sub: [file("a")],
        }),
        entries: 4,
      },
      {
        ...tree("a folder of two pages", { p1: [file("a"), file("b")], p2: [file("c")] }, [
          "p1",
          "p2",
        ]),
        entries: 3,
      },
      {
        ...tree("two identical folders sharing a page", {
          root: [dir("a", "sub"), dir("b", "sub")],
          sub: [file("x")],
        }),
        entries: 4,
      },
      {
        ...tree("names sort by bytes, text and byte strings together", {
          root: [file("Z"), file("a"), file(notUtf8), file("b"), file("é")],
        }),
        entries: 5,
      },
      {
        ...tree("the largest mode, nanoseconds and size", {
          root: [
            {
              ...file("a"),
              mode: 0o7777,
              mtime: [-9007199254740991, 999_999_999],
              size: 9007199254740991,
              chunks: chunks(1),
            },
          ],
        }),
        entries: 1,
      },
      {
        ...tree("unknown keys in an entry", { root: [{ ...file("a"), future: [1] }] }),
        entries: 1,
      },
      {
        ...tree(
          "a file with two chunk lists, next to one with its own chunks",
          { root: [bigFile("a", 5, "l1", "l2"), { ...file("b"), size: 2, chunks: chunks(2) }] },
          ["root"],
          { l1: { v: 1, chunks: chunks(3) }, l2: { v: 1, chunks: chunks(1) } },
        ),
        entries: 2,
        chunks: [4, 2],
      },
    ],
    rejected: [
      bad("file with chunks and chunkLists", {
        root: [{ ...bigFile("a", 5, "l1"), chunks: chunks(1) }],
      }),
      bad("file with no chunk lists in chunkLists", { root: [bigFile("a", 5)] }),
      bad("file with a chunk list ID of 31 bytes", {
        root: [{ ...bigFile("a", 5), chunkLists: [det("x", 31)] }],
      }),
      ...(
        [
          ["empty chunk list", { v: 1, chunks: [] }],
          ["chunk list without chunks", { v: 1 }],
          ["chunk list with a 31-byte ID", { v: 1, chunks: [det("x", 31)] }],
          ["chunk list that isn't a map", [1]],
        ] as [string, unknown][]
      ).map(([label, body]) =>
        bad(label, { root: [bigFile("a", 5, "l1")] }, ["root"], { l1: body }),
      ),
      bad("entry without id", { root: [without(file("a"), "id")] }),
      bad("entry without mode", { root: [without(file("a"), "mode")] }),
      bad("entry without mtime", { root: [without(file("a"), "mtime")] }),
      bad("entry without name", { root: [without(file("a"), "name")] }),
      badFile("name that is a number", { name: 1 }),
      badFile("entry ID of 15 bytes", { id: det("x", 15) }),
      badFile("entry ID as text", { id: "aaaaaaaaaaaaaaaa" }),
      badFile("mode over 0o7777", { mode: 0o10000 }),
      badFile("negative mode", { mode: -1 }),
      badFile("mtime with 10^9 nanoseconds", { mtime: [0, 1_000_000_000] }),
      badFile("mtime with negative nanoseconds", { mtime: [0, -1] }),
      badFile("mtime with one element", { mtime: [0] }),
      badFile("mtime as an integer", { mtime: 0 }),
      badFile("negative size", { size: -5 }),
      badFile("size as text", { size: "5" }),
      badFile("chunk ID of 3 bytes", { size: 1, chunks: [Buffer.from([1, 2, 3])] }),
      badFile("chunk ID that is an integer", { size: 1, chunks: [1] }),
      badFile("chunks is not an array", { chunks: det("x", 32) }),
      bad("folder with a page ID of 31 bytes", {
        root: [{ ...dir("a"), tree: [det("x", 31)] }],
      }),
      bad("link target that is a number", { root: [{ ...link("a", "b"), target: 1 }] }),
      bad("entry that isn't a map", { root: [[1] as unknown as Json] }),
      bad("names out of order", { root: [file("b"), file("a")] }),
      bad("duplicate name", { root: [file("a"), file("a")] }),
      bad("same name as text and as bytes", { root: [file("a"), file(utf8("a"))] }),
      bad("names out of order across pages", { p1: [file("b")], p2: [file("a")] }, ["p1", "p2"]),
      bad("duplicate name across pages", { p1: [file("a")], p2: [file("a")] }, ["p1", "p2"]),
      bad("empty name", { root: [file("")] }),
      bad("name .", { root: [file(".")] }),
      bad("name ..", { root: [file("..")] }),
      bad("name .. as bytes", { root: [file(utf8(".."))] }),
      bad("name with a slash", { root: [file("a/b")] }),
      bad("name with NUL", { root: [file("a\0b")] }),
      bad("bad name inside a subfolder", { root: [dir("a", "sub")], sub: [file("..")] }),
      bad("folder containing itself", { root: [dir("a", "root")] }),
      bad("folder containing its grandparent", {
        root: [dir("a", "sub")],
        sub: [dir("b", "root")],
      }),
      bad("file without size", { root: [without(file("a"), "size")] }),
      bad("file without chunks", { root: [without(file("a"), "chunks")] }),
      bad("folder without tree", { root: [without(dir("a", "sub"), "tree")] }),
      bad("folder with no pages", { root: [dir("a")] }),
      bad("link without target", { root: [without(link("a", "b"), "target")] }),
      bad("unknown kind", { root: [{ ...file("a"), kind: "socket" }] }),
    ],
  };
}

// ---------- pack.json ----------

function pack() {
  const hello = utf8("Hello, Nautilus!\n");
  const big = utf8("All work and no play makes a dull backup.\n".repeat(200));
  const helloId = chunkId(keys.chunkId, 0x10, hello);
  const bigId = chunkId(keys.chunkId, 0x10, big);
  const mtime = [Math.floor(createdMs / 1000) - 3600, 123_456_789];

  const tree = cbor({
    v: 1,
    entries: [
      // Sorted by UTF-8 bytes of name: "big.txt" < "hello.txt" < "link".
      {
        name: "big.txt",
        kind: "file",
        id: det("file-big", 16),
        mode: 0o644,
        mtime,
        size: big.length,
        chunks: [bigId],
      },
      {
        name: "hello.txt",
        kind: "file",
        id: det("file-hello", 16),
        mode: 0o600,
        mtime,
        size: hello.length,
        chunks: [helloId],
      },
      {
        name: "link",
        kind: "symlink",
        id: det("file-link", 16),
        mode: 0o777,
        mtime,
        target: "hello.txt",
      },
    ],
  });
  const treeId = chunkId(keys.chunkId, 0x11, tree);

  // A record is an envelope without its version and type bytes (spec §8.2).
  const record = (o: SealOpts) => seal(o).subarray(2);
  const records = [
    {
      id: helloId,
      type: 0x10,
      bytes: record({
        key: keys.data,
        type: 0x10,
        vaultId,
        name: `chunk/${hex(helloId)}`,
        nonce: det("pack-r1", 24),
        body: hello,
      }),
    },
    {
      id: bigId,
      type: 0x10,
      bytes: record({
        key: keys.data,
        type: 0x10,
        vaultId,
        name: `chunk/${hex(bigId)}`,
        nonce: det("pack-r2", 24),
        body: zstd(big),
        flags: 1,
      }),
    },
    {
      id: treeId,
      type: 0x11,
      bytes: record({
        key: keys.meta,
        type: 0x11,
        vaultId,
        name: `chunk/${hex(treeId)}`,
        nonce: det("pack-r3", 24),
        body: tree,
      }),
    },
  ];
  let offset = 0;
  const locs = records.map((r) => {
    const loc = [r.id, r.type, offset, r.bytes.length];
    offset += r.bytes.length;
    return loc;
  });

  const packName = hex(det("pack-name", 32));
  const packKey = `packs/${packName.slice(0, 2)}/${packName}`;
  type Loc = [Buffer, number, number, number];
  const recordBytes = cat(...records.map((r) => r.bytes));
  const makePack = (
    chunks: unknown[],
    label: string,
    trailerLen?: number,
    content: Buffer = recordBytes,
  ) => {
    const trailer = seal({
      key: keys.meta,
      type: 0x20,
      vaultId,
      name: packKey,
      nonce: det(label, 24),
      body: cbor({ v: 1, chunks }),
    });
    return cat(content, trailer, u32(trailerLen ?? trailer.length));
  };
  const packBytes = makePack(locs, "pack-trailer");

  const [l0, l1, l2] = locs as [Loc, Loc, Loc];
  const bad = (
    label: string,
    error: string,
    chunks: unknown[],
    trailerLen?: number,
    content?: Buffer,
  ) => ({
    label,
    bytes: hex(makePack(chunks, `pack-bad-${label}`, trailerLen, content)),
    error,
  });
  const GAP = 1024;
  const gap = Buffer.alloc(GAP, 0x47);
  const moved = (l: Loc): Loc => [l[0], l[1], l[2] + GAP, l[3]];
  const malformed = [
    bad("records out of order", "FormatError", [l1, l0, l2]),
    bad("the same record twice", "FormatError", [l0, l0, l1, l2]),
    bad("overlapping records", "FormatError", [l0, [l1[0], l1[1], l1[2] - 1, l1[3]], l2]),
    bad("record running into the trailer", "FormatError", [
      l0,
      l1,
      [l2[0], l2[1], l2[2], l2[3] + 1],
    ]),
    bad("record beyond the end of the pack", "FormatError", [l0, l1, [l2[0], l2[1], 1e9, l2[3]]]),
    bad("record too short to be one", "FormatError", [
      [l0[0], l0[1], 0, 40],
      [l1[0], l1[1], 40, l0[3] + l1[3] - 40],
      l2,
    ]),
    bad("boundary between two records one byte early", "AuthError", [
      [l0[0], l0[1], 0, l0[3] - 1],
      [l1[0], l1[1], l1[2] - 1, l1[3] + 1],
      l2,
    ]),
    bad(
      "bytes before the first record",
      "FormatError",
      [l0, l1, l2].map(moved),
      undefined,
      cat(gap, recordBytes),
    ),
    bad(
      "bytes between two records",
      "FormatError",
      [l0, moved(l1), moved(l2)],
      undefined,
      cat(recordBytes.subarray(0, l1[2]), gap, recordBytes.subarray(l1[2])),
    ),
    bad(
      "bytes between the last record and the trailer",
      "FormatError",
      locs,
      undefined,
      cat(recordBytes, gap),
    ),
    bad("first record left out of the trailer", "FormatError", [l1, l2]),
    bad("last record left out of the trailer", "FormatError", [l0, l1]),
    bad("no records", "FormatError", [], undefined, Buffer.alloc(0)),
    bad("data chunk listed as a tree page", "AuthError", [[l0[0], 0x11, l0[2], l0[3]], l1, l2]),
    bad("tree page listed as a chunk list", "AuthError", [l0, l1, [l2[0], 0x12, l2[2], l2[3]]]),
    bad("record of a type that isn't a chunk", "FormatError", [
      [l0[0], 0x40, l0[2], l0[3]],
      l1,
      l2,
    ]),
    bad("record of an unknown type", "UnsupportedError", [[l0[0], 0x55, l0[2], l0[3]], l1, l2]),
    bad("two records' IDs swapped", "AuthError", [
      [l1[0], l0[1], l0[2], l0[3]],
      [l0[0], l1[1], l1[2], l1[3]],
      l2,
    ]),
    bad("chunk-loc with three elements", "FormatError", [l0.slice(0, 3), l1, l2]),
    bad("trailerLen larger than the pack", "FormatError", locs, 0xffffffff),
    bad("trailerLen of zero", "FormatError", locs, 0),
    { label: "pack of 3 bytes", bytes: "000000", error: "FormatError" },
  ];

  const indexKey = `index/${hex(det("index-name", 32))}`;
  const indexPack = { pack: Buffer.from(packName, "hex"), chunks: locs };
  const indexPayload = cbor({ v: 1, packs: [indexPack] });
  const badIndex = (label: string, pack: Record<string, unknown>) => ({
    label,
    payload: hex(cbor({ v: 1, packs: [pack] })),
    error: "FormatError",
  });
  const lastLoc = locs.at(-1)!;
  const malformedIndexes = [
    // 41 bytes: the shortest envelope (§6.2) less the two bytes a record leaves off (§8.2).
    badIndex("record of 40 bytes", {
      ...indexPack,
      chunks: [...locs.slice(0, -1), [lastLoc[0], lastLoc[1], lastLoc[2], 40]],
    }),
    badIndex("records out of offset order", { ...indexPack, chunks: [...locs].reverse() }),
    badIndex("no chunks", { ...indexPack, chunks: [] }),
    badIndex("pack name of 31 bytes", {
      ...indexPack,
      pack: Buffer.from(packName, "hex").subarray(0, 31),
    }),
  ];
  const index = seal({
    key: keys.meta,
    type: 0x30,
    vaultId,
    name: indexKey,
    nonce: det("index-nonce", 24),
    body: indexPayload,
  });

  const snapKey = `snapshots/${hex(det("snapshot-name", 32))}`;
  const snapBody = {
    v: 1,
    time: createdMs,
    device: det("device-laptop", 16),
    roots: [{ path: "/home/user/Documents", tree: [treeId] }],
    tags: ["vector"],
    stats: { files: 2, bytes: hello.length + big.length, newBytes: hello.length + big.length },
  };
  const snapPayload = cbor(snapBody);
  const root = snapBody.roots[0]!;
  const badSnapshot = (label: string, body: Record<string, unknown>) => ({
    label,
    payload: hex(cbor(body)),
    error: "FormatError",
  });
  const without = (k: string) =>
    Object.fromEntries(Object.entries(snapBody).filter(([x]) => x !== k));
  const malformedSnapshots = [
    // time-ms is a uint (§3): a time before 1970 is never written, and readers refuse it.
    badSnapshot("negative time", { ...snapBody, time: -1 }),
    badSnapshot("time as text", { ...snapBody, time: "2026-01-01T00:00:00Z" }),
    badSnapshot("no time", without("time")),
    badSnapshot("no device", without("device")),
    badSnapshot("device of 15 bytes", { ...snapBody, device: det("device-laptop", 15) }),
    badSnapshot("no roots", { ...snapBody, roots: [] }),
    badSnapshot("root without tree pages", { ...snapBody, roots: [{ ...root, tree: [] }] }),
    badSnapshot("tree page ID of 31 bytes", {
      ...snapBody,
      roots: [{ ...root, tree: [treeId.subarray(0, 31)] }],
    }),
    badSnapshot("root path that is a number", { ...snapBody, roots: [{ ...root, path: 7 }] }),
    badSnapshot("parent of 31 bytes", { ...snapBody, parent: det("parent", 31) }),
    badSnapshot("tag that is bytes", { ...snapBody, tags: [Buffer.from("vector")] }),
    badSnapshot("negative stats.files", {
      ...snapBody,
      stats: { ...snapBody.stats, files: -1 },
    }),
  ];
  const snapshot = seal({
    key: keys.meta,
    type: 0x40,
    vaultId,
    name: snapKey,
    nonce: det("snapshot-nonce", 24),
    body: snapPayload,
  });

  write("pack.json", {
    description:
      "A pack holding two data chunks and one tree page, its index file and a snapshot. Keys derive from the VK in primitives.json.",
    vaultId: hex(vaultId),
    pack: {
      key: packKey,
      bytes: hex(packBytes),
      chunkIds: { hello: hex(helloId), big: hex(bigId), tree: hex(treeId) },
    },
    index: { key: indexKey, envelope: hex(index), payload: hex(indexPayload) },
    snapshot: { key: snapKey, envelope: hex(snapshot), payload: hex(snapPayload) },
    malformedNote:
      "Each malformed pack has the same S3 key as pack. Reading its trailer and opening every record it lists must fail with the given class.",
    malformed,
    malformedIndexesNote:
      "Index file payloads (§8.3) that readers must reject with the given class when parsing them.",
    malformedIndexes,
    malformedSnapshotsNote:
      "Snapshot payloads (§10) that readers must reject with the given class when parsing them.",
    malformedSnapshots,
    treePayload: hex(tree),
    expectedRestore: [
      { path: "/home/user/Documents/big.txt", kind: "file", mode: 0o644, mtime, content: hex(big) },
      {
        path: "/home/user/Documents/hello.txt",
        kind: "file",
        mode: 0o600,
        mtime,
        content: hex(hello),
      },
      {
        path: "/home/user/Documents/link",
        kind: "symlink",
        mode: 0o777,
        mtime,
        target: "hello.txt",
      },
    ],
  });
}

mkdirSync(OUT_DIR, { recursive: true });
write("primitives.json", primitives());
write("cbor.json", cborCases());
write("envelope.json", envelopes());
vault();
write("trees.json", trees());
pack();
