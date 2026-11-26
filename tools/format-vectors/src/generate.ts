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
  meta: "nautilus/v1/meta",
  localDb: "nautilus/v1/local-db",
} as const;

function subkeys(vk: Uint8Array) {
  return {
    data: hkdf(vk, SUBKEY_INFO.data),
    chunkId: hkdf(vk, SUBKEY_INFO.chunkId),
    meta: hkdf(vk, SUBKEY_INFO.meta),
    localDb: hkdf(vk, SUBKEY_INFO.localDb),
  };
}

const ARGON_MIN = { opslimit: 2, memlimit: 64 * 1024 * 1024 };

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

/** ISO/IEC 7816-4: 0x80 then zeros up to a multiple of blockSize (always at least one byte). */
function pad(data: Uint8Array, blockSize: number): Buffer {
  const padLen = blockSize - (data.length % blockSize);
  const out = Buffer.alloc(data.length + padLen);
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
  blockSize?: number;
  version?: number;
  /** Override plaintext entirely (for malformed-padding negatives). */
  rawPlaintext?: Uint8Array;
}

function seal(o: SealOpts): Buffer {
  const version = o.version ?? 1;
  const flags = o.flags ?? 0;
  const blockSize = o.blockSize ?? (o.type === 0x10 || o.type === 0x11 ? 64 : 1024);
  const plaintext = o.rawPlaintext
    ? Buffer.from(o.rawPlaintext)
    : pad(cat(Buffer.from([flags]), o.body), blockSize);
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

  return {
    description: "Format v1 primitives. All byte strings are hex.",
    subkeys: {
      vk: hex(vk),
      info: SUBKEY_INFO,
      data: hex(keys.data),
      chunkId: hex(keys.chunkId),
      meta: hex(keys.meta),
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
    ],
  };
}

// ---------- envelope.json ----------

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

  const negative = [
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

// ---------- vault.json + vault-inputs.json ----------

function vault() {
  const passphrase = "correct horse battery staple";
  const salt = det("vault-passphrase-salt", 16);
  const passSlotId = b64u(det("slot-passphrase-id", 8));
  const recSlotId = b64u(det("slot-recovery-id", 8));
  const kek = argon2id(passphrase, salt, ARGON_MIN.opslimit, ARGON_MIN.memlimit);

  const wrap = (k: Buffer, id: string, label: string) =>
    b64u(
      seal({
        key: k,
        type: 0x01,
        vaultId,
        name: `keyslot/${id}`,
        nonce: det(label, 24),
        body: vk,
        blockSize: 64,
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
  const bodyPayload = cbor({ v: 1, devices: [laptop], fileRequests: [request] });
  const body = seal({
    key: keys.meta,
    type: 0x02,
    vaultId,
    name: "vault.json",
    nonce: det("vault-body-nonce", 24),
    body: bodyPayload,
  });

  const doc = {
    format: "nautilus-vault",
    version: 1,
    requires: [],
    vaultId: b64u(vaultId),
    created,
    keySlots: [
      {
        id: passSlotId,
        type: "passphrase",
        created,
        kdf: {
          alg: "argon2id13",
          opslimit: ARGON_MIN.opslimit,
          memlimit: ARGON_MIN.memlimit,
          salt: b64u(salt),
        },
        wrappedKey: wrap(kek, passSlotId, "slot-passphrase-nonce"),
      },
      {
        id: recSlotId,
        type: "recovery",
        created,
        wrappedKey: wrap(recoveryKek, recSlotId, "slot-recovery-nonce"),
      },
      {
        // Unknown slot types must be skipped and preserved (future shared vaults).
        id: b64u(det("slot-future-id", 8)),
        type: "member-x25519",
        created,
        recipient: b64u(det("slot-future-recipient", 32)),
        wrappedKey: b64u(det("slot-future-wrapped", 64)),
      },
    ],
    body: b64u(body),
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
      payload: hex(bodyPayload),
      decoded: { v: 1, devices: [hexify(laptop)], fileRequests: [hexify(request)] },
    },
    expectations: [
      "Unlocking with passphrase or recoveryWords yields vk.",
      "Unlocking with wrongPassphrase fails with AuthError on the passphrase slot.",
      "The member-x25519 slot is skipped, not an error.",
      "Opening body with the meta key derived from vk yields body.payload.",
      "Opening body with vaultId changed in any bit fails with AuthError.",
    ],
  };

  writeFileSync(join(OUT_DIR, "vault.json"), JSON.stringify(doc, null, 2) + "\n");
  console.log("wrote vault.json");
  write("vault-inputs.json", inputs);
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

  const records = [
    {
      id: helloId,
      type: 0x10,
      env: seal({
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
      env: seal({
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
      env: seal({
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
    const loc = [r.id, r.type, offset, r.env.length];
    offset += r.env.length;
    return loc;
  });

  const packName = hex(det("pack-name", 32));
  const packKey = `packs/${packName.slice(0, 2)}/${packName}`;
  const trailer = seal({
    key: keys.meta,
    type: 0x20,
    vaultId,
    name: packKey,
    nonce: det("pack-trailer", 24),
    body: cbor({ v: 1, chunks: locs }),
  });
  const packBytes = cat(...records.map((r) => r.env), trailer, u32(trailer.length));

  const indexKey = `index/${hex(det("index-name", 32))}`;
  const indexPayload = cbor({
    v: 1,
    packs: [{ pack: Buffer.from(packName, "hex"), chunks: locs }],
  });
  const index = seal({
    key: keys.meta,
    type: 0x30,
    vaultId,
    name: indexKey,
    nonce: det("index-nonce", 24),
    body: indexPayload,
  });

  const snapKey = `snapshots/${hex(det("snapshot-name", 32))}`;
  const snapPayload = cbor({
    v: 1,
    time: createdMs,
    device: det("device-laptop", 16),
    roots: [{ path: "/home/user/Documents", tree: [treeId] }],
    tags: ["vector"],
    stats: { files: 2, bytes: hello.length + big.length, newBytes: hello.length + big.length },
  });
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
write("envelope.json", envelopes());
vault();
pack();
