/**
 * Writes the seed corpus in fuzz/corpus/<target>/: small, valid inputs drawn from the test
 * vectors and from core's own writers, so the fuzzer starts from the accepting paths.
 * Deterministic; rerun after a format change with `pnpm fuzz:seeds`. Crashers that were
 * fixed live alongside these files and are never overwritten (their names start with crash-).
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { compress } from "zstd-napi";
import {
  cborEncode,
  chunkId,
  encodeChunkList,
  encodeIndexFile,
  encodeLock,
  encodePackTrailer,
  encodeSnapshot,
  encodeTreePage,
  emptyVaultBody,
  encodeVaultBody,
  EnvelopeType,
  paddedLength,
  recoveryKeyToWords,
  SecretKey,
  toB64u,
  type EntryKind,
  type VaultBody,
} from "@nautilus/core";
import {
  frameEnvelopeInput,
  FUZZ_CHUNK_ID_KEY,
  FUZZ_TYPES,
  fuzzName,
  sealPlaintext,
  type TargetName,
} from "./targets.js";

const fuzzDir = dirname(dirname(fileURLToPath(import.meta.url))); // from fuzz/dist
const vectors = join(fuzzDir, "../../../docs/format/test-vectors");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const vector = (f: string): any => JSON.parse(readFileSync(join(vectors, f), "utf8"));

const seeds: Record<TargetName, Record<string, Uint8Array>> = {
  envelope: {},
  envelopePlaintext: {},
  cbor: {},
  vaultBody: {},
  vaultJson: {},
  recoveryWords: {},
  encoding: {},
  packTrailer: {},
  indexFile: {},
  treePage: {},
  chunkList: {},
  snapshot: {},
  lock: {},
};

/** Writer framing (spec §6.1): flags, body, 0x80, zeros to the padded length. */
function frame(type: EnvelopeType, body: Uint8Array, flags: number): Buffer {
  const unpadded = 1 + body.length;
  const out = Buffer.alloc(paddedLength(type, unpadded + 1));
  out[0] = flags;
  out.set(body, 1);
  out[unpadded] = 0x80;
  return out;
}

const hexName = (t: EnvelopeType) => `type-${t.toString(16).padStart(2, "0")}`;

// Envelopes: one plain and one zstd per type, sealed under the fuzz key.
for (const type of FUZZ_TYPES) {
  const payload =
    type === EnvelopeType.KeySlot
      ? Buffer.alloc(32, 0x11)
      : Buffer.from(
          "nautilus fuzz seed ".repeat(8).slice(0, type === EnvelopeType.Lock ? 64 : 152),
        );
  const variants: [string, Buffer][] = [["plain", frame(type, payload, 0)]];
  if (type !== EnvelopeType.KeySlot) variants.push(["zstd", frame(type, compress(payload), 1)]);
  const id = chunkId(FUZZ_CHUNK_ID_KEY, type, payload);
  for (const [label, plaintext] of variants) {
    const env = sealPlaintext(type, fuzzName(type, payload), plaintext);
    seeds.envelope[`${hexName(type)}-${label}`] = frameEnvelopeInput(type, id, env);
    seeds.envelopePlaintext[`${hexName(type)}-${label}`] = frameEnvelopeInput(type, id, plaintext);
  }
}

// CBOR and vault bodies.
const vectorBody = Buffer.from(vector("vault-inputs.json").body.payload, "hex");
const bodies: Record<string, VaultBody> = {
  empty: emptyVaultBody(),
  "one-device": {
    ...emptyVaultBody([
      { id: "AQEBAQEBAQE", type: "recovery", created: 1700000000, hash: Buffer.alloc(32, 8) },
    ]),
    devices: [
      { id: Buffer.alloc(16, 1), name: "laptop", pub: Buffer.alloc(32, 2), added: 1700000000 },
    ],
    fileRequests: [],
  },
  "revoked-and-request": {
    ...emptyVaultBody(),
    rev: 7,
    history: Array.from({ length: 6 }, (_, i) => Buffer.alloc(32, i)),
    requires: ["future-feature"],
    devices: [
      {
        id: Buffer.alloc(16, 3),
        name: "old phone",
        pub: Buffer.alloc(32, 4),
        added: 1600000000,
        revoked: 1700000000,
      },
    ],
    fileRequests: [
      {
        id: Buffer.alloc(16, 5),
        pub: Buffer.alloc(32, 6),
        priv: Buffer.alloc(32, 7),
        created: 1700000000,
        expires: 1800000000,
        folder: "/Inbox",
      },
    ],
    future: ["unknown", 1, null, true],
  },
};
seeds.vaultBody.vector = vectorBody;
seeds.cbor["vault-body-vector"] = vectorBody;
for (const [label, body] of Object.entries(bodies)) {
  seeds.vaultBody[label] = encodeVaultBody(body);
  seeds.cbor[`vault-body-${label}`] = encodeVaultBody(body);
}
const values: Record<string, unknown> = {
  "uint-edges": [0, 23, 24, 255, 256, 65535, 65536, 4294967295, Number.MAX_SAFE_INTEGER],
  "neg-edges": [-1, -24, -25, -256, -257, Number.MIN_SAFE_INTEGER],
  "text-and-bytes": { a: "", b: "héllo", c: new Uint8Array([0, 1, 2]), d: new Uint8Array(0) },
  nested: { v: 1, x: [[[{ y: [null, true, false] }]]] },
};
for (const [label, v] of Object.entries(values)) seeds.cbor[label] = cborEncode(v);

// vault.json: the vector document and a minimal one.
const vaultJsonText = readFileSync(join(vectors, "vault.json"));
seeds.vaultJson.vector = vaultJsonText;
seeds.vaultJson.minimal = Buffer.from(
  JSON.stringify({
    format: "nautilus-vault",
    version: 1,
    requires: [],
    vaultId: toB64u(Buffer.alloc(16, 9)),
    created: "2026-01-01T00:00:00Z",
    keySlots: [{ id: toB64u(Buffer.alloc(8, 1)), type: "recovery", wrappedKey: "AAAA" }],
    body: "",
  }),
);

// Recovery words: the vector, a fixed key, its 4-letter prefixes, and odd spacing and case.
const vectorWords: string = vector("vault-inputs.json").recoveryWords;
const k = SecretKey.from(Buffer.alloc(32, 0xa5));
const fixedWords = recoveryKeyToWords(k);
k.dispose();
seeds.recoveryWords.vector = Buffer.from(vectorWords);
seeds.recoveryWords.fixed = Buffer.from(fixedWords);
seeds.recoveryWords.prefixes = Buffer.from(
  fixedWords
    .split(" ")
    .map((w) => w.slice(0, 4))
    .join(" "),
);
seeds.recoveryWords["case-and-spacing"] = Buffer.from(
  "  " + vectorWords.toUpperCase().split(" ").join(" \t\n ") + "\n",
);

// Encodings.
seeds.encoding["b64u-16"] = Buffer.from(toB64u(Buffer.alloc(16, 0xfb)));
seeds.encoding["b64u-1"] = Buffer.from("_w");
seeds.encoding["hex-32"] = Buffer.from("00ff".repeat(16));
seeds.encoding.empty = Buffer.alloc(0);

// Packs, indexes, trees, snapshots and locks (spec §8–§11.4).
const id32 = (b: number) => Buffer.alloc(32, b);
const locs = [
  { id: id32(1), type: EnvelopeType.DataChunk, offset: 0, length: 1024 },
  { id: id32(2), type: EnvelopeType.TreePage, offset: 1024, length: 2048 },
  { id: id32(3), type: EnvelopeType.ChunkList, offset: 3072, length: 1024 },
] as const;
const trailerSeed = (from: readonly (typeof locs)[number][], extra = {}) => {
  let recordsEnd = 0;
  const chunks = from.map((c) => {
    const at = recordsEnd;
    recordsEnd += c.length;
    return { ...c, offset: at };
  });
  const payload = encodePackTrailer({ ...extra, chunks }, recordsEnd);
  // trailerLen and pack length as packTrailerSpan sees them: a 200-byte trailer envelope.
  const head = Buffer.alloc(8);
  head.writeUInt32BE(200, 0);
  head.writeUInt32BE(recordsEnd + 200 + 4, 4);
  return Buffer.concat([head, payload]);
};
seeds.packTrailer.one = trailerSeed(locs.slice(0, 1));
seeds.packTrailer.three = trailerSeed(locs);
seeds.packTrailer["unknown-key"] = trailerSeed(locs.slice(1), { later: [1, "x"] });

const pk = vector("pack.json");
seeds.indexFile.vector = Buffer.from(pk.index.payload, "hex");
seeds.indexFile.empty = encodeIndexFile({ packs: [] });
seeds.indexFile["gaps-and-supersedes"] = encodeIndexFile({
  packs: [
    { pack: id32(9), chunks: [locs[0], locs[2]] },
    { pack: id32(8), chunks: [locs[1]], note: "x" },
  ],
  supersedes: [id32(7), id32(6)],
});

const mtime: [number, number] = [1_700_000_000, 999_999_999];
const entry = (name: string | Buffer, kind: EntryKind, more: object) => ({
  name,
  kind,
  id: Buffer.alloc(16, 0x1d),
  mode: 0o644,
  mtime,
  ...more,
});
seeds.treePage.vector = Buffer.from(pk.treePayload, "hex");
seeds.treePage.empty = encodeTreePage({ entries: [] });
seeds.treePage.kinds = encodeTreePage({
  entries: [
    entry("a", "file", { size: 0, chunks: [] }),
    entry("b", "dir", { tree: [id32(4)] }),
    entry("c", "symlink", { target: "../x" }),
    entry(Buffer.from([0xff, 0xfe]), "file", { size: 5, chunkLists: [id32(5)], extra: true }),
  ],
});
seeds.treePage["mode-and-negative-time"] = encodeTreePage({
  entries: [entry("z", "file", { mode: 0o7777, mtime: [-1, 0], size: 1, chunks: [id32(1)] })],
});

seeds.chunkList.one = encodeChunkList({ chunks: [id32(1)] });
seeds.chunkList.many = encodeChunkList({ chunks: Array.from({ length: 40 }, (_, i) => id32(i)) });

seeds.snapshot.vector = Buffer.from(pk.snapshot.payload, "hex");
seeds.snapshot.minimal = encodeSnapshot({
  time: 0,
  device: Buffer.alloc(16, 2),
  roots: [{ path: "/", tree: [id32(1)] }],
});
seeds.snapshot.full = encodeSnapshot({
  time: 1_700_000_000_000,
  device: Buffer.alloc(16, 2),
  roots: [
    { path: Buffer.from([0x2f, 0xff]), tree: [id32(1), id32(2)] },
    { path: "/home", tree: [id32(3)], later: 1 },
  ],
  parent: id32(9),
  tags: ["daily", ""],
  stats: { files: 3, bytes: 1000, newBytes: 10 },
});

seeds.lock.shared = encodeLock({
  device: Buffer.alloc(16, 3),
  kind: "shared",
  purpose: "backup",
  time: 1_700_000_000_000,
  expires: 1_700_001_800_000,
});
seeds.lock.exclusive = encodeLock({
  device: Buffer.alloc(16, 4),
  kind: "exclusive",
  purpose: "prune",
  time: 1,
  expires: 2,
  host: "later key",
});

let n = 0;
for (const [target, files] of Object.entries(seeds)) {
  const dir = join(fuzzDir, "corpus", target);
  mkdirSync(dir, { recursive: true });
  for (const [label, bytes] of Object.entries(files)) {
    writeFileSync(join(dir, `seed-${label}`), bytes);
    n++;
  }
}
console.log(`wrote ${n} seeds to ${join(fuzzDir, "corpus")}`);
