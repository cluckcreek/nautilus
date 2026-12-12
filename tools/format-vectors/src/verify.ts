/**
 * Verifies docs/format/test-vectors against docs/format/v1.md.
 *
 * This is a reader written from the spec, independent of generate.ts: it shares no
 * code with it, and it follows the reading rules of §6.2 (check order, error classes,
 * limits) rather than mirroring how the vectors were produced.
 *
 * Usage: pnpm vectors:verify   (from the repo root); exits non-zero on any failure.
 */
import { createHash, hkdfSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { zstdDecompressSync } from "node:zlib";
import sodium from "sodium-native";
import { wordlist } from "@scure/bip39/wordlists/english";
import { decode as cborDecodeRaw, encode as cborEncode, rfc8949EncodeOptions } from "cborg";

export const VECTOR_DIR = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../../docs/format/test-vectors",
);

// ---------- error classes (spec §6.2) ----------

export class FormatError extends Error {
  override name = "FormatError";
}
export class AuthError extends Error {
  override name = "AuthError";
}
export class UnsupportedError extends Error {
  override name = "UnsupportedError";
}

// ---------- encoding ----------

const fromHex = (s: string): Buffer => {
  if (!/^(?:[0-9a-f]{2})*$/.test(s)) throw new FormatError("bad hex");
  return Buffer.from(s, "hex");
};
const toHex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

/** Strict base64url, no padding, canonical trailing bits (spec §3). */
export function fromB64u(s: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new FormatError("bad base64url");
  const b = Buffer.from(s, "base64url");
  if (b.toString("base64url") !== s) throw new FormatError("non-canonical base64url");
  return b;
}

/** Strict deterministic CBOR (spec §3): reject anything that doesn't re-encode identically. */
export function cborDecode(bytes: Uint8Array): unknown {
  let v: unknown;
  try {
    v = cborDecodeRaw(bytes, {
      strict: true,
      rejectDuplicateMapKeys: true,
      allowIndefinite: false,
      allowUndefined: false,
    });
  } catch (e) {
    throw new FormatError(`CBOR: ${(e as Error).message}`);
  }
  const walk = (x: unknown): void => {
    // cborg returns integers beyond 2^53 - 1 as bigint.
    if (typeof x === "bigint" || (typeof x === "number" && !Number.isSafeInteger(x)))
      throw new FormatError("CBOR float, or integer out of range");
    if (Array.isArray(x)) x.forEach(walk);
    else if (x && typeof x === "object" && !(x instanceof Uint8Array)) {
      // A "__proto__" key replaces the prototype of the object cborg builds.
      if (Object.getPrototypeOf(x) !== Object.prototype)
        throw new FormatError("CBOR __proto__ key");
      for (const [k, val] of Object.entries(x)) {
        if (Buffer.byteLength(k) >= 24) throw new FormatError("CBOR map key too long");
        walk(val);
      }
    }
  };
  walk(v);
  if (!Buffer.from(cborEncode(v, rfc8949EncodeOptions)).equals(Buffer.from(bytes))) {
    throw new FormatError("CBOR not deterministically encoded");
  }
  return v;
}

// ---------- keys (spec §5) ----------

const hkdf = (ikm: Uint8Array, info: string) =>
  Buffer.from(hkdfSync("sha256", ikm, Buffer.alloc(0), Buffer.from(info, "ascii"), 32));

export function deriveSubkeys(vk: Uint8Array) {
  return {
    data: hkdf(vk, "nautilus/v1/data"),
    chunkId: hkdf(vk, "nautilus/v1/chunk-id"),
    chunker: hkdf(vk, "nautilus/v1/chunker"),
    meta: hkdf(vk, "nautilus/v1/meta"),
    localDb: hkdf(vk, "nautilus/v1/local-db"),
  };
}
type Keys = ReturnType<typeof deriveSubkeys>;

export const recoveryKek = (r: Uint8Array) => hkdf(r, "nautilus/v1/recovery-kek");

/** Checks a passphrase slot's kdf (spec §5.3, §7.2) without running it. */
function checkKdf(kdf: unknown) {
  if (!kdf || typeof kdf !== "object") throw new FormatError("kdf missing");
  const { alg, opslimit, memlimit, salt } = kdf as Record<string, unknown>;
  if (alg !== "argon2id13") throw new UnsupportedError(`kdf alg ${String(alg)}`);
  if (!Number.isInteger(opslimit) || !Number.isInteger(memlimit) || typeof salt !== "string") {
    throw new FormatError("kdf fields");
  }
  const ops = opslimit as number;
  const mem = memlimit as number;
  if (ops < 2 || ops > 10 || mem < 64 * 2 ** 20 || mem > 2 ** 30 || mem % 1024 !== 0) {
    throw new FormatError("kdf parameters out of bounds");
  }
  const saltBytes = fromB64u(salt);
  if (saltBytes.length !== 16) throw new FormatError("salt length");
  return { saltBytes, ops, mem };
}

export function passphraseKek(pass: string, kdf: unknown): Buffer {
  const { saltBytes, ops, mem } = checkKdf(kdf);
  const out = Buffer.alloc(32);
  sodium.crypto_pwhash(
    out,
    Buffer.from(pass.normalize("NFKC"), "utf8"),
    saltBytes,
    ops,
    mem,
    sodium.crypto_pwhash_ALG_ARGON2ID13,
  );
  return out;
}

/** BIP-39 English, 24 words, with 4-letter prefix acceptance (spec §5.4). */
export function wordsToRecoveryKey(input: string): Buffer {
  const words = input.normalize("NFKD").toLowerCase().trim().split(/\s+/);
  if (words.length !== 24) throw new FormatError("recovery key must be 24 words");
  let bits = "";
  for (const w of words) {
    let idx = wordlist.indexOf(w);
    if (idx < 0 && w.length === 4) {
      const matches = wordlist.filter((x) => x.startsWith(w));
      if (matches.length === 1) idx = wordlist.indexOf(matches[0]!);
    }
    if (idx < 0) throw new FormatError("unknown word");
    bits += idx.toString(2).padStart(11, "0");
  }
  const entropy = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) entropy[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  const checksum = createHash("sha256").update(entropy).digest()[0]!;
  if (parseInt(bits.slice(256), 2) !== checksum)
    throw new FormatError("recovery key checksum mismatch");
  return entropy;
}

export function chunkId(key: Uint8Array, type: number, payload: Uint8Array): Buffer {
  const out = Buffer.alloc(32);
  sodium.crypto_generichash(out, Buffer.concat([Buffer.from([type]), payload]), Buffer.from(key));
  return out;
}

/** Gear table entry (spec §8.1). */
export function gearEntry(key: Uint8Array, i: number): Buffer {
  const out = Buffer.alloc(32);
  sodium.crypto_generichash(out, Buffer.from([0x67, 0x65, 0x61, 0x72, i]), Buffer.from(key));
  return out.subarray(0, 8);
}

// ---------- envelope (spec §6) ----------

const MAX_PAYLOAD: Record<number, number> = {
  0x01: 32,
  0x02: 1 << 20,
  0x10: 8 << 20,
  0x11: 4 << 20,
  0x20: 16 << 20,
  0x30: 64 << 20,
  0x40: 1 << 20,
  0x50: 16 << 20,
  0x60: 16 << 20,
  0x70: 1 << 20,
  0x80: 4 << 10,
};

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

/** The padded length a writer must produce (spec §6.1) for L bytes of flags, body and 0x80. */
export function paddedLength(type: number, L: number): number {
  if (type === 0x01) return Math.ceil(L / 64) * 64;
  let E = 0;
  while (2 ** (E + 1) <= L) E++;
  let S = 1;
  while (2 ** S <= E) S++;
  const g = Math.max(1024, 2 ** (E - S));
  return Math.ceil(L / g) * g;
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

export function openEnvelope(a: OpenArgs): Buffer {
  const env = Buffer.from(a.envelope);
  // 1. length
  if (env.length < 2 + 24 + 16 + 1) throw new FormatError("envelope too short");
  // 2. version
  if (env[0] !== 0x01) throw new UnsupportedError(`envelope version ${env[0]}`);
  // 3. type
  const type = env[1]!;
  if (!(type in MAX_PAYLOAD)) throw new UnsupportedError(`envelope type 0x${type.toString(16)}`);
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
  const payload =
    flags & 1 ? decompressBounded(framed.subarray(1), max) : Buffer.from(framed.subarray(1));
  if (payload.length > max) throw new FormatError("payload exceeds limit");
  // Chunk binding: payload hash must match the chunk ID in the name (spec §8.1).
  if (type === 0x10 || type === 0x11) {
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
) {
  const envelope = Buffer.concat([Buffer.from([0x01, type]), record]);
  // Only chunks are stored as records; §6.2 step 3 sorts out any other type.
  return openEnvelope({ ...a, envelope, expectedType: type === 0x11 ? 0x11 : 0x10 });
}

// ---------- structure checks ----------

type Obj = Record<string, unknown>;
const isObj = (x: unknown): x is Obj =>
  !!x && typeof x === "object" && !Array.isArray(x) && !(x instanceof Uint8Array);
function body(payload: Uint8Array, what: string): Obj {
  const v = cborDecode(payload);
  if (!isObj(v)) throw new FormatError(`${what}: not a map`);
  if (v.v !== 1) throw new UnsupportedError(`${what}: v=${String(v.v)}`);
  return v;
}
const bstr = (x: unknown, n: number, what: string): Uint8Array => {
  if (!(x instanceof Uint8Array) || x.length !== n)
    throw new FormatError(`${what}: expected ${n}-byte bstr`);
  return x;
};

/**
 * A strict JSON reader (RFC 8259) that rejects repeated keys and deep nesting (spec §7), which
 * JSON.parse can't. Scalars go through JSON.parse.
 */
function parseJson(text: string): unknown {
  let i = 0;
  const bad = (what: string): never => {
    throw new FormatError(`JSON: ${what} at ${i}`);
  };
  const space = () => {
    while (i < text.length && " \t\n\r".includes(text[i]!)) i++;
  };
  const scalar = (re: RegExp): unknown => {
    re.lastIndex = i;
    const m = re.exec(text);
    if (!m) return bad("unexpected character");
    i = re.lastIndex;
    try {
      return JSON.parse(m[0]) as unknown;
    } catch {
      return bad("invalid value");
    }
  };
  const STRING = /"(?:[^"\\]|\\.)*"/y;
  const OTHER = /-?[0-9][0-9.eE+-]*|true|false|null/y;
  const value = (depth: number): unknown => {
    space();
    const c = text[i];
    if (c === '"') return scalar(STRING);
    if (c !== "{" && c !== "[") return scalar(OTHER);
    if (depth > 32) return bad("nested too deeply");
    i++;
    const close = c === "{" ? "}" : "]";
    const arr: unknown[] = [];
    const entries = new Map<string, unknown>();
    space();
    if (text[i] === close) i++;
    else
      for (;;) {
        if (c === "{") {
          space();
          if (text[i] !== '"') bad("expected a key");
          const key = scalar(STRING) as string;
          if (entries.has(key)) bad("repeated key");
          space();
          if (text[i++] !== ":") bad("expected a colon");
          entries.set(key, value(depth + 1));
        } else arr.push(value(depth + 1));
        space();
        const next = text[i++];
        if (next === close) break;
        if (next !== ",") bad("expected a comma");
      }
    return c === "{" ? Object.fromEntries(entries) : arr;
  };
  const v = value(1);
  space();
  if (i !== text.length) bad("text after the document");
  return v;
}

export function parseVaultJson(bytes: Uint8Array) {
  if (bytes.length > 2 * 2 ** 20) throw new FormatError("vault.json over 2 MiB");
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new FormatError("vault.json is not UTF-8");
  }
  const doc = parseJson(text); // a byte order mark is not JSON, so this rejects it
  if (!isObj(doc)) throw new FormatError("vault.json not an object");
  if (doc.format !== "nautilus-vault" || doc.version !== 1)
    throw new UnsupportedError("vault format/version");
  const requires = doc.requires;
  if (!Array.isArray(requires) || requires.some((f) => typeof f !== "string"))
    throw new FormatError("requires");
  if (requires.length > 0) throw new UnsupportedError(`requires: ${requires.join(", ")}`);
  if (typeof doc.vaultId !== "string") throw new FormatError("vaultId");
  const vaultId = fromB64u(doc.vaultId);
  if (vaultId.length !== 16) throw new FormatError("vaultId length");
  if (typeof doc.created !== "string") throw new FormatError("created");
  if (!Array.isArray(doc.keySlots) || doc.keySlots.length === 0) throw new FormatError("keySlots");
  const ids = new Set<string>();
  const perType = { passphrase: 0, recovery: 0 } as Record<string, number>;
  for (const s of doc.keySlots as unknown[]) {
    if (
      !isObj(s) ||
      typeof s.id !== "string" ||
      typeof s.type !== "string" ||
      typeof s.wrappedKey !== "string"
    )
      throw new FormatError("slot");
    if (fromB64u(s.id).length !== 8) throw new FormatError("slot id length");
    if (ids.has(s.id)) throw new FormatError("duplicate slot id");
    ids.add(s.id);
    if (Object.hasOwn(perType, s.type) && ++perType[s.type]! > 8)
      throw new FormatError(`more than 8 ${s.type} slots`);
  }
  if (typeof doc.body !== "string") throw new FormatError("body");
  return {
    doc,
    vaultId,
    requires: requires as string[],
    slots: doc.keySlots as Obj[],
    body: fromB64u(doc.body),
  };
}

/** Opens the vault body and checks that it describes this document (spec §7.3). */
export function openVaultBody(v: ReturnType<typeof parseVaultJson>, vk: Uint8Array) {
  const payload = openEnvelope({
    envelope: v.body,
    expectedType: 0x02,
    key: deriveSubkeys(vk).meta,
    vaultId: v.vaultId,
    name: "vault.json",
  });
  const b = body(payload, "vault body");
  if (!Number.isInteger(b.rev) || (b.rev as number) < 1) throw new FormatError("rev");
  if (!Array.isArray(b.requires) || b.requires.some((f) => typeof f !== "string"))
    throw new FormatError("body requires");
  if (
    !Array.isArray(b.slots) ||
    b.slots.some(
      (s) =>
        !isObj(s) ||
        typeof s.id !== "string" ||
        typeof s.type !== "string" ||
        !Number.isInteger(s.created) ||
        (s.created as number) < 0,
    )
  )
    throw new FormatError("body slots");
  if (!Array.isArray(b.devices) || !Array.isArray(b.fileRequests))
    throw new FormatError("body shape");
  if (b.requires.length > 0) throw new UnsupportedError(`requires: ${b.requires.join(", ")}`);
  if (v.requires.length !== b.requires.length) throw new AuthError("requires lists differ");
  const list = (slots: Obj[]) => JSON.stringify(slots.map((s) => [s.id, s.type]));
  if (list(v.slots) !== list(b.slots as Obj[])) throw new AuthError("slot lists differ");
  return { payload, body: b };
}

export function unlock(
  v: ReturnType<typeof parseVaultJson>,
  secret: { passphrase: string } | { words: string },
): Buffer {
  const wanted = "passphrase" in secret ? "passphrase" : "recovery";
  const errors: unknown[] = [];
  for (const s of v.slots) {
    if (s.type !== wanted) continue; // unknown types are skipped (spec §7.2)
    try {
      const kek =
        "passphrase" in secret
          ? passphraseKek(secret.passphrase, s.kdf)
          : recoveryKek(wordsToRecoveryKey(secret.words));
      const vk = openEnvelope({
        envelope: fromB64u(s.wrappedKey as string),
        expectedType: 0x01,
        key: kek,
        vaultId: v.vaultId,
        name: `keyslot/${wanted}/${s.id as string}`,
      });
      if (vk.length !== 32) throw new FormatError("VK length");
      return vk;
    } catch (e) {
      errors.push(e); // a malformed slot is skipped too
    }
  }
  if (errors.length === 0) throw new AuthError("no matching slot");
  throw errors.find((e) => e instanceof AuthError) ?? errors[0];
}

/** Reads a pack from its trailer: every record, opened, keyed by "type:id" (spec §8.2). */
export function readPack(pack: Buffer, name: string, keys: Keys, vaultId: Uint8Array) {
  if (pack.length < 4) throw new FormatError("pack too short");
  const trailerStart = pack.length - 4 - pack.readUInt32BE(pack.length - 4);
  if (trailerStart < 0) throw new FormatError("trailerLen");
  const trailer = body(
    openEnvelope({
      envelope: pack.subarray(trailerStart, pack.length - 4),
      expectedType: 0x20,
      key: keys.meta,
      vaultId,
      name,
    }),
    "trailer",
  );
  if (!Array.isArray(trailer.chunks)) throw new FormatError("trailer chunks");
  const chunks = new Map<string, Buffer>();
  let lastEnd = 0;
  for (const loc of trailer.chunks as unknown[]) {
    if (!Array.isArray(loc) || loc.length !== 4) throw new FormatError("chunk-loc");
    const id = toHex(bstr(loc[0], 32, "chunk id"));
    const [type, offset, length] = loc.slice(1) as number[];
    for (const n of [type, offset, length])
      if (!Number.isInteger(n) || n! < 0) throw new FormatError("chunk-loc number");
    if (offset! < lastEnd || offset! + length! > trailerStart)
      throw new FormatError("records overlap, are out of order, or run into the trailer");
    lastEnd = offset! + length!;
    const payload = openRecord(pack.subarray(offset, lastEnd), type!, {
      key: type === 0x10 ? keys.data : keys.meta,
      vaultId,
      name: `chunk/${id}`,
      chunkIdKey: keys.chunkId,
    });
    chunks.set(`${type}:${id}`, payload);
  }
  return chunks;
}

type LoadPage = (id: Uint8Array) => Uint8Array;

/**
 * Reads one folder's pages and everything below it (spec §9). `above` holds the pages of the
 * folders this one is inside: meeting one of them again is a cycle. A page seen elsewhere is not.
 */
export function readTree(pages: unknown, load: LoadPage, above: ReadonlySet<string> = new Set()) {
  if (!Array.isArray(pages) || pages.length === 0) throw new FormatError("folder without pages");
  const ids = pages.map((p) => bstr(p, 32, "tree page id"));
  const within = new Set([...above, ...ids.map(toHex)]);
  const entries: { entry: Obj; children: ReturnType<typeof readTree> }[] = [];
  let prev: Buffer | null = null;
  for (const id of ids) {
    if (above.has(toHex(id))) throw new FormatError("tree contains itself");
    const page = body(load(id), "tree page");
    if (!Array.isArray(page.entries)) throw new FormatError("tree entries");
    for (const e of page.entries as unknown[]) {
      if (!isObj(e)) throw new FormatError("tree entry");
      if (typeof e.name !== "string" && !(e.name instanceof Uint8Array))
        throw new FormatError("entry name");
      const name = Buffer.from(e.name as string); // UTF-8 for a string, a copy for bytes
      if (
        name.length === 0 ||
        name.includes(0x2f) ||
        name.includes(0) ||
        [".", ".."].includes(name.toString("latin1"))
      )
        throw new FormatError("bad entry name");
      if (prev && Buffer.compare(prev, name) >= 0)
        throw new FormatError("tree entries out of order or duplicated");
      prev = name;
      bstr(e.id, 16, "entry id");
      let children: ReturnType<typeof readTree> = [];
      if (e.kind === "file") {
        if (!Number.isInteger(e.size) || !Array.isArray(e.chunks))
          throw new FormatError("file entry");
      } else if (e.kind === "dir") {
        children = readTree(e.tree, load, within);
      } else if (e.kind === "symlink") {
        if (typeof e.target !== "string" && !(e.target instanceof Uint8Array))
          throw new FormatError("symlink entry");
      } else throw new FormatError("entry kind");
      entries.push({ entry: e, children });
    }
  }
  return entries;
}

// ---------- the checks ----------

export interface Result {
  name: string;
  ok: boolean;
  detail?: string;
}

function expectError(fn: () => unknown, cls: string): string | undefined {
  try {
    fn();
    return `expected ${cls}, got success`;
  } catch (e) {
    return (e as Error).name === cls
      ? undefined
      : `expected ${cls}, got ${(e as Error).name}: ${(e as Error).message}`;
  }
}

export function verifyAll(dir = VECTOR_DIR): Result[] {
  const results: Result[] = [];
  const check = (name: string, fn: () => string | undefined | void) => {
    try {
      const d = fn();
      results.push(d ? { name, ok: false, detail: d } : { name, ok: true });
    } catch (e) {
      results.push({ name, ok: false, detail: `${(e as Error).name}: ${(e as Error).message}` });
    }
  };
  const load = (f: string) => JSON.parse(readFileSync(join(dir, f), "utf8")) as any; // eslint-disable-line @typescript-eslint/no-explicit-any
  const eq = (a: Uint8Array, b: string, what: string) =>
    toHex(a) === b ? undefined : `${what} mismatch`;

  // primitives.json
  const p = load("primitives.json");
  const vk = fromHex(p.subkeys.vk);
  const keys: Keys = deriveSubkeys(vk);
  check("subkeys: data", () => eq(keys.data, p.subkeys.data, "data key"));
  check("subkeys: chunk-id", () => eq(keys.chunkId, p.subkeys.chunkId, "chunk-id key"));
  check("subkeys: chunker", () => eq(keys.chunker, p.subkeys.chunker, "chunker key"));
  check("subkeys: meta", () => eq(keys.meta, p.subkeys.meta, "meta key"));
  check("subkeys: local-db", () => eq(keys.localDb, p.subkeys.localDb, "local-db key"));
  check("recovery: KEK", () =>
    eq(recoveryKek(fromHex(p.recovery.entropy)), p.recovery.recoveryKek, "recovery KEK"),
  );
  for (const [i, c] of (
    p.recovery.acceptedInputs as { input: string; entropy: string }[]
  ).entries()) {
    check(`recovery: accepts input ${i}`, () =>
      eq(wordsToRecoveryKey(c.input), c.entropy, "entropy"),
    );
  }
  for (const c of p.recovery.rejectedInputs as { input: string; reason: string }[]) {
    check(`recovery: rejects (${c.reason})`, () =>
      expectError(() => wordsToRecoveryKey(c.input), "FormatError"),
    );
  }
  for (const c of p.argon2id) {
    check(`argon2id: ${c.label}`, () => {
      const pass = fromHex(c.passphraseUtf8).toString("utf8");
      if (toHex(Buffer.from(pass.normalize("NFKC"), "utf8")) !== c.normalizedUtf8)
        return "NFKC mismatch";
      return eq(
        passphraseKek(pass, {
          alg: "argon2id13",
          opslimit: c.opslimit,
          memlimit: c.memlimit,
          salt: fromHex(c.salt).toString("base64url"),
        }),
        c.kek,
        "KEK",
      );
    });
  }
  check("argon2id: NFC and NFD give the same KEK", () =>
    p.argon2id.find((c: { label: string }) => c.label === "nfc").kek ===
    p.argon2id.find((c: { label: string }) => c.label === "nfd").kek
      ? undefined
      : "differ",
  );
  for (const c of p.argon2idBounds) {
    check(
      `argon2id: opslimit ${c.opslimit}, memlimit ${c.memlimit} ${c.ok ? "ok" : "refused"}`,
      () => {
        const kdf = { alg: "argon2id13", salt: "AAAAAAAAAAAAAAAAAAAAAA", ...c };
        if (!c.ok) return expectError(() => checkKdf(kdf), "FormatError");
        checkKdf(kdf);
      },
    );
  }
  check("chunker: gear table", () => {
    if (p.gearTable.entries.length !== 256) return "not 256 entries";
    const key = fromHex(p.gearTable.key);
    const at = p.gearTable.entries.findIndex(
      (e: string, i: number) => toHex(gearEntry(key, i)) !== e,
    );
    return at < 0 ? undefined : `entry ${at} mismatch`;
  });
  check("padding: padded lengths", () => {
    for (const c of p.paddedLengths)
      if (paddedLength(c.type, c.unpadded) !== c.padded) return `${c.unpadded} mismatch`;
  });
  for (const c of p.chunkIds) {
    check(`chunk id: type 0x${c.type.toString(16)}`, () =>
      eq(chunkId(fromHex(c.key), c.type, fromHex(c.payload)), c.id, "chunk ID"),
    );
  }

  // cbor.json
  const cb = load("cbor.json");
  for (const c of cb.accepted)
    check(`cbor: accepts ${c.label}`, () => void cborDecode(fromHex(c.hex)));
  for (const c of cb.rejected)
    check(`cbor: rejects ${c.label}`, () => expectError(() => cborDecode(fromHex(c.hex)), c.error));
  for (const c of cb.bodies)
    check(`cbor: body, ${c.label}`, () => {
      const read = () => body(fromHex(c.hex), "body");
      if (c.error) return expectError(read, c.error);
      read();
    });

  // envelope.json
  const e = load("envelope.json");
  const vaultIdE = fromHex(e.vaultId);
  const keyByName = (k: string) => keys[k as keyof Keys];
  for (const c of e.positive) {
    check(`envelope: opens ${c.label}`, () => {
      const payload = openEnvelope({
        envelope: fromHex(c.envelope),
        expectedType: c.type,
        key: keyByName(c.key),
        vaultId: vaultIdE,
        name: c.name,
        chunkIdKey: keys.chunkId,
      });
      const L = 2 + (c.compressedBody ?? c.payload).length / 2;
      if (c.envelope.length / 2 !== 42 + paddedLength(c.type, L))
        return "not padded as writers must";
      return eq(payload, c.payload, "payload");
    });
    check(`envelope: opening ${c.label} with a different vault ID fails`, () => {
      const other = Buffer.from(vaultIdE);
      other[0] = other[0]! ^ 0x80;
      return expectError(
        () =>
          openEnvelope({
            envelope: fromHex(c.envelope),
            expectedType: c.type,
            key: keyByName(c.key),
            vaultId: other,
            name: c.name,
            chunkIdKey: keys.chunkId,
          }),
        "AuthError",
      );
    });
  }
  for (const c of e.negative) {
    check(`envelope: rejects ${c.label}`, () =>
      expectError(
        () =>
          openEnvelope({
            envelope: fromHex(c.envelope),
            expectedType: c.expectedType,
            key: keyByName(c.key),
            vaultId: vaultIdE,
            name: c.name,
            chunkIdKey: keys.chunkId,
          }),
        c.error,
      ),
    );
  }

  // vault.json
  const vi = load("vault-inputs.json");
  const v = parseVaultJson(readFileSync(join(dir, "vault.json")));
  check("vault: vaultId", () => eq(v.vaultId, vi.vaultId, "vaultId"));
  check("vault: unlock with passphrase", () =>
    eq(unlock(v, { passphrase: vi.passphrase }), vi.vk, "VK"),
  );
  check("vault: unlock with recovery words", () =>
    eq(unlock(v, { words: vi.recoveryWords }), vi.vk, "VK"),
  );
  check("vault: wrong passphrase fails", () =>
    expectError(() => unlock(v, { passphrase: vi.wrongPassphrase }), "AuthError"),
  );
  check("vault: unknown slot type preserved in document", () =>
    v.slots.some((s) => s.type === "member-x25519") ? undefined : "missing",
  );
  check("vault: body opens and decodes", () => {
    const { payload, body: b } = openVaultBody(v, fromHex(vi.vk));
    const dev = (b.devices as Obj[])[0]!;
    if (
      toHex(bstr(dev.id, 16, "device id")) !== vi.body.decoded.devices[0].id ||
      dev.name !== "Laptop"
    )
      return "device";
    return eq(payload, vi.body.payload, "body payload");
  });

  // vault-variants.json
  for (const c of load("vault-variants.json").cases) {
    check(`vault: ${c.error ? "rejects" : "accepts"} ${c.label}`, () => {
      let bytes: Buffer = c.hex === undefined ? Buffer.from(c.text, "utf8") : fromHex(c.hex);
      if (c.padToBytes)
        bytes = Buffer.concat([bytes, Buffer.alloc(c.padToBytes - bytes.length, 0x20)]);
      const open = () => {
        const doc = parseVaultJson(bytes);
        const key = unlock(
          doc,
          c.unlock === "passphrase" ? { passphrase: vi.passphrase } : { words: vi.recoveryWords },
        );
        openVaultBody(doc, key);
        return key;
      };
      return c.error ? expectError(open, c.error) : eq(open(), vi.vk, "VK");
    });
  }

  // trees.json
  const tr = load("trees.json");
  const readTreeCase = (c: { root: string[]; pages: Record<string, string> }) =>
    readTree(c.root.map(fromHex), (id) => {
      const page = c.pages[toHex(id)];
      if (page === undefined) throw new Error("the vector has no such page");
      return fromHex(page);
    });
  const countEntries = (t: ReturnType<typeof readTree>): number =>
    t.reduce((n, e) => n + 1 + countEntries(e.children), 0);
  for (const c of tr.accepted)
    check(`tree: accepts ${c.label}`, () => {
      const n = countEntries(readTreeCase(c));
      return n === c.entries ? undefined : `expected ${c.entries} entries, got ${n}`;
    });
  for (const c of tr.rejected)
    check(`tree: rejects ${c.label}`, () => expectError(() => readTreeCase(c), c.error));

  // pack.json
  const pk = load("pack.json");
  const vaultIdP = fromHex(pk.vaultId);
  let chunks = new Map<string, Buffer>();
  check("pack: trailer parses and lists all records", () => {
    chunks = readPack(fromHex(pk.pack.bytes), pk.pack.key, keys, vaultIdP);
    return chunks.size === 3 ? undefined : `expected 3 chunks, got ${chunks.size}`;
  });
  for (const c of pk.malformed)
    check(`pack: rejects ${c.label}`, () =>
      expectError(() => readPack(fromHex(c.bytes), pk.pack.key, keys, vaultIdP), c.error),
    );
  check("pack: index file matches trailer", () => {
    const payload = openEnvelope({
      envelope: fromHex(pk.index.envelope),
      expectedType: 0x30,
      key: keys.meta,
      vaultId: vaultIdP,
      name: pk.index.key,
    });
    const idx = body(payload, "index");
    const ip = (idx.packs as Obj[])[0]!;
    if (
      `packs/${toHex(bstr(ip.pack, 32, "pack")).slice(0, 2)}/${toHex(ip.pack as Uint8Array)}` !==
      pk.pack.key
    )
      return "pack name";
    return (ip.chunks as unknown[]).length === 3
      ? eq(payload, pk.index.payload, "index payload")
      : "chunk count";
  });
  check("pack: snapshot restores the expected files", () => {
    const snap = body(
      openEnvelope({
        envelope: fromHex(pk.snapshot.envelope),
        expectedType: 0x40,
        key: keys.meta,
        vaultId: vaultIdP,
        name: pk.snapshot.key,
      }),
      "snapshot",
    );
    const loadChunk = (id: Uint8Array, type: number) => {
      const c = chunks.get(`${type}:${toHex(id)}`);
      if (!c) throw new FormatError(`missing chunk ${toHex(id)}`);
      return c;
    };
    const out: Obj[] = [];
    for (const root of snap.roots as Obj[]) {
      for (const { entry: ent } of readTree(root.tree, (id) => loadChunk(id, 0x11))) {
        const path = `${root.path as string}/${ent.name as string}`;
        if (ent.kind === "file") {
          const content = Buffer.concat(
            (ent.chunks as Uint8Array[]).map((id) => loadChunk(id, 0x10)),
          );
          if (content.length !== ent.size) return `${path}: size mismatch`;
          out.push({
            path,
            kind: "file",
            mode: ent.mode,
            mtime: ent.mtime,
            content: toHex(content),
          });
        } else {
          out.push({ path, kind: ent.kind, mode: ent.mode, mtime: ent.mtime, target: ent.target });
        }
      }
    }
    return JSON.stringify(out) === JSON.stringify(pk.expectedRestore)
      ? undefined
      : "restored files differ from expectedRestore";
  });

  return results;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const results = verifyAll();
  for (const r of results)
    console.log(`${r.ok ? "ok  " : "FAIL"} ${r.name}${r.detail ? ` — ${r.detail}` : ""}`);
  const failed = results.filter((r) => !r.ok).length;
  console.log(`\n${results.length - failed}/${results.length} checks passed`);
  process.exit(failed ? 1 : 0);
}
