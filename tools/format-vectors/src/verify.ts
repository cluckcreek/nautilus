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
import sodium from "sodium-native";
import { wordlist } from "@scure/bip39/wordlists/english";
import { decode as cborDecodeRaw, encode as cborEncode, rfc8949EncodeOptions } from "cborg";
import { DecompressStream } from "zstd-napi";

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
    if (typeof x === "number" && !Number.isInteger(x)) throw new FormatError("CBOR float");
    if (Array.isArray(x)) x.forEach(walk);
    else if (x && typeof x === "object" && !(x instanceof Uint8Array)) {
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
    meta: hkdf(vk, "nautilus/v1/meta"),
    localDb: hkdf(vk, "nautilus/v1/local-db"),
  };
}
type Keys = ReturnType<typeof deriveSubkeys>;

export const recoveryKek = (r: Uint8Array) => hkdf(r, "nautilus/v1/recovery-kek");

export function passphraseKek(pass: string, kdf: unknown): Buffer {
  if (!kdf || typeof kdf !== "object") throw new FormatError("kdf missing");
  const { alg, opslimit, memlimit, salt } = kdf as Record<string, unknown>;
  if (alg !== "argon2id13") throw new UnsupportedError(`kdf alg ${String(alg)}`);
  if (!Number.isInteger(opslimit) || !Number.isInteger(memlimit) || typeof salt !== "string") {
    throw new FormatError("kdf fields");
  }
  const ops = opslimit as number;
  const mem = memlimit as number;
  if (ops < 2 || ops > 16 || mem < 64 * 2 ** 20 || mem > 4 * 2 ** 30 || mem % 1024 !== 0) {
    throw new FormatError("kdf parameters out of bounds");
  }
  const saltBytes = fromB64u(salt);
  if (saltBytes.length !== 16) throw new FormatError("salt length");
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
    if (idx < 0) throw new FormatError(`unknown word "${w}"`);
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

function decompressBounded(frame: Uint8Array, max: number): Buffer {
  const out: Buffer[] = [];
  let total = 0;
  // Window at most the limit rounded up to a power of two (spec §6.2 step 6).
  const ds = new DecompressStream({ windowLogMax: Math.max(10, Math.ceil(Math.log2(max))) });
  // Feed in small pieces and stop as soon as the limit is passed (spec §6.2 step 6).
  let err: unknown;
  ds.on("data", (b: Buffer) => {
    total += b.length;
    if (total > max) {
      err ??= new FormatError("decompressed payload exceeds limit");
      ds.destroy();
    } else out.push(b);
  });
  ds.on("error", (e) => (err ??= e));
  // zstd-napi streams process synchronously inside write() for in-memory input.
  for (let i = 0; i < frame.length && !err; i += 4096) ds.write(frame.subarray(i, i + 4096));
  if (!err) ds.end();
  if (err)
    throw err instanceof FormatError ? err : new FormatError(`zstd: ${(err as Error).message}`);
  return Buffer.concat(out);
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
  if (pt.length - (end - 1) > 4096) throw new FormatError("padding too long");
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

export function parseVaultJson(text: string) {
  const doc = JSON.parse(text) as unknown;
  if (!isObj(doc)) throw new FormatError("vault.json not an object");
  if (doc.format !== "nautilus-vault" || doc.version !== 1)
    throw new UnsupportedError("vault format/version");
  if (!Array.isArray(doc.requires)) throw new FormatError("requires");
  if (doc.requires.length > 0) throw new UnsupportedError(`requires: ${doc.requires.join(", ")}`);
  if (typeof doc.vaultId !== "string") throw new FormatError("vaultId");
  const vaultId = fromB64u(doc.vaultId);
  if (vaultId.length !== 16) throw new FormatError("vaultId length");
  if (!Array.isArray(doc.keySlots) || doc.keySlots.length === 0) throw new FormatError("keySlots");
  const ids = new Set<string>();
  for (const s of doc.keySlots as unknown[]) {
    if (!isObj(s) || typeof s.id !== "string" || typeof s.type !== "string")
      throw new FormatError("slot");
    if (fromB64u(s.id).length !== 8) throw new FormatError("slot id length");
    if (ids.has(s.id)) throw new FormatError("duplicate slot id");
    ids.add(s.id);
  }
  if (typeof doc.body !== "string") throw new FormatError("body");
  return { doc, vaultId, slots: doc.keySlots as Obj[], body: fromB64u(doc.body) };
}

export function unlock(
  v: ReturnType<typeof parseVaultJson>,
  secret: { passphrase: string } | { words: string },
): Buffer {
  const wanted = "passphrase" in secret ? "passphrase" : "recovery";
  let lastErr: unknown = new AuthError("no matching slot");
  for (const s of v.slots) {
    if (s.type !== wanted) continue; // unknown types are skipped (spec §7.2)
    const kek =
      "passphrase" in secret
        ? passphraseKek(secret.passphrase, s.kdf)
        : recoveryKek(wordsToRecoveryKey(secret.words));
    try {
      const vk = openEnvelope({
        envelope: fromB64u(s.wrappedKey as string),
        expectedType: 0x01,
        key: kek,
        vaultId: v.vaultId,
        name: `keyslot/${s.id as string}`,
      });
      if (vk.length !== 32) throw new FormatError("VK length");
      return vk;
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr;
}

function readTree(
  pages: Uint8Array[],
  loadChunk: (id: Uint8Array, type: number) => Buffer,
  seen: Set<string>,
) {
  const entries: Obj[] = [];
  let prev: Buffer | null = null;
  for (const id of pages) {
    const key = toHex(id);
    if (seen.has(key)) throw new FormatError("tree cycle");
    const page = body(loadChunk(id, 0x11), "tree page");
    if (!Array.isArray(page.entries)) throw new FormatError("tree entries");
    for (const e of page.entries as unknown[]) {
      if (!isObj(e)) throw new FormatError("tree entry");
      const nameBytes =
        typeof e.name === "string"
          ? Buffer.from(e.name, "utf8")
          : Buffer.from(e.name as Uint8Array);
      if (
        nameBytes.length === 0 ||
        nameBytes.includes(0x2f) ||
        nameBytes.includes(0) ||
        [".", ".."].includes(nameBytes.toString())
      ) {
        throw new FormatError("bad entry name");
      }
      if (prev && Buffer.compare(prev, nameBytes) >= 0)
        throw new FormatError("tree entries out of order or duplicated");
      prev = nameBytes;
      bstr(e.id, 16, "entry id");
      if (e.kind === "file") {
        if (!Number.isInteger(e.size) || !Array.isArray(e.chunks))
          throw new FormatError("file entry");
      } else if (e.kind === "dir") {
        if (!Array.isArray(e.tree) || e.tree.length === 0) throw new FormatError("dir entry");
      } else if (e.kind === "symlink") {
        if (typeof e.target !== "string" && !(e.target instanceof Uint8Array))
          throw new FormatError("symlink entry");
      } else throw new FormatError(`entry kind ${String(e.kind)}`);
      entries.push(e);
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
  check("argon2id: rejects out-of-bounds parameters", () =>
    expectError(
      () =>
        passphraseKek("x", {
          alg: "argon2id13",
          opslimit: 1,
          memlimit: 64 * 2 ** 20,
          salt: "AAAAAAAAAAAAAAAAAAAAAA",
        }),
      "FormatError",
    ),
  );
  for (const c of p.chunkIds) {
    check(`chunk id: type 0x${c.type.toString(16)}`, () =>
      eq(chunkId(fromHex(c.key), c.type, fromHex(c.payload)), c.id, "chunk ID"),
    );
  }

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
  const v = parseVaultJson(readFileSync(join(dir, "vault.json"), "utf8"));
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
    const vkV = fromHex(vi.vk);
    const payload = openEnvelope({
      envelope: v.body,
      expectedType: 0x02,
      key: deriveSubkeys(vkV).meta,
      vaultId: v.vaultId,
      name: "vault.json",
    });
    const b = body(payload, "vault body");
    if (!Array.isArray(b.devices) || !Array.isArray(b.fileRequests)) return "body shape";
    const dev = b.devices[0] as Obj;
    if (
      toHex(bstr(dev.id, 16, "device id")) !== vi.body.decoded.devices[0].id ||
      dev.name !== "Laptop"
    )
      return "device";
    return eq(payload, vi.body.payload, "body payload");
  });

  // pack.json
  const pk = load("pack.json");
  const vaultIdP = fromHex(pk.vaultId);
  const packBytes = fromHex(pk.pack.bytes);
  const chunks = new Map<string, Buffer>();
  check("pack: trailer parses and lists all records", () => {
    const tLen = packBytes.readUInt32BE(packBytes.length - 4);
    const trailerStart = packBytes.length - 4 - tLen;
    const trailer = body(
      openEnvelope({
        envelope: packBytes.subarray(trailerStart, packBytes.length - 4),
        expectedType: 0x20,
        key: keys.meta,
        vaultId: vaultIdP,
        name: pk.pack.key,
      }),
      "trailer",
    );
    let lastEnd = 0;
    for (const loc of trailer.chunks as [Uint8Array, number, number, number][]) {
      const [id, type, offset, length] = loc;
      if (offset < lastEnd || offset + length > trailerStart)
        return "records overlap or run into trailer";
      lastEnd = offset + length;
      const payload = openEnvelope({
        envelope: packBytes.subarray(offset, offset + length),
        expectedType: type,
        key: type === 0x10 ? keys.data : keys.meta,
        vaultId: vaultIdP,
        name: `chunk/${toHex(bstr(id, 32, "chunk id"))}`,
        chunkIdKey: keys.chunkId,
      });
      chunks.set(`${type}:${toHex(id)}`, payload);
    }
    return chunks.size === 3 ? undefined : `expected 3 chunks, got ${chunks.size}`;
  });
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
      for (const ent of readTree(root.tree as Uint8Array[], loadChunk, new Set())) {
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
