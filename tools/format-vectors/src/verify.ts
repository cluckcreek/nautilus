/**
 * Verifies docs/format/test-vectors against docs/format/v1.md.
 *
 * Every read goes through the independent reader in @nautilus/restore-cli, which is written from
 * the spec and shares no code with generate.ts or @nautilus/core: it follows the reading rules of
 * §6.2 (check order, error classes, limits) rather than mirroring how the vectors were produced.
 * What is left here checks what writers must produce: cut points and padded lengths.
 *
 * Usage: pnpm vectors:verify   (from the repo root); exits non-zero on any failure.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import sodium from "sodium-native";
import {
  body,
  bstr,
  checkKdf,
  chunkId,
  cborDecode,
  deriveSubkeys,
  fileChunks,
  FormatError,
  fromHex,
  openEnvelope,
  openTrailer,
  openVaultBody,
  packKey,
  parseIndex,
  parseSnapshot,
  parseVaultJson,
  passphraseKek,
  readDir,
  readPack,
  trailerSpan,
  recoveryKek,
  toHex,
  unlock,
  wordsToRecoveryKey,
  type Entry,
  type Keys,
  type Loc,
  type LoadPage,
  type Obj,
} from "@nautilus/restore-cli/reader";

export const VECTOR_DIR = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../../docs/format/test-vectors",
);

// ---------- what writers must produce ----------

/** Gear table entry (spec §8.1). */
export function gearEntry(key: Uint8Array, i: number): Buffer {
  const out = Buffer.alloc(32);
  sodium.crypto_generichash(out, Buffer.from([0x67, 0x65, 0x61, 0x72, i]), Buffer.from(key));
  return out.subarray(0, 8);
}

/**
 * Where a file is cut (spec §8.1). The hash is kept as two 32-bit halves, so this shares no
 * arithmetic with the generator's BigInt version.
 */
export function cutPoints(key: Uint8Array, data: Uint8Array): number[] {
  const hi = new Uint32Array(256);
  const lo = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    const e = gearEntry(key, i);
    hi[i] = e.readUInt32BE(0);
    lo[i] = e.readUInt32BE(4);
  }
  const MIN = 256 * 1024;
  const NORMAL = 1024 * 1024;
  const MAX = 8 * 1024 * 1024;
  const cuts: number[] = [];
  for (let start = 0; start < data.length;) {
    const end = Math.min(start + MAX, data.length);
    let at = end;
    if (data.length - start > MIN) {
      let h = 0;
      let l = 0;
      for (let p = start + MIN; p < end; p++) {
        const b = data[p]!;
        const low = l * 2 + lo[b]!; // under 2^34, so exact
        h = (h * 2 + hi[b]! + Math.floor(low / 2 ** 32)) % 2 ** 32;
        l = low % 2 ** 32;
        // The top 22 or 18 bits of 64 are the top 22 or 18 of the high half.
        if (h < (p - start < NORMAL ? 2 ** 10 : 2 ** 14)) {
          at = p + 1;
          break;
        }
      }
    }
    cuts.push(at);
    start = at;
  }
  return cuts;
}

/** The plaintext length a writer must produce (spec §6.1) for n bytes of flags, body and 0x80. */
export function paddedLength(type: number, n: number): number {
  if (type === 0x01) return Math.ceil(n / 64) * 64;
  const L = n + 24 + 16;
  let E = 0;
  while (2 ** (E + 1) <= L) E++;
  let S = 1;
  while (2 ** S <= E) S++;
  const g = Math.max(1024, 2 ** (E - S));
  return Math.ceil(L / g) * g - 24 - 16;
}

/** A directory and everything below it, as the vector checks count it. */
export interface TreeNode {
  entry: Entry;
  children: TreeNode[];
  chunks: Uint8Array[];
}

/** Reads a whole tree with the independent reader (spec §9, §9.1). */
export async function readTree(
  pages: readonly Uint8Array[],
  load: LoadPage,
  ancestors?: ReadonlySet<string>,
): Promise<TreeNode[]> {
  const out: TreeNode[] = [];
  for (const e of await readDir(pages, load, ancestors))
    out.push({
      entry: e,
      children: e.kind === "dir" ? await readTree(e.tree!, load, e.ancestors) : [],
      chunks: e.kind === "file" ? await fileChunks(e, load) : [],
    });
  return out;
}

// ---------- the checks ----------

export interface Result {
  name: string;
  ok: boolean;
  detail?: string;
}

async function expectError(fn: () => unknown, cls: string): Promise<string | undefined> {
  try {
    await fn();
    return `expected ${cls}, got success`;
  } catch (e) {
    return (e as Error).name === cls
      ? undefined
      : `expected ${cls}, got ${(e as Error).name}: ${(e as Error).message}`;
  }
}

export async function verifyAll(dir = VECTOR_DIR): Promise<Result[]> {
  const results: Result[] = [];
  // Checks run in order once all are queued: a later pack check uses chunks an earlier one read.
  const queue: (() => Promise<void>)[] = [];
  type Outcome = string | undefined | void;
  const check = (name: string, fn: () => Outcome | Promise<Outcome>) =>
    queue.push(async () => {
      try {
        const d = await fn();
        results.push(d ? { name, ok: false, detail: d } : { name, ok: true });
      } catch (e) {
        results.push({ name, ok: false, detail: `${(e as Error).name}: ${(e as Error).message}` });
      }
    });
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
  check("subkeys: body", () => eq(keys.body, p.subkeys.body, "body key"));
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
  for (const c of p.cutPoints.cases)
    check(`chunker: ${c.label}`, () => {
      let data: Buffer;
      if (c.byte !== undefined) data = Buffer.alloc(c.length, c.byte);
      else {
        const blocks: Buffer[] = [];
        for (let i = 0; i * 32 < c.length; i++) {
          const block = Buffer.alloc(32);
          const n = Buffer.alloc(4);
          n.writeUInt32BE(i);
          sodium.crypto_generichash(block, Buffer.concat([fromHex(c.seed), n]));
          blocks.push(block);
        }
        data = Buffer.concat(blocks).subarray(0, c.length);
      }
      const cuts = cutPoints(fromHex(p.gearTable.key), data);
      return JSON.stringify(cuts) === JSON.stringify(c.cuts) ? undefined : `cut at ${cuts.join()}`;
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
  const itemBytes = (c: { hex?: string; parts?: [string, number][] }) =>
    c.parts ? Buffer.concat(c.parts.map(([h, n]) => fromHex(h.repeat(n)))) : fromHex(c.hex!);
  const cb = load("cbor.json");
  for (const c of cb.accepted)
    check(`cbor: accepts ${c.label}`, () => void cborDecode(itemBytes(c)));
  for (const c of cb.rejected)
    check(`cbor: rejects ${c.label}`, () => expectError(() => cborDecode(itemBytes(c)), c.error));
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
    const { payload, body: b, damaged } = openVaultBody(v, fromHex(vi.vk));
    if (damaged.length) return "damaged slots";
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
        return { key, damaged: openVaultBody(doc, key).damaged };
      };
      if (c.error) return expectError(open, c.error);
      const { key, damaged } = open();
      if (JSON.stringify(damaged) !== JSON.stringify(c.damaged))
        return `damaged: ${damaged.join()}`;
      return eq(key, vi.vk, "VK");
    });
  }

  // trees.json
  const tr = load("trees.json");
  const readTreeCase = (c: {
    root: string[];
    pages: Record<string, string>;
    chunkLists: Record<string, string>;
  }) =>
    readTree(c.root.map(fromHex), (id, type) => {
      const page = (type === 0x11 ? c.pages : c.chunkLists)[toHex(id)];
      if (page === undefined) throw new Error("the vector has no such page");
      return fromHex(page);
    });
  const countEntries = (t: TreeNode[]): number =>
    t.reduce((n, e) => n + 1 + countEntries(e.children), 0);
  for (const c of tr.accepted)
    check(`tree: accepts ${c.label}`, async () => {
      const t = await readTreeCase(c);
      if (c.chunks && JSON.stringify(t.map((e) => e.chunks.length)) !== JSON.stringify(c.chunks))
        return "chunk counts";
      const n = countEntries(t);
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
    // Every record is a multiple of 1 KiB, so a pack's size doesn't count them (spec §6.1).
    const bytes = fromHex(pk.pack.bytes);
    if ((bytes.length - 4 - bytes.readUInt32BE(bytes.length - 4)) % 1024 !== 0)
      return "record lengths are not multiples of 1024";
    return chunks.size === 3 ? undefined : `expected 3 chunks, got ${chunks.size}`;
  });
  for (const c of pk.malformed)
    check(`pack: rejects ${c.label}`, () =>
      expectError(() => readPack(fromHex(c.bytes), pk.pack.key, keys, vaultIdP), c.error),
    );
  for (const c of pk.malformedIndexes)
    check(`pack: rejects index file with ${c.label}`, () =>
      expectError(() => parseIndex(fromHex(c.payload)), c.error),
    );
  for (const c of pk.malformedSnapshots)
    check(`pack: rejects snapshot with ${c.label}`, () =>
      expectError(() => parseSnapshot(fromHex(c.payload)), c.error),
    );
  check("pack: index file matches trailer", () => {
    const payload = openEnvelope({
      envelope: fromHex(pk.index.envelope),
      expectedType: 0x30,
      key: keys.meta,
      vaultId: vaultIdP,
      name: pk.index.key,
    });
    const idx = parseIndex(payload);
    const ip = idx.packs[0]!;
    if (idx.packs.length !== 1 || packKey(toHex(ip.pack)) !== pk.pack.key) return "pack name";
    // The index must place each chunk exactly where the pack's trailer does.
    const bytes = fromHex(pk.pack.bytes);
    const { recordsEnd, trailerEnd } = trailerSpan(bytes.length, bytes.subarray(-4));
    const trailer = openTrailer(
      bytes.subarray(recordsEnd, trailerEnd),
      pk.pack.key,
      recordsEnd,
      keys,
      vaultIdP,
    );
    const locs = (l: Loc[]) =>
      JSON.stringify(l.map((c) => [toHex(c.id), c.type, c.offset, c.length]));
    if (locs(ip.chunks) !== locs(trailer)) return "index and trailer disagree";
    return eq(payload, pk.index.payload, "index payload");
  });
  check("pack: snapshot restores the expected files", async () => {
    const snap = parseSnapshot(
      openEnvelope({
        envelope: fromHex(pk.snapshot.envelope),
        expectedType: 0x40,
        key: keys.meta,
        vaultId: vaultIdP,
        name: pk.snapshot.key,
      }),
    );
    const loadChunk = (id: Uint8Array, type: number) => {
      const c = chunks.get(`${type}:${toHex(id)}`);
      if (!c) throw new FormatError(`missing chunk ${toHex(id)}`);
      return c;
    };
    const out: Obj[] = [];
    for (const root of snap.roots) {
      for (const { entry: ent, chunks: ids } of await readTree(root.tree, loadChunk)) {
        const path = `${root.path as string}/${ent.name as string}`;
        if (ent.kind === "file") {
          const content = Buffer.concat(ids.map((id) => loadChunk(id, 0x10)));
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

  for (const run of queue) await run();
  return results;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const results = await verifyAll();
  for (const r of results)
    console.log(`${r.ok ? "ok  " : "FAIL"} ${r.name}${r.detail ? ` — ${r.detail}` : ""}`);
  const failed = results.filter((r) => !r.ok).length;
  console.log(`\n${results.length - failed}/${results.length} checks passed`);
  process.exit(failed ? 1 : 0);
}
