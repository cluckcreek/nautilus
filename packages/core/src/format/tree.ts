import { FormatError } from "../errors.js";
import {
  array,
  cborEncode,
  decodeBody,
  isMap,
  withoutUndefined,
  type CborMap,
  type Unversioned,
} from "./cbor.js";
import { toHex } from "./encoding.js";
import { EnvelopeType } from "./envelope.js";

/** File timestamps: `[seconds, nanoseconds]` with 0 ≤ nanoseconds < 10⁹ (spec §3). */
export type Timespec = [seconds: number, nanoseconds: number];

export type EntryKind = "file" | "dir" | "symlink";

/** One entry of a tree page (spec §9). Unknown keys are preserved. */
export interface TreeEntry extends CborMap {
  /** One path component; bytes only if the OS name isn't valid UTF-8. */
  name: string | Uint8Array;
  kind: EntryKind;
  /** Stable file ID, 16 bytes. */
  id: Uint8Array;
  /** Permission bits, 0 to 0o7777. */
  mode: number;
  mtime: Timespec;
  /** Files: byte length. */
  size?: number;
  /** Files: data chunk IDs in file order. */
  chunks?: Uint8Array[];
  /** Large files, instead of `chunks`: chunk list IDs in order (spec §9.1). */
  chunkLists?: Uint8Array[];
  /** Dirs: tree page IDs in order. */
  tree?: Uint8Array[];
  /** Symlinks: the target as stored. Never followed. */
  target?: string | Uint8Array;
}

/** A tree page (spec §9). Unknown keys are preserved. */
export interface TreePage extends CborMap {
  v: 1;
  entries: TreeEntry[];
}

/** A chunk list (spec §9.1). Unknown keys are preserved. */
export interface ChunkList extends CborMap {
  v: 1;
  chunks: Uint8Array[];
}

/** Largest mode a tree entry may carry (spec §9). */
export const MAX_MODE = 0o7777;
/** Files of more than this many chunks MUST use chunk lists (spec §9.1). */
export const CHUNK_LIST_THRESHOLD = 4096;
/** Writers SHOULD fill every chunk list but the last to this many IDs (spec §9.1). */
export const CHUNK_LIST_SIZE = 65536;

const KINDS: ReadonlySet<unknown> = new Set(["file", "dir", "symlink"]);

/** The bytes a name sorts by (spec §9): UTF-8 for text, the bytes themselves otherwise. */
export const nameBytes = (name: string | Uint8Array): Buffer =>
  typeof name === "string"
    ? Buffer.from(name, "utf8")
    : Buffer.from(name.buffer, name.byteOffset, name.length);

/** True if `name` may be a path component in a tree (spec §9). */
export function isValidName(name: Uint8Array): boolean {
  if (name.length === 0 || name.includes(0x2f) || name.includes(0x00)) return false;
  return !(name[0] === 0x2e && (name.length === 1 || (name.length === 2 && name[1] === 0x2e)));
}

function idList(x: unknown, what: string, size: number, nonEmpty: boolean): Uint8Array[] {
  if (!Array.isArray(x)) throw new FormatError(`${what} must be an array`);
  if (nonEmpty && x.length === 0) throw new FormatError(`${what} must not be empty`);
  for (const [i, id] of x.entries())
    if (!(id instanceof Uint8Array) || id.length !== size)
      throw new FormatError(`${what}[${i}] must be ${size} bytes`);
  return x as Uint8Array[];
}

const isNameValue = (x: unknown): x is string | Uint8Array =>
  typeof x === "string" || x instanceof Uint8Array;

/**
 * Checks one entry against spec §9: required fields per kind, and every listed field that is
 * present matches its definition, whatever the kind.
 */
export function checkTreeEntry(e: unknown, where: string): TreeEntry {
  if (!isMap(e)) throw new FormatError(`${where} must be a map`);
  const fail = (msg: string): never => {
    throw new FormatError(`${where}: ${msg}`);
  };
  if (!isNameValue(e.name)) fail("name must be text or bytes");
  if (!isValidName(nameBytes(e.name as string | Uint8Array)))
    fail("name is empty, . or .., or holds / or NUL");
  if (!KINDS.has(e.kind)) fail("kind must be file, dir or symlink");
  if (!(e.id instanceof Uint8Array) || e.id.length !== 16) fail("id must be 16 bytes");
  if (
    typeof e.mode !== "number" ||
    !Number.isSafeInteger(e.mode) ||
    e.mode < 0 ||
    e.mode > MAX_MODE
  )
    fail("mode must be 0 to 0o7777");
  const t = e.mtime;
  if (
    !Array.isArray(t) ||
    t.length !== 2 ||
    !Number.isSafeInteger(t[0]) ||
    !Number.isSafeInteger(t[1]) ||
    t[1] < 0 ||
    t[1] > 999_999_999
  )
    fail("mtime must be [seconds, nanoseconds] with 0 ≤ nanoseconds < 10^9");
  if (
    e.size !== undefined &&
    (typeof e.size !== "number" || !Number.isSafeInteger(e.size) || e.size < 0)
  )
    fail("size must be an unsigned integer");
  if (e.chunks !== undefined) idList(e.chunks, `${where}.chunks`, 32, false);
  if (e.chunkLists !== undefined) idList(e.chunkLists, `${where}.chunkLists`, 32, true);
  if (e.tree !== undefined) idList(e.tree, `${where}.tree`, 32, true);
  if (e.target !== undefined && !isNameValue(e.target)) fail("target must be text or bytes");
  switch (e.kind) {
    case "file":
      if (e.size === undefined) fail("a file needs size");
      if ((e.chunks === undefined) === (e.chunkLists === undefined))
        fail("a file needs exactly one of chunks and chunkLists");
      break;
    case "dir":
      if (e.tree === undefined) fail("a dir needs tree");
      break;
    case "symlink":
      if (e.target === undefined) fail("a symlink needs target");
      break;
  }
  return e as TreeEntry;
}

/** Checks that names sort strictly by bytes, continuing from `prev`. Returns the last name. */
function checkOrder(entries: readonly TreeEntry[], prev: Buffer | null): Buffer | null {
  for (const [i, e] of entries.entries()) {
    const name = nameBytes(e.name);
    if (prev && Buffer.compare(prev, name) >= 0)
      throw new FormatError(`entries[${i}]: names out of order or duplicated`);
    prev = name;
  }
  return prev;
}

function checkTreePage(m: CborMap): TreePage {
  const entries = array(m, "entries").map((e, i) => checkTreeEntry(e, `entries[${i}]`));
  checkOrder(entries, null);
  return { ...m, v: 1, entries };
}

/** Parses one tree page payload (spec §9). Order across pages is checked by `readDirectory`. */
export function parseTreePage(payload: Uint8Array): TreePage {
  return checkTreePage(decodeBody(payload, "tree page"));
}

/** Encodes a tree page payload. Throws FormatError for one readers would reject. */
export function encodeTreePage(page: Unversioned<TreePage>): Buffer {
  const out = { ...withoutUndefined(page), v: 1, entries: page.entries.map(withoutUndefined) };
  const checked = checkTreePage(out);
  for (const [i, e] of checked.entries.entries())
    if (e.chunks && e.chunks.length > CHUNK_LIST_THRESHOLD)
      throw new FormatError(`entries[${i}]: a file of over 4096 chunks must use chunkLists`);
  return cborEncode(out);
}

function checkChunkList(m: CborMap): ChunkList {
  return { ...m, v: 1, chunks: idList(m.chunks, "chunks", 32, true) };
}

export function parseChunkList(payload: Uint8Array): ChunkList {
  return checkChunkList(decodeBody(payload, "chunk list"));
}

export function encodeChunkList(list: Unversioned<ChunkList>): Buffer {
  const out = { ...withoutUndefined(list), v: 1 };
  checkChunkList(out);
  return cborEncode(out);
}

/** Loads a decrypted tree page (0x11) or chunk list (0x12) payload, chunk ID already checked. */
export type LoadTreeChunk = (
  id: Uint8Array,
  type: typeof EnvelopeType.TreePage | typeof EnvelopeType.ChunkList,
) => Promise<Uint8Array> | Uint8Array;

/** One directory as `readDirectory` returns it. */
export interface Directory {
  entries: TreeEntry[];
  /**
   * The ancestor set to read the subdirectory of `entries[i]` with: the ancestors passed in plus
   * the page that holds that entry. The other pages of this directory aren't its ancestors, so a
   * subdirectory may share them (spec §9).
   */
  ancestorsFor(i: number): ReadonlySet<string>;
}

/**
 * Reads one directory (spec §9): its pages in order, with names sorted and unique across pages.
 * `ancestors` holds the hex IDs of the pages above this directory, each the page that holds the
 * entry leading down here; meeting one again is a cycle (FormatError).
 */
export async function readDirectory(
  pageIds: readonly Uint8Array[],
  load: LoadTreeChunk,
  ancestors: ReadonlySet<string> = new Set(),
): Promise<Directory> {
  idList(pageIds, "tree", 32, true);
  const hex = pageIds.map(toHex);
  for (const h of hex)
    if (ancestors.has(h)) throw new FormatError(`tree page ${h} contains itself`);
  const entries: TreeEntry[] = [];
  const pageOf: number[] = [];
  let prev: Buffer | null = null;
  for (const [p, id] of pageIds.entries()) {
    const page = parseTreePage(await load(id, EnvelopeType.TreePage));
    prev = checkOrder(page.entries, prev);
    for (const e of page.entries) {
      entries.push(e);
      pageOf.push(p);
    }
  }
  const sets = new Map<number, ReadonlySet<string>>();
  return {
    entries,
    ancestorsFor(i) {
      const p = pageOf[i];
      if (p === undefined) throw new RangeError("no such entry");
      let set = sets.get(p);
      if (!set) sets.set(p, (set = new Set([...ancestors, hex[p]!])));
      return set;
    },
  };
}

/** The data chunk IDs of a file entry, in order, reading its chunk lists if it has them (§9.1). */
export async function fileChunkIds(entry: TreeEntry, load: LoadTreeChunk): Promise<Uint8Array[]> {
  if (entry.kind !== "file") throw new FormatError("only files have chunks");
  if (entry.chunks) return entry.chunks;
  const out: Uint8Array[] = [];
  for (const id of entry.chunkLists!)
    for (const c of parseChunkList(await load(id, EnvelopeType.ChunkList)).chunks) out.push(c);
  return out;
}
