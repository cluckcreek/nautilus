/** Trees (spec §9) and chunk lists (§9.1). */
import { body, bstr, ids, isObj, list, textOrBytes, toHex, uint, type Obj } from "./encoding.js";
import { FormatError, LimitError } from "./errors.js";

export type Kind = "file" | "dir" | "symlink";

export interface Entry {
  /** As stored: text, or bytes when the OS name wasn't UTF-8. */
  name: string | Uint8Array;
  kind: Kind;
  id: Uint8Array;
  mode: number;
  mtime: [seconds: number, nanoseconds: number];
  size?: number;
  chunks?: Uint8Array[];
  chunkLists?: Uint8Array[];
  tree?: Uint8Array[];
  target?: string | Uint8Array;
}

/** The bytes a name sorts by: UTF-8 for text, the bytes themselves otherwise. */
export const nameBytes = (name: string | Uint8Array): Buffer =>
  typeof name === "string" ? Buffer.from(name, "utf8") : Buffer.from(name);

const KINDS: ReadonlySet<unknown> = new Set(["file", "dir", "symlink"]);

/**
 * One entry (spec §9). Every field of the definition that is present must match it, whatever the
 * kind; then each kind's required fields must be there.
 */
export function parseEntry(x: unknown, what: string): Entry {
  if (!isObj(x)) throw new FormatError(`${what}: not a map`);
  const e: Obj = x;
  const name = textOrBytes(e.name, `${what} name`);
  const nb = nameBytes(name);
  if (
    nb.length === 0 ||
    nb.includes(0x2f) ||
    nb.includes(0) ||
    nb.equals(Buffer.from(".")) ||
    nb.equals(Buffer.from(".."))
  )
    throw new FormatError(`${what}: name is empty, . or .., or holds / or NUL`);
  if (!KINDS.has(e.kind)) throw new FormatError(`${what}: kind`);
  const out: Entry = {
    name,
    kind: e.kind as Kind,
    id: bstr(e.id, 16, `${what} id`),
    mode: uint(e.mode, `${what} mode`),
    mtime: [0, 0],
  };
  if (out.mode > 0o7777) throw new FormatError(`${what}: mode over 0o7777`);
  const t = list(e.mtime, `${what} mtime`);
  // timespec = [int seconds, uint nanoseconds < 10^9] (spec §3)
  if (t.length !== 2 || !Number.isSafeInteger(t[0])) throw new FormatError(`${what}: mtime`);
  const ns = uint(t[1], `${what} mtime nanoseconds`);
  if (ns > 999_999_999) throw new FormatError(`${what}: mtime nanoseconds`);
  out.mtime = [t[0] as number, ns];
  if (e.size !== undefined) out.size = uint(e.size, `${what} size`);
  if (e.chunks !== undefined) out.chunks = ids(e.chunks, 32, `${what} chunks`);
  if (e.chunkLists !== undefined)
    out.chunkLists = ids(e.chunkLists, 32, `${what} chunkLists`, true);
  if (e.tree !== undefined) out.tree = ids(e.tree, 32, `${what} tree`, true);
  if (e.target !== undefined) out.target = textOrBytes(e.target, `${what} target`);
  if (out.kind === "file") {
    if (out.size === undefined) throw new FormatError(`${what}: file without size`);
    if ((out.chunks === undefined) === (out.chunkLists === undefined))
      throw new FormatError(`${what}: file needs exactly one of chunks and chunkLists`);
  } else if (out.kind === "dir") {
    if (out.tree === undefined) throw new FormatError(`${what}: dir without tree`);
  } else if (out.target === undefined) throw new FormatError(`${what}: symlink without target`);
  return out;
}

/** Checks names sort strictly by bytes, carrying on from `prev`; returns the last name. */
function checkOrder(entries: readonly Entry[], prev: Buffer | null): Buffer | null {
  for (const e of entries) {
    const n = nameBytes(e.name);
    if (prev && Buffer.compare(prev, n) >= 0)
      throw new FormatError("tree entries out of order or duplicated");
    prev = n;
  }
  return prev;
}

/** One tree page (spec §9), its entries in order. */
export function parseTreePage(payload: Uint8Array): Entry[] {
  const entries = list(body(payload, "tree page").entries, "tree entries").map((x, i) =>
    parseEntry(x, `entries[${i}]`),
  );
  checkOrder(entries, null);
  return entries;
}

/** A chunk list (spec §9.1): data chunk IDs in file order. */
export function parseChunkList(payload: Uint8Array): Uint8Array[] {
  return ids(body(payload, "chunk list").chunks, 32, "chunk list chunks", true);
}

/** Loads a tree page (0x11) or chunk list (0x12) payload, its chunk ID already checked. */
export type LoadPage = (id: Uint8Array, type: 0x11 | 0x12) => Uint8Array | Promise<Uint8Array>;

export interface DirEntry extends Entry {
  /**
   * For a dir: the pages above it, to read it with. These are the ancestors of this directory
   * plus the page holding this entry; this directory's other pages aren't its ancestors, so they
   * may appear again below (spec §9).
   */
  ancestors: ReadonlySet<string>;
}

/**
 * How deep a tree the reader follows. The spec sets no limit, but no file system holds paths this
 * deep (PATH_MAX is 4096 bytes), and a hostile tree could otherwise make the walk quadratic.
 */
export const MAX_DEPTH = 2048;

/**
 * Reads one directory: its pages in order, names sorted and unique across pages. Meeting a page
 * that is in `ancestors` means the tree contains itself (FormatError).
 */
export async function readDir(
  pages: readonly Uint8Array[],
  load: LoadPage,
  ancestors: ReadonlySet<string> = new Set(),
): Promise<DirEntry[]> {
  if (pages.length === 0) throw new FormatError("directory without pages");
  if (ancestors.size >= MAX_DEPTH) throw new LimitError(`tree deeper than ${MAX_DEPTH} levels`);
  const hex = pages.map(toHex);
  for (const h of hex) if (ancestors.has(h)) throw new FormatError("tree contains itself");
  const out: DirEntry[] = [];
  let prev: Buffer | null = null;
  for (const [i, id] of pages.entries()) {
    const entries = parseTreePage(await load(id, 0x11));
    prev = checkOrder(entries, prev);
    const below = new Set(ancestors).add(hex[i]!);
    for (const e of entries) out.push({ ...e, ancestors: below });
  }
  return out;
}

/**
 * A file's data chunk IDs in order, from its own list or its chunk lists (spec §9.1). Lists are
 * loaded one at a time as the caller goes, so a huge file doesn't need all its IDs in memory.
 */
export async function* fileChunkIds(e: Entry, load: LoadPage): AsyncGenerator<Uint8Array> {
  if (e.kind !== "file") throw new FormatError("only files have chunks");
  if (e.chunks) return yield* e.chunks;
  for (const id of e.chunkLists!) yield* parseChunkList(await load(id, 0x12));
}

/** All of a file's data chunk IDs, in order. */
export async function fileChunks(e: Entry, load: LoadPage): Promise<Uint8Array[]> {
  const out: Uint8Array[] = [];
  for await (const id of fileChunkIds(e, load)) out.push(id);
  return out;
}
