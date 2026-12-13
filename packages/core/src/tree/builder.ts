/**
 * The tree builder (M1-08): turns what the scanner found, folder by folder in post-order, into
 * tree pages (spec §9), bottom-up, so memory is bounded by the depth of the tree and the size of
 * one folder, not by the snapshot.
 *
 * - A folder's entries go into pages in name order; a new page starts before one would pass the
 *   4 MiB payload limit. An empty folder is one empty page.
 * - A file of more than 4096 chunks keeps its chunk IDs in chunk lists of 65,536 (spec §9.1).
 * - Pages and lists are content-addressed, so a folder whose entries haven't changed encodes to
 *   the same bytes and gets the same page IDs: it adds nothing to the vault. A folder the scanner
 *   didn't walk (`reused`) takes its page IDs from the state database without being encoded.
 * - Entries the OS wouldn't let the scanner read (`unreadable`) stay at their last stored version
 *   where the state database has one; otherwise they're left out, and reported.
 *
 * The builder only writes chunks through `put`; recording state and committing the snapshot are
 * the backup engine's (M1-09), which must:
 * - check that reused page IDs, and an unchanged file's chunks, still exist in the vault before
 *   committing a snapshot that names them (spec §8.3): they never pass through `put`;
 * - record each folder's page IDs (`FileState.tree`, from `onDir`), carrying a reused folder's
 *   stored ones forward, since `putFile` replaces them.
 */
import { NautilusError } from "../errors.js";
import { cborEncode, withoutUndefined } from "../format/cbor.js";
import { EnvelopeType, MAX_PAYLOAD } from "../format/envelope.js";
import {
  CHUNK_LIST_SIZE,
  CHUNK_LIST_THRESHOLD,
  encodeChunkList,
  encodeTreePage,
  MAX_MODE,
  nameBytes,
  type Timespec,
  type TreeEntry,
} from "../format/tree.js";
import type { ScannedDir, ScannedEntry } from "../scan/scanner.js";

/** Stores a tree page or chunk list (e.g. through a PackWriter) and returns its chunk ID. */
export type PutTreeChunk = (
  type: typeof EnvelopeType.TreePage | typeof EnvelopeType.ChunkList,
  payload: Uint8Array,
) => Promise<Uint8Array>;

/** A file's content as the backup engine stored it. */
export interface FileContent {
  /** Data chunk IDs in file order. */
  chunks: Uint8Array[];
  /** Bytes stored: the sum of the chunks' lengths. */
  size: number;
}

export interface TreeBuilderOptions {
  put: PutTreeChunk;
  /**
   * The content of a file the scanner found `new` or `changed`, once the engine has read and
   * stored it; null if it couldn't be read, and then it's kept at its stored version if any.
   */
  content: (entry: ScannedEntry) => Promise<FileContent | null>;
  /** Called once per folder, children first, with the page IDs it was stored as. */
  onDir?: (dir: ScannedDir, tree: Uint8Array[]) => void | Promise<void>;
  /**
   * For tests only: use chunk lists for files of more than this many chunks, and put this many
   * IDs in each, so chunk lists can be tested without GiB-sized files. Readers are unaffected.
   */
  testChunkLists?: { threshold: number; size: number };
  /** For tests only: the most payload bytes in one page. */
  testPageBytes?: number;
}

/** An entry left out of the tree, and why. */
export interface OmittedEntry {
  path: Buffer;
  why: string;
}

export interface BuiltTree {
  /** The root folder's tree page IDs. */
  tree: Uint8Array[];
  files: number;
  /** Bytes of the files in the tree. */
  bytes: number;
  /** Entries left out: new ones that couldn't be read, or whose last version isn't known. */
  omitted: OmittedEntry[];
}

/** A `reused` folder whose page IDs the state database doesn't hold: walk it and build again. */
export class TreeReuseError extends NautilusError {
  constructor(readonly path: Buffer) {
    super(`no stored tree for ${path.toString()}; the folder must be walked`);
  }
}

/** Bytes of a page `{"v": 1, "entries": [...]}` besides its entries: map, keys, array header. */
const PAGE_OVERHEAD = 1 + 2 + 1 + 8 + 5;

function timespec(ns: bigint): Timespec {
  let s = ns / 1_000_000_000n;
  let n = ns % 1_000_000_000n;
  if (n < 0n) {
    s -= 1n;
    n += 1_000_000_000n;
  }
  return [Number(s), Number(n)];
}

const pathKey = (p: Uint8Array) => Buffer.from(p.buffer, p.byteOffset, p.length).toString("latin1");

export class TreeBuilder {
  readonly #o: TreeBuilderOptions;
  readonly #threshold: number;
  readonly #listSize: number;
  readonly #pageBytes: number;

  constructor(o: TreeBuilderOptions) {
    this.#o = o;
    this.#threshold = o.testChunkLists?.threshold ?? CHUNK_LIST_THRESHOLD;
    this.#listSize = o.testChunkLists?.size ?? CHUNK_LIST_SIZE;
    this.#pageBytes = o.testPageBytes ?? MAX_PAYLOAD[EnvelopeType.TreePage];
    if (this.#threshold < 1 || this.#threshold > CHUNK_LIST_THRESHOLD)
      throw new RangeError(`the chunk list threshold must be 1 to ${CHUNK_LIST_THRESHOLD}`);
    if (this.#listSize < 1 || this.#listSize > CHUNK_LIST_SIZE)
      throw new RangeError(`a chunk list holds 1 to ${CHUNK_LIST_SIZE} IDs`);
    if (this.#pageBytes < 1024 || this.#pageBytes > MAX_PAYLOAD[EnvelopeType.TreePage])
      throw new RangeError("the page size must be 1 KiB to 4 MiB");
  }

  /**
   * Builds the tree of one root from the scanner's folders, which come children first and the
   * root last. Throws TreeReuseError for a reused folder with no stored tree.
   */
  async build(dirs: AsyncIterable<ScannedDir>): Promise<BuiltTree> {
    // Finished folders' page IDs, until their parent takes them: the subfolders of each folder
    // on the current path.
    const done = new Map<string, Uint8Array[]>();
    const out: BuiltTree = { tree: [], files: 0, bytes: 0, omitted: [] };
    let root: Uint8Array[] | undefined;
    for await (const dir of dirs) {
      if (root) throw new NautilusError("the scan went on after its root");
      const entries: TreeEntry[] = [];
      for (const c of dir.children) {
        const e = await this.#entry(c, done, out);
        if (e) entries.push(e);
      }
      const tree = await this.pages(entries);
      await this.#o.onDir?.(dir, tree);
      if (dir.entry === null) root = tree;
      else done.set(pathKey(dir.path), tree);
    }
    if (!root) throw new NautilusError("the scan ended without its root");
    if (done.size) throw new NautilusError("a folder was scanned but isn't in its parent");
    out.tree = root;
    return out;
  }

  /** The tree entry for one scanned entry, or null if it's left out. */
  async #entry(
    c: ScannedEntry,
    done: Map<string, Uint8Array[]>,
    out: BuiltTree,
  ): Promise<TreeEntry | null> {
    const base = {
      name: c.name,
      id: c.fileId,
      mode: c.mode & MAX_MODE,
      mtime: c.mtime,
    };
    const prev = c.previous;
    const omit = (why: string) => {
      out.omitted.push({ path: c.path, why });
      return null;
    };
    switch (c.kind) {
      case "dir": {
        let tree: Uint8Array[] | null | undefined;
        if (c.status === "reused" || c.status === "unreadable") {
          tree = prev?.kind === "dir" ? prev.tree : null;
          if (!tree?.length) {
            if (c.status === "reused") throw new TreeReuseError(c.path);
            return omit("the folder couldn't be read, and no earlier version is stored");
          }
        } else {
          const k = pathKey(c.path);
          tree = done.get(k);
          if (!tree) throw new NautilusError(`folder ${c.path.toString()} wasn't built first`);
          done.delete(k);
        }
        return { ...base, kind: "dir", tree };
      }
      case "symlink":
        // The state database keeps no link targets: one that can't be read now is left out.
        if (c.target === undefined) return omit("the link couldn't be read");
        return { ...base, kind: "symlink", target: c.target };
      case "file": {
        let content: FileContent | null = null;
        if (c.status === "unchanged" && c.chunks) content = { chunks: c.chunks, size: c.size };
        else if (c.status === "new" || c.status === "changed") content = await this.#o.content(c);
        let meta = base;
        // Read again: `content` may have found the stored version unusable and dropped it.
        const last = c.previous;
        if (!content && last?.kind === "file" && last.chunks) {
          // Its stored version, with that version's mode and time, not today's.
          content = { chunks: last.chunks, size: last.size };
          meta = { ...base, mode: last.mode & MAX_MODE, mtime: timespec(last.mtimeNs) };
        }
        if (!content) return omit("the file couldn't be read, and no earlier version is stored");
        out.files++;
        out.bytes += content.size;
        return { ...meta, kind: "file", size: content.size, ...(await this.#chunks(content)) };
      }
    }
  }

  /** `chunks`, or `chunkLists` for a file of many chunks (spec §9.1). */
  async #chunks(c: FileContent): Promise<{ chunks: Uint8Array[] } | { chunkLists: Uint8Array[] }> {
    if (c.chunks.length <= this.#threshold) return { chunks: c.chunks };
    const lists: Uint8Array[] = [];
    for (let i = 0; i < c.chunks.length; i += this.#listSize) {
      const payload = encodeChunkList({ chunks: c.chunks.slice(i, i + this.#listSize) });
      lists.push(await this.#o.put(EnvelopeType.ChunkList, payload));
    }
    return { chunkLists: lists };
  }

  /**
   * Stores one folder's entries, which must be sorted by name bytes (spec §9), as tree pages and
   * returns their IDs. A page holds as many entries as fit; an empty folder is one empty page.
   */
  async pages(entries: readonly TreeEntry[]): Promise<Uint8Array[]> {
    const ids: Uint8Array[] = [];
    let page: TreeEntry[] = [];
    let bytes = PAGE_OVERHEAD;
    const flush = async () => {
      const payload = encodeTreePage({ entries: page });
      if (payload.length > this.#pageBytes)
        throw new NautilusError("a tree page came out larger than planned");
      ids.push(await this.#o.put(EnvelopeType.TreePage, payload));
      page = [];
      bytes = PAGE_OVERHEAD;
    };
    let prev: Buffer | null = null;
    for (const e of entries) {
      const name = nameBytes(e.name);
      if (prev && Buffer.compare(prev, name) >= 0)
        throw new NautilusError("tree entries must be sorted by name, each name once");
      prev = name;
      const size = cborEncode(withoutUndefined(e)).length;
      if (PAGE_OVERHEAD + size > this.#pageBytes)
        throw new NautilusError("a tree entry is too large for a page");
      if (page.length && bytes + size > this.#pageBytes) await flush();
      page.push(e);
      bytes += size;
    }
    if (page.length || ids.length === 0) await flush();
    return ids;
  }
}
