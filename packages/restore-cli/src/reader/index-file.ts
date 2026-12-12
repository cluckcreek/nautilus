/** Index files (spec §8.3): where each chunk lies, and which files count. */
import { body, bstr, ids, list, map, toHex } from "./encoding.js";
import { FormatError } from "./errors.js";
import { MIN_RECORD, parseLoc, type Loc } from "./pack.js";

export interface IndexPack {
  /** The pack's name, 32 bytes. */
  pack: Uint8Array;
  chunks: Loc[];
}
export interface Index {
  packs: IndexPack[];
  supersedes: Uint8Array[];
}

export const indexKey = (nameHex: string): string => `index/${nameHex}`;

export function parseIndex(payload: Uint8Array): Index {
  const b = body(payload, "index");
  const packs = list(b.packs, "index packs").map((x, i) => {
    const p = map(x, `packs[${i}]`);
    const pack = bstr(p.pack, 32, `packs[${i}] pack`);
    const raw = list(p.chunks, `packs[${i}] chunks`);
    if (raw.length === 0) throw new FormatError(`packs[${i}] lists no chunks`);
    const chunks = raw.map((c, j) => parseLoc(c, `packs[${i}] chunks[${j}]`));
    let end = 0;
    for (const [j, loc] of chunks.entries()) {
      // "in increasing offset order, without overlaps"
      if (loc.offset < end)
        throw new FormatError(`packs[${i}] chunks[${j}] out of order or overlapping`);
      if (loc.length < MIN_RECORD) throw new FormatError(`packs[${i}] chunks[${j}] too short`);
      end = loc.offset + loc.length;
    }
    return { pack, chunks };
  });
  const supersedes = b.supersedes === undefined ? [] : ids(b.supersedes, 32, "supersedes");
  return { packs, supersedes };
}

/**
 * The index files that count (spec §8.3): all present files but those another present file
 * supersedes. Keys are index names in hex.
 */
export function liveIndexes(files: ReadonlyMap<string, Index>): string[] {
  const hidden = new Set<string>();
  for (const [name, f] of files)
    for (const s of f.supersedes) if (toHex(s) !== name) hidden.add(toHex(s));
  return [...files.keys()].filter((n) => !hidden.has(n));
}
