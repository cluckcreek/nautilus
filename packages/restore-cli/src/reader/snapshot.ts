/** Snapshots (spec §10). */
import { body, bstr, ids, isObj, list, map, textOrBytes, tstr, uint } from "./encoding.js";
import { FormatError } from "./errors.js";

export interface Root {
  path: string | Uint8Array;
  tree: Uint8Array[];
}
export interface Snapshot {
  time: number;
  device: Uint8Array;
  roots: Root[];
  parent?: Uint8Array;
  tags: string[];
  stats?: { files: number; bytes: number; newBytes: number };
}

export const snapshotKey = (nameHex: string): string => `snapshots/${nameHex}`;

export function parseSnapshot(payload: Uint8Array): Snapshot {
  const b = body(payload, "snapshot");
  const roots = list(b.roots, "roots").map((x, i) => {
    const r = map(x, `roots[${i}]`);
    return {
      path: textOrBytes(r.path, `roots[${i}] path`),
      tree: ids(r.tree, 32, `roots[${i}] tree`, true),
    };
  });
  if (roots.length === 0) throw new FormatError("snapshot has no roots");
  const s: Snapshot = {
    time: uint(b.time, "time"),
    device: bstr(b.device, 16, "device"),
    roots,
    tags: b.tags === undefined ? [] : list(b.tags, "tags").map((t) => tstr(t, "tag")),
  };
  if (b.parent !== undefined) s.parent = bstr(b.parent, 32, "parent");
  if (b.stats !== undefined) {
    if (!isObj(b.stats)) throw new FormatError("stats: not a map");
    s.stats = {
      files: uint(b.stats.files, "stats files"),
      bytes: uint(b.stats.bytes, "stats bytes"),
      newBytes: uint(b.stats.newBytes, "stats newBytes"),
    };
  }
  return s;
}
