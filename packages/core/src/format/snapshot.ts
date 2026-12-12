import { FormatError } from "../errors.js";
import {
  array,
  bstr,
  cborEncode,
  decodeBody,
  isMap,
  uint,
  type CborMap,
  type Unversioned,
  withoutUndefined,
} from "./cbor.js";

/** One backed-up folder of a snapshot (spec §10). Unknown keys are preserved. */
export interface SnapshotRoot extends CborMap {
  /** The folder's absolute path on the device; bytes if it isn't valid UTF-8. */
  path: string | Uint8Array;
  /** Its tree page IDs. */
  tree: Uint8Array[];
}

export interface SnapshotStats extends CborMap {
  files: number;
  bytes: number;
  newBytes: number;
}

/** The commit record of one backup run (spec §10). Unknown keys are preserved. */
export interface Snapshot extends CborMap {
  v: 1;
  /** Milliseconds since the Unix epoch. */
  time: number;
  /** The writing device's ID, 16 bytes. */
  device: Uint8Array;
  roots: SnapshotRoot[];
  /** Name (32 raw bytes) of this device's previous snapshot. */
  parent?: Uint8Array;
  tags?: string[];
  stats?: SnapshotStats;
}

function checkRoot(r: unknown, i: number): SnapshotRoot {
  if (!isMap(r)) throw new FormatError(`roots[${i}] must be a map`);
  if (typeof r.path !== "string" && !(r.path instanceof Uint8Array))
    throw new FormatError(`roots[${i}].path must be text or bytes`);
  const tree = array(r, "tree");
  if (tree.length === 0) throw new FormatError(`roots[${i}].tree must not be empty`);
  for (const [j, id] of tree.entries())
    if (!(id instanceof Uint8Array) || id.length !== 32)
      throw new FormatError(`roots[${i}].tree[${j}] must be 32 bytes`);
  return r as SnapshotRoot;
}

function checkSnapshot(m: CborMap): Snapshot {
  uint(m, "time");
  bstr(m, "device", 16);
  const roots = array(m, "roots");
  if (roots.length === 0) throw new FormatError("roots must not be empty");
  roots.forEach(checkRoot);
  if (m.parent !== undefined) bstr(m, "parent", 32);
  if (m.tags !== undefined)
    for (const [i, t] of array(m, "tags").entries())
      if (typeof t !== "string") throw new FormatError(`tags[${i}] must be text`);
  if (m.stats !== undefined) {
    if (!isMap(m.stats)) throw new FormatError("stats must be a map");
    for (const k of ["files", "bytes", "newBytes"]) uint(m.stats, k);
  }
  return { ...m, v: 1 } as Snapshot;
}

export function parseSnapshot(payload: Uint8Array): Snapshot {
  return checkSnapshot(decodeBody(payload, "snapshot"));
}

/** Encodes a snapshot payload. Throws FormatError for one readers would reject. */
export function encodeSnapshot(s: Unversioned<Snapshot>): Buffer {
  const out = {
    ...withoutUndefined(s),
    v: 1,
    roots: s.roots.map(withoutUndefined),
  };
  checkSnapshot(out);
  return cborEncode(out);
}
