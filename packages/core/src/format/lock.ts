import { FormatError } from "../errors.js";
import {
  bstr,
  cborEncode,
  decodeBody,
  tstr,
  uint,
  type CborMap,
  type Unversioned,
  withoutUndefined,
} from "./cbor.js";

export type LockKind = "shared" | "exclusive";

/** A lock object's payload (spec §11.4). Unknown keys are preserved. */
export interface Lock extends CborMap {
  v: 1;
  /** The holder's device ID, 16 bytes. */
  device: Uint8Array;
  kind: LockKind;
  /** "backup", "prune", "repack", "check" or a later purpose. */
  purpose: string;
  /** Milliseconds since the Unix epoch. */
  time: number;
  expires: number;
}

function checkLock(m: CborMap): Lock {
  bstr(m, "device", 16);
  if (m.kind !== "shared" && m.kind !== "exclusive")
    throw new FormatError("kind must be shared or exclusive");
  tstr(m, "purpose");
  uint(m, "time");
  uint(m, "expires");
  return { ...m, v: 1 } as Lock;
}

export function parseLock(payload: Uint8Array): Lock {
  return checkLock(decodeBody(payload, "lock"));
}

/** Encodes a lock payload. Throws FormatError for one readers would reject. */
export function encodeLock(l: Unversioned<Lock>): Buffer {
  const out = { ...withoutUndefined(l), v: 1 };
  checkLock(out);
  return cborEncode(out);
}
