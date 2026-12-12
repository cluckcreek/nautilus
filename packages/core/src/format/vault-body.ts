import { FormatError } from "../errors.js";
import { array, bstr, cborEncode, decodeBody, isMap, tstr, uint, type CborMap } from "./cbor.js";

/** A device in the registry (spec §7.3). Unknown keys are preserved. */
export interface DeviceRecord extends CborMap {
  id: Uint8Array;
  name: string;
  pub: Uint8Array;
  added: number;
  revoked?: number;
}

/** A file request's key pair (spec §7.3). Unknown keys are preserved. */
export interface FileRequestRecord extends CborMap {
  id: Uint8Array;
  pub: Uint8Array;
  priv: Uint8Array;
  created: number;
  expires: number;
  folder: string;
}

/** The body's authenticated record of one key slot (spec §7.3). Unknown keys are preserved. */
export interface SlotRecord extends CborMap {
  id: string;
  type: string;
  created: number;
  /** slotHash of the slot as its writer made it. Never recomputed when a slot is carried over. */
  hash: Uint8Array;
}

/** How many earlier body hashes `history` holds at most (spec §7.5). */
export const MAX_HISTORY = 64;

export interface VaultBody extends CborMap {
  v: 1;
  /** Goes up by one with every write of vault.json (spec §7.5). */
  rev: number;
  /** The body hashes of the revisions before this one, newest first (spec §7.5). */
  history: Uint8Array[];
  /** Must equal the document's plaintext `requires`. */
  requires: string[];
  /** Must list the document's key slots, in order. */
  slots: SlotRecord[];
  devices: DeviceRecord[];
  fileRequests: FileRequestRecord[];
  /** The id of the recovery slot whose words the user confirmed (spec §7.3). */
  recoveryConfirmed?: string;
}

export const emptyVaultBody = (slots: SlotRecord[] = []): VaultBody => ({
  v: 1,
  rev: 1,
  history: [],
  requires: [],
  slots,
  devices: [],
  fileRequests: [],
});

export function parseVaultBody(payload: Uint8Array): VaultBody {
  const m = decodeBody(payload, "vault body");
  const rev = uint(m, "rev");
  if (rev < 1) throw new FormatError("rev starts at 1");
  const history = array(m, "history").map((h) => {
    if (!(h instanceof Uint8Array) || h.length !== 32)
      throw new FormatError("history must hold 32-byte hashes");
    return h;
  });
  if (history.length !== Math.min(rev - 1, MAX_HISTORY))
    throw new FormatError("history has the wrong length");
  const requires = array(m, "requires").map((r) => {
    if (typeof r !== "string") throw new FormatError("requires must hold text strings");
    return r;
  });
  const slots = array(m, "slots").map((s, i) => {
    if (!isMap(s)) throw new FormatError(`slots[${i}] must be a map`);
    tstr(s, "id");
    tstr(s, "type");
    uint(s, "created");
    bstr(s, "hash", 32);
    return s as SlotRecord;
  });
  const devices = array(m, "devices").map((d, i) => {
    if (!isMap(d)) throw new FormatError(`devices[${i}] must be a map`);
    bstr(d, "id", 16);
    tstr(d, "name");
    bstr(d, "pub", 32);
    uint(d, "added");
    if (d.revoked !== undefined) uint(d, "revoked");
    return d as DeviceRecord;
  });
  const fileRequests = array(m, "fileRequests").map((r, i) => {
    if (!isMap(r)) throw new FormatError(`fileRequests[${i}] must be a map`);
    bstr(r, "id", 16);
    bstr(r, "pub", 32);
    bstr(r, "priv", 32);
    uint(r, "created");
    uint(r, "expires");
    tstr(r, "folder");
    return r as FileRequestRecord;
  });
  if (m.recoveryConfirmed !== undefined) tstr(m, "recoveryConfirmed");
  return { ...m, v: 1, rev, history, requires, slots, devices, fileRequests };
}

export function encodeVaultBody(body: VaultBody): Buffer {
  return cborEncode({ ...body, v: 1 });
}
