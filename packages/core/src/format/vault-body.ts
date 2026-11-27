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

export interface VaultBody extends CborMap {
  v: 1;
  devices: DeviceRecord[];
  fileRequests: FileRequestRecord[];
  /** The id of the recovery slot whose words the user confirmed (spec §7.3). */
  recoveryConfirmed?: string;
}

export const emptyVaultBody = (): VaultBody => ({ v: 1, devices: [], fileRequests: [] });

export function parseVaultBody(payload: Uint8Array): VaultBody {
  const m = decodeBody(payload, "vault body");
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
  return { ...m, v: 1, devices, fileRequests };
}

export function encodeVaultBody(body: VaultBody): Buffer {
  return cborEncode({ ...body, v: 1 });
}
