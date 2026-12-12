import { randomBytes } from "../crypto/secret.js";
import { FormatError } from "../errors.js";
import { toHex } from "./encoding.js";

/** S3 keys and binding names (spec §6.3, §8–§11). */

export const VAULT_JSON_KEY = "vault.json";

/** Hex of 32 random bytes: the name of a pack, index, snapshot, search manifest or lock. */
export const randomObjectName = (): string => toHex(randomBytes(32));

const NAME = /^[0-9a-f]{64}$/;
const DEVICE = /^[0-9a-f]{32}$/;

function checkName(name: string): string {
  if (!NAME.test(name)) throw new FormatError("object name must be 64 lowercase hex characters");
  return name;
}

function seq20(seq: number): string {
  if (!Number.isSafeInteger(seq) || seq < 1) throw new FormatError("sequence numbers start at 1");
  return String(seq).padStart(20, "0");
}

function deviceHex(id: Uint8Array): string {
  const hex = toHex(id);
  if (!DEVICE.test(hex)) throw new FormatError("device ID must be 16 bytes");
  return hex;
}

export const keySlotBindingName = (slotType: string, slotId: string) =>
  `keyslot/${slotType}/${slotId}`;
export const chunkBindingName = (id: Uint8Array) => {
  if (id.length !== 32) throw new FormatError("chunk ID must be 32 bytes");
  return `chunk/${toHex(id)}`;
};

export const packKey = (name: string) => `packs/${checkName(name).slice(0, 2)}/${name}`;
export const indexKey = (name: string) => `index/${checkName(name)}`;
export const snapshotKey = (name: string) => `snapshots/${checkName(name)}`;
export const lockKey = (name: string) => `locks/${checkName(name)}`;
export const syncJournalKey = (device: Uint8Array, seq: number) =>
  `sync/${deviceHex(device)}/${seq20(seq)}`;
export const auditSegmentKey = (device: Uint8Array, firstSeq: number) =>
  `meta/audit/${deviceHex(device)}/${seq20(firstSeq)}`;
export const searchManifestKey = (device: Uint8Array, name: string) =>
  `meta/search/${deviceHex(device)}/${checkName(name)}`;
