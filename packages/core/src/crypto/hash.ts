import sodium from "sodium-native";
import type { SecretKey } from "./secret.js";

/** Unkeyed BLAKE2b-256 (spec §4 HASH). */
export function blake2b256(message: Uint8Array): Buffer {
  const out = Buffer.alloc(32);
  sodium.crypto_generichash(out, Buffer.from(message.buffer, message.byteOffset, message.length));
  return out;
}

const GEAR_LABEL = Buffer.from("gear", "ascii");

/**
 * The chunker's 256-entry gear table (spec §8.1): entry i is the first 8 bytes, big-endian, of
 * keyed BLAKE2b-256 over "gear" ‖ i. As secret as the key: it predicts chunk boundaries.
 */
export function gearTable(chunkerKey: SecretKey): BigUint64Array {
  const table = new BigUint64Array(256);
  const out = Buffer.alloc(32);
  for (let i = 0; i < 256; i++) {
    sodium.crypto_generichash(out, Buffer.concat([GEAR_LABEL, Buffer.from([i])]), chunkerKey.bytes);
    table[i] = out.readBigUInt64BE(0);
  }
  sodium.sodium_memzero(out);
  return table;
}

/** Chunk ID = keyed BLAKE2b-256 over type ‖ payload (spec §8.1). */
export function chunkId(chunkIdKey: SecretKey, type: number, payload: Uint8Array): Buffer {
  const out = Buffer.alloc(32);
  const msg = Buffer.allocUnsafe(1 + payload.length);
  msg[0] = type;
  msg.set(payload, 1);
  sodium.crypto_generichash(out, msg, chunkIdKey.bytes);
  return out;
}
