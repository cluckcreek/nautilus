import sodium from "sodium-native";
import type { SecretKey } from "./secret.js";

/** Unkeyed BLAKE2b-256 (spec §4 HASH). */
export function blake2b256(message: Uint8Array): Buffer {
  const out = Buffer.alloc(32);
  sodium.crypto_generichash(out, Buffer.from(message.buffer, message.byteOffset, message.length));
  return out;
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
