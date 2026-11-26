import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import sodium from "sodium-native";
import { SecretKey } from "../src/index.js";

export const VECTOR_DIR = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../../docs/format/test-vectors",
);

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Json = any;
export const vector = (file: string): Json =>
  JSON.parse(readFileSync(join(VECTOR_DIR, file), "utf8"));
export const vectorText = (file: string): string => readFileSync(join(VECTOR_DIR, file), "utf8");

export const keyFromHex = (hex: string) => SecretKey.from(Buffer.from(hex, "hex"));
export const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

/** The error's class name, or "none" if fn didn't throw. */
export async function errorName(fn: () => unknown): Promise<string> {
  try {
    await fn();
    return "none";
  } catch (e) {
    return (e as Error).name;
  }
}

/**
 * Seals an arbitrary plaintext (bypassing the writer's framing) so tests can build
 * malformed-but-authentic envelopes, as an implementation bug or a holder of the key could.
 */
export function sealRaw(o: {
  type: number;
  key: SecretKey;
  vaultId: Uint8Array;
  name: string;
  plaintext: Uint8Array;
}): Buffer {
  const n = Buffer.from(o.name, "utf8");
  const len = Buffer.alloc(2);
  len.writeUInt16BE(n.length);
  const aad = Buffer.concat([Buffer.from("nautilus"), Buffer.from([1, o.type]), o.vaultId, len, n]);
  const nonce = Buffer.alloc(24);
  sodium.randombytes_buf(nonce);
  const ct = Buffer.alloc(o.plaintext.length + 16);
  sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    ct,
    Buffer.from(o.plaintext),
    aad,
    null,
    nonce,
    o.key.bytes,
  );
  return Buffer.concat([Buffer.from([1, o.type]), nonce, ct]);
}

/** ISO/IEC 7816-4 padding to a 1024-byte block. */
export function pad1024(data: Uint8Array): Buffer {
  const padLen = 1024 - (data.length % 1024);
  const out = Buffer.alloc(data.length + padLen);
  out.set(data);
  out[data.length] = 0x80;
  return out;
}
