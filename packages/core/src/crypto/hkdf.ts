import { hkdfSync } from "node:crypto";
import { SecretKey } from "./secret.js";

/** Subkey `info` strings (spec §5.2). Changing any of these is a breaking format change. */
export const SUBKEY_INFO = {
  data: "nautilus/v1/data",
  chunkId: "nautilus/v1/chunk-id",
  chunker: "nautilus/v1/chunker",
  meta: "nautilus/v1/meta",
  body: "nautilus/v1/body",
  localDb: "nautilus/v1/local-db",
} as const;

export const RECOVERY_KEK_INFO = "nautilus/v1/recovery-kek";

/** HKDF-SHA256 (RFC 5869) with an empty salt and 32-byte output (spec §5.2, §5.4). */
export function hkdfSha256(ikm: SecretKey, info: string): SecretKey {
  const out = Buffer.from(
    hkdfSync("sha256", ikm.bytes, Buffer.alloc(0), Buffer.from(info, "ascii"), 32),
  );
  return SecretKey.take(out);
}

export interface Subkeys {
  /** Encrypts data chunks (type 0x10). */
  readonly data: SecretKey;
  /** Keys the hash that names chunks. */
  readonly chunkId: SecretKey;
  /** Seeds the chunker's gear table, so chunk boundaries depend on the vault (spec §8.1). */
  readonly chunker: SecretKey;
  /** Encrypts every other vault object except key slots and the vault body. */
  readonly meta: SecretKey;
  /** Encrypts the vault body and nothing else: whoever has it can write vault.json (spec §5.2). */
  readonly body: SecretKey;
  /** SQLCipher key for the local search index; never used in the bucket. */
  readonly localDb: SecretKey;
}

export function deriveSubkeys(vk: SecretKey): Subkeys {
  return {
    data: hkdfSha256(vk, SUBKEY_INFO.data),
    chunkId: hkdfSha256(vk, SUBKEY_INFO.chunkId),
    chunker: hkdfSha256(vk, SUBKEY_INFO.chunker),
    meta: hkdfSha256(vk, SUBKEY_INFO.meta),
    body: hkdfSha256(vk, SUBKEY_INFO.body),
    localDb: hkdfSha256(vk, SUBKEY_INFO.localDb),
  };
}

export function disposeSubkeys(keys: Subkeys): void {
  keys.data.dispose();
  keys.chunkId.dispose();
  keys.chunker.dispose();
  keys.meta.dispose();
  keys.body.dispose();
  keys.localDb.dispose();
}

export function recoveryKek(recoveryKey: SecretKey): SecretKey {
  return hkdfSha256(recoveryKey, RECOVERY_KEK_INFO);
}
