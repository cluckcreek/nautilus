/** Key derivation (spec §5) and chunk IDs (spec §8.1). */
import { createHash, hkdfSync } from "node:crypto";
import sodium from "sodium-native";
import { wordlist } from "@scure/bip39/wordlists/english";
import { fromB64u } from "./encoding.js";
import { FormatError, UnsupportedError } from "./errors.js";

const hkdf = (ikm: Uint8Array, info: string) =>
  Buffer.from(hkdfSync("sha256", ikm, Buffer.alloc(0), Buffer.from(info, "ascii"), 32));

export function deriveSubkeys(vk: Uint8Array) {
  return {
    data: hkdf(vk, "nautilus/v1/data"),
    chunkId: hkdf(vk, "nautilus/v1/chunk-id"),
    chunker: hkdf(vk, "nautilus/v1/chunker"),
    meta: hkdf(vk, "nautilus/v1/meta"),
    body: hkdf(vk, "nautilus/v1/body"),
    localDb: hkdf(vk, "nautilus/v1/local-db"),
  };
}
export type Keys = ReturnType<typeof deriveSubkeys>;

export const recoveryKek = (r: Uint8Array) => hkdf(r, "nautilus/v1/recovery-kek");

/** Checks a passphrase slot's kdf (spec §5.3, §7.2) without running it. */
export function checkKdf(kdf: unknown) {
  if (!kdf || typeof kdf !== "object") throw new FormatError("kdf missing");
  const { alg, opslimit, memlimit, salt } = kdf as Record<string, unknown>;
  if (alg !== "argon2id13") throw new UnsupportedError(`kdf alg ${String(alg)}`);
  if (!Number.isInteger(opslimit) || !Number.isInteger(memlimit) || typeof salt !== "string") {
    throw new FormatError("kdf fields");
  }
  const ops = opslimit as number;
  const mem = memlimit as number;
  if (ops < 2 || ops > 10 || mem < 64 * 2 ** 20 || mem > 2 ** 30 || mem % 1024 !== 0) {
    throw new FormatError("kdf parameters out of bounds");
  }
  const saltBytes = fromB64u(salt);
  if (saltBytes.length !== 16) throw new FormatError("salt length");
  return { saltBytes, ops, mem };
}

export function passphraseKek(pass: string, kdf: unknown): Buffer {
  const { saltBytes, ops, mem } = checkKdf(kdf);
  const out = Buffer.alloc(32);
  sodium.crypto_pwhash(
    out,
    Buffer.from(pass.normalize("NFKC"), "utf8"),
    saltBytes,
    ops,
    mem,
    sodium.crypto_pwhash_ALG_ARGON2ID13,
  );
  return out;
}

/** BIP-39 English, 24 words, with 4-letter prefix acceptance (spec §5.4). */
export function wordsToRecoveryKey(input: string): Buffer {
  const words = input.normalize("NFKD").toLowerCase().trim().split(/\s+/);
  if (words.length !== 24) throw new FormatError("recovery key must be 24 words");
  let bits = "";
  for (const w of words) {
    let idx = wordlist.indexOf(w);
    if (idx < 0 && w.length === 4) {
      const matches = wordlist.filter((x) => x.startsWith(w));
      if (matches.length === 1) idx = wordlist.indexOf(matches[0]!);
    }
    if (idx < 0) throw new FormatError("unknown word");
    bits += idx.toString(2).padStart(11, "0");
  }
  const entropy = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) entropy[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  const checksum = createHash("sha256").update(entropy).digest()[0]!;
  if (parseInt(bits.slice(256), 2) !== checksum)
    throw new FormatError("recovery key checksum mismatch");
  return entropy;
}

/** HASH_k(type ‖ payload) (spec §8.1). */
export function chunkId(key: Uint8Array, type: number, payload: Uint8Array): Buffer {
  const out = Buffer.alloc(32);
  sodium.crypto_generichash(out, Buffer.concat([Buffer.from([type]), payload]), Buffer.from(key));
  return out;
}
