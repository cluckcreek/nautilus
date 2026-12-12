import { entropyToMnemonic, mnemonicToEntropy } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { FormatError } from "../errors.js";
import { SecretKey, wipe } from "./secret.js";

/** 24 BIP-39 English words for a 32-byte recovery key (spec §5.4). */
export function recoveryKeyToWords(recoveryKey: SecretKey): string {
  if (recoveryKey.length !== 32) throw new FormatError("recovery key must be 32 bytes");
  return entropyToMnemonic(recoveryKey.bytes, wordlist);
}

const byPrefix = new Map<string, string>();
for (const w of wordlist) byPrefix.set(w.slice(0, 4), w);

/**
 * Parses what a user typed (spec §5.4): NFKD, lowercase, any whitespace, full words or
 * unique 4-letter prefixes. Verifies the checksum.
 */
export function wordsToRecoveryKey(input: string): SecretKey {
  const words = input.normalize("NFKD").toLowerCase().trim().split(/\s+/u);
  if (words.length !== 24)
    throw new FormatError(`a recovery key has 24 words, got ${words.length}`);
  const full = words.map((w, i) => {
    if (wordlist.includes(w)) return w;
    const expanded = w.length === 4 ? byPrefix.get(w) : undefined;
    // Says which word, not what it was: messages can reach logs, and the rest may be a real key.
    if (!expanded) throw new FormatError(`word ${i + 1} is not a recovery word`);
    return expanded;
  });
  let entropy: Uint8Array;
  try {
    entropy = mnemonicToEntropy(full.join(" "), wordlist);
  } catch (e) {
    throw new FormatError("recovery key checksum mismatch: check the words for typos", {
      cause: e,
    });
  }
  const buf = Buffer.from(entropy);
  wipe(Buffer.from(entropy.buffer, entropy.byteOffset, entropy.length));
  return SecretKey.take(buf);
}
