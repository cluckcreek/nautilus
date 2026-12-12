import { wordlist } from "@scure/bip39/wordlists/english";
import { ZxcvbnFactory } from "@zxcvbn-ts/core";
import * as common from "@zxcvbn-ts/language-common";
import * as en from "@zxcvbn-ts/language-en";

const zxcvbn = new ZxcvbnFactory({
  dictionary: { ...common.dictionary, ...en.dictionary },
  graphs: common.adjacencyGraphs,
  translations: en.translations,
});

/**
 * The weakest score accepted: zxcvbn's best, for 10^10 guesses or more. Anyone who ever reads
 * vault.json can guess offline for as long as they like (spec §5.3), and score 3 starts at 10^8.
 */
export const MIN_SCORE = 4;
export const LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"] as const;

/**
 * Six random words from the 2048-word BIP-39 list: 66 bits, far beyond what a person makes up.
 * 2048 divides 2^16, so taking each value modulo 2048 is uniform.
 */
export function suggestPassphrase(words = 6): string {
  const random = crypto.getRandomValues(new Uint16Array(words));
  return Array.from(random, (n) => wordlist[n % 2048]).join(" ");
}

export interface Strength {
  score: 0 | 1 | 2 | 3 | 4;
  label: string;
  hint: string | null;
}

export function strength(passphrase: string, userInputs: string[] = []): Strength {
  const r = zxcvbn.check(passphrase, ["nautilus", ...userInputs]);
  return {
    score: r.score,
    label: LABELS[r.score] ?? "",
    hint: r.feedback.warning || r.feedback.suggestions[0] || null,
  };
}
