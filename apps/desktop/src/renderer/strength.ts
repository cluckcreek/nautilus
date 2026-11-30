import { ZxcvbnFactory } from "@zxcvbn-ts/core";
import * as common from "@zxcvbn-ts/language-common";
import * as en from "@zxcvbn-ts/language-en";

const zxcvbn = new ZxcvbnFactory({
  dictionary: { ...common.dictionary, ...en.dictionary },
  graphs: common.adjacencyGraphs,
  translations: en.translations,
});

/** The weakest score accepted: zxcvbn's "safely unguessable" (about 10^10 guesses). */
export const MIN_SCORE = 3;
export const LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"] as const;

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
