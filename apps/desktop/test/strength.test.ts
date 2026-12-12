import { describe, expect, it } from "vitest";
import { MIN_SCORE, strength, suggestPassphrase } from "../src/renderer/strength.js";

describe("passphrase strength", () => {
  it("accepts every suggested passphrase, and never suggests the same one twice", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 50; i++) {
      const p = suggestPassphrase();
      expect(p.split(" ")).toHaveLength(6);
      expect(strength(p).score).toBeGreaterThanOrEqual(MIN_SCORE);
      seen.add(p);
    }
    expect(seen.size).toBe(50);
  });

  it("refuses passphrases that fall to an offline attack", () => {
    for (const p of ["password1", "correcthorse", "Summer2026!", "nautilus backup"])
      expect(strength(p).score).toBeLessThan(MIN_SCORE);
  });
});
