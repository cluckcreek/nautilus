import { describe, expect, it } from "vitest";
import { SecretKey } from "../src/index.js";
import { errorName } from "./helpers.js";

describe("SecretKey", () => {
  it("lives in secure memory and is zeroed on dispose", async () => {
    const k = SecretKey.random(32);
    const buf = k.bytes;
    expect((buf as Buffer & { secure?: boolean }).secure).toBe(true);
    k.dispose();
    // Freed and detached: a stale reference sees no bytes at all, not the old key.
    expect(buf.length).toBe(0);
    expect(k.disposed).toBe(true);
    expect(await errorName(() => k.bytes)).toBe("NautilusError");
  });

  it("dispose frees the memory, so many short-lived keys don't exhaust it", () => {
    // Undisposed-until-GC keys hit ENOMEM after ~16k on Linux defaults and abort the process.
    for (let i = 0; i < 40_000; i++) SecretKey.random(32).dispose();
  });

  it("take() zeroes the source buffer", () => {
    const src = Buffer.from("0123456789abcdef0123456789abcdef");
    const k = SecretKey.take(src);
    expect(src.every((b) => b === 0)).toBe(true);
    expect(k.bytes.toString()).toBe("0123456789abcdef0123456789abcdef");
  });
});
