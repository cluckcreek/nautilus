import { describe, expect, it } from "vitest";
import { SecretKey } from "../src/index.js";
import { errorName } from "./helpers.js";

describe("SecretKey", () => {
  it("lives in secure memory and is zeroed on dispose", async () => {
    const k = SecretKey.random(32);
    const buf = k.bytes;
    expect((buf as Buffer & { secure?: boolean }).secure).toBe(true);
    k.dispose();
    expect(buf.every((b) => b === 0)).toBe(true);
    expect(k.disposed).toBe(true);
    expect(await errorName(() => k.bytes)).toBe("NautilusError");
  });

  it("take() zeroes the source buffer", () => {
    const src = Buffer.from("0123456789abcdef0123456789abcdef");
    const k = SecretKey.take(src);
    expect(src.every((b) => b === 0)).toBe(true);
    expect(k.bytes.toString()).toBe("0123456789abcdef0123456789abcdef");
  });
});
