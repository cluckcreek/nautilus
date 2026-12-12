import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { VECTOR_DIR, verifyAll } from "../src/verify.js";

describe("format v1 test vectors", () => {
  it("all checks pass on the checked-in vectors", async () => {
    const failed = (await verifyAll()).filter((r) => !r.ok);
    expect(failed).toEqual([]);
  });

  // The verifier is only worth something if it notices broken vectors.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  type Json = any;
  const mutations: [string, string, (j: Json) => void][] = [
    ["primitives.json", "subkeys: meta", (j) => (j.subkeys.meta = "00" + j.subkeys.meta.slice(2))],
    [
      "primitives.json",
      "argon2id: ascii",
      (j) => (j.argon2id[0].kek = "ff" + j.argon2id[0].kek.slice(2)),
    ],
    [
      "envelope.json",
      "envelope: rejects reserved flag bit set",
      (j) =>
        (j.negative.find((c: Json) => c.label === "reserved flag bit set").error = "AuthError"),
    ],
    [
      "envelope.json",
      "envelope: opens data chunk, zstd",
      (j) => (j.positive[2].payload = j.positive[2].payload.slice(0, -2) + "00"),
    ],
    ["vault-inputs.json", "vault: unlock with passphrase", (j) => (j.vk = "00".repeat(32))],
    [
      "pack.json",
      "pack: snapshot restores the expected files",
      (j) => (j.expectedRestore[1].mode = 0o644),
    ],
  ];
  // Its zstd errors once arrived after the check had already passed.
  it.each(["truncated zstd frame", "bytes after the zstd frame", "a skippable frame alone"])(
    "rejects %s itself, not just as a vector",
    async (label) => {
      const r = (await verifyAll()).find((x) => x.name === `envelope: rejects ${label}`);
      expect(r).toEqual({ name: `envelope: rejects ${label}`, ok: true });
    },
  );

  it.each(mutations)("detects a corrupted %s (%s)", async (file, checkName, mutate) => {
    const dir = mkdtempSync(join(tmpdir(), "nautilus-vectors-"));
    cpSync(VECTOR_DIR, dir, { recursive: true });
    const j = JSON.parse(readFileSync(join(dir, file), "utf8"));
    mutate(j);
    writeFileSync(join(dir, file), JSON.stringify(j));
    const r = (await verifyAll(dir)).find((x) => x.name === checkName);
    expect(r?.ok).toBe(false);
  });
});
