import { describe, expect, it } from "vitest";
import { methods } from "../src/shared/api.js";
import { METHOD_NAMES } from "../src/shared/method-names.js";
import { BridgeError, explain } from "../src/renderer/bridge.js";

const good = {
  region: "eu-central-1",
  bucket: "nautilus-0a1b2c3d4e5f",
  accessKeyId: "AKIAIOSFODNN7EXAMPLE",
  secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
};

describe("bridge schemas", () => {
  it("cover exactly the bridge's methods", () => {
    expect(Object.keys(methods).sort()).toEqual([...METHOD_NAMES].sort());
  });

  it("accept a well-formed connect", () => {
    expect(methods.connect.safeParse([good]).success).toBe(true);
  });

  it.each([
    ["a path in the bucket name", { ...good, bucket: "../etc" }],
    ["an uppercase bucket", { ...good, bucket: "Nautilus-1" }],
    ["a region that could change the console URL", { ...good, region: "us-east-1#x" }],
    ["a lowercase key ID", { ...good, accessKeyId: "akiaiosfodnn7example" }],
    ["a missing secret", { ...good, secretAccessKey: undefined }],
  ])("reject %s", (_label, p) => {
    expect(methods.connect.safeParse([p]).success).toBe(false);
  });

  it("reject extra or missing arguments", () => {
    expect(methods.lock.safeParse(["x"]).success).toBe(false);
    expect(methods.unlockWithPassphrase.safeParse([]).success).toBe(false);
    expect(methods.unlockWithPassphrase.safeParse([42]).success).toBe(false);
    expect(methods.openConsole.safeParse(["javascript:alert(1)"]).success).toBe(false);
  });
});

describe("error explanations", () => {
  const err = (name: string, message: string) => new BridgeError({ name, message });

  it.each([
    ["S3 request failed for probe/x: InvalidAccessKeyId", "didn't accept that access key"],
    ["S3 request failed for probe/x: SignatureDoesNotMatch", "didn't accept that access key"],
    ["S3 request failed for probe/x: NoSuchBucket", "no bucket with that name"],
    ["S3 request failed for probe/x: PermanentRedirect", "different region"],
    ["S3 request failed for probe/x: AccessDenied", "refused access"],
    ["getaddrinfo ENOTFOUND s3.amazonaws.com", "Couldn't reach AWS"],
  ])("explains %s", (message, expected) => {
    expect(explain(err("NautilusError", message), "connect")).toContain(expected);
  });

  it("explains wrong secrets by context", () => {
    expect(explain(err("AuthError", "x"), "passphrase")).toContain("doesn't unlock");
    expect(explain(err("AuthError", "x"), "words")).toContain("don't match");
    expect(explain(err("FormatError", "x"), "words")).toContain("aren't valid");
    expect(explain(err("VaultExistsError", "x"), "other")).toContain("already has a vault");
    expect(
      explain(err("AuthError", "vault.json's key slots were changed outside Nautilus"), "words"),
    ).toContain("modified by something other");
    expect(explain(err("SlotReplacedError", "x"), "words")).toContain("another device");
    expect(explain(err("RollbackError", "x"), "passphrase")).toContain("older than the one");
    expect(
      explain(err("RollbackError", "vault.json has changed too often (…)"), "passphrase"),
    ).toContain("can't check");
    const unknown = err("OutcomeUnknownError", "x");
    expect(explain(unknown, "newWords")).toContain("Keep both");
    expect(explain(unknown, "create")).toContain("Keep this passphrase");
    expect(explain(unknown, "other")).toContain("can't tell whether");
    expect(explain(err("AuthError", "vault is locked"), "newWords")).toContain("has locked");
    expect(explain(err("SlotDamagedError", "x"), "words")).toContain("new recovery key");
    expect(explain(err("RollbackError", "x"), "newWords")).toContain("Keep both");
    expect(explain(err("Weird", "boom"), "other")).toBe("Something went wrong: boom");
  });
});
