import { describe, expect, it } from "vitest";
import {
  ARGON2_BOUNDS,
  calibrateArgon2,
  checkArgon2Params,
  normalizePassphrase,
} from "../src/index.js";
import { errorName } from "./helpers.js";

const MiB = 1024 * 1024;
const GiB = 1024 * MiB;

describe("checkArgon2Params", () => {
  it.each([
    [{ opslimit: 2, memlimit: 64 * MiB }, "none"],
    [{ opslimit: 16, memlimit: 4 * GiB }, "none"],
    [{ opslimit: 1, memlimit: 256 * MiB }, "FormatError"],
    [{ opslimit: 17, memlimit: 256 * MiB }, "FormatError"],
    [{ opslimit: 3, memlimit: 64 * MiB - 1024 }, "FormatError"],
    [{ opslimit: 3, memlimit: 4 * GiB + 1024 }, "FormatError"],
    [{ opslimit: 3, memlimit: 256 * MiB + 1 }, "FormatError"],
    [{ opslimit: 3.5, memlimit: 256 * MiB }, "FormatError"],
  ])("%o → %s", async (p, expected) => {
    expect(await errorName(() => checkArgon2Params(p))).toBe(expected);
  });
});

describe("calibrateArgon2", () => {
  const fixed = (ms: number) => async () => ms;
  it("raises opslimit until about the target time", async () => {
    expect(
      await calibrateArgon2({ targetMs: 1000, totalMemory: 16 * GiB, measure: fixed(250) }),
    ).toEqual({ opslimit: 12, memlimit: 256 * MiB });
  });
  it("never goes below the default or above the maximum", async () => {
    expect((await calibrateArgon2({ totalMemory: 16 * GiB, measure: fixed(5000) })).opslimit).toBe(
      3,
    );
    expect((await calibrateArgon2({ totalMemory: 16 * GiB, measure: fixed(10) })).opslimit).toBe(
      ARGON2_BOUNDS.opslimit.max,
    );
  });
  it("uses 128 MiB on devices with under 4 GiB of RAM", async () => {
    expect((await calibrateArgon2({ totalMemory: 2 * GiB, measure: fixed(1000) })).memlimit).toBe(
      128 * MiB,
    );
  });
});

describe("normalizePassphrase", () => {
  it("applies NFKC and doesn't trim or fold case", () => {
    expect(normalizePassphrase("Café ２ ").toString("utf8")).toBe("Café 2 ");
  });
});
