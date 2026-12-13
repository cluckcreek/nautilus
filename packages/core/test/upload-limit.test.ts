import { describe, expect, it } from "vitest";
import { UploadLimit, UPLOAD_SLICE } from "../src/index.js";

/** A clock that only moves when the limit sleeps. */
function clock() {
  let now = 0;
  const slept: number[] = [];
  return {
    now: () => now,
    sleep: async (ms: number) => {
      slept.push(ms);
      now += ms;
    },
    slept,
    advance: (ms: number) => (now += ms),
  };
}

describe("UploadLimit", () => {
  it("lets everything through with no rate", async () => {
    const c = clock();
    const l = new UploadLimit(0, c);
    for (let i = 0; i < 100; i++) await l.take(UPLOAD_SLICE);
    expect(c.slept).toEqual([]);
  });

  it("keeps the average to the rate", async () => {
    const c = clock();
    const l = new UploadLimit(100_000, c);
    let sent = 0;
    while (sent < 1_000_000) {
      await l.take(50_000);
      sent += 50_000;
    }
    // 1 MB at 100 kB/s: ten seconds, from an empty bucket.
    expect(c.now()).toBeGreaterThanOrEqual(9_500);
    expect(c.now()).toBeLessThanOrEqual(10_500);
  });

  it("allows a second's worth after a quiet spell, and no more", async () => {
    const c = clock();
    const l = new UploadLimit(100_000, c);
    c.advance(60_000);
    await l.take(50_000);
    await l.take(50_000);
    expect(c.slept).toEqual([]);
    await l.take(50_000);
    expect(c.slept.length).toBeGreaterThan(0);
  });

  it("takes a slice even when the rate is below a slice a second", async () => {
    const c = clock();
    const l = new UploadLimit(1000, c);
    await l.take(UPLOAD_SLICE);
    expect(c.now()).toBeGreaterThanOrEqual(UPLOAD_SLICE - 1000);
  });

  it("picks up a new rate while waiting, and none at all", async () => {
    const c = clock();
    let woke = 0;
    const l: UploadLimit = new UploadLimit(10, {
      now: c.now,
      sleep: async (ms) => {
        c.advance(ms);
        if (++woke === 3) l.bytesPerSecond = 0;
      },
    });
    await l.take(UPLOAD_SLICE);
    expect(woke).toBe(3);
    expect(() => (l.bytesPerSecond = -1)).toThrow(RangeError);
  });

  it("stops waiting when aborted", async () => {
    const c = clock();
    const ac = new AbortController();
    const l = new UploadLimit(10, {
      now: c.now,
      sleep: async (ms) => {
        c.advance(ms);
        ac.abort();
      },
    });
    await expect(l.take(UPLOAD_SLICE, ac.signal)).rejects.toThrow();
  });
});
