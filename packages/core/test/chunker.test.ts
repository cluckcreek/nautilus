/** The keyed FastCDC chunker (spec §8.1) against the vectors, a BigInt reference, and streaming. */
import fc from "fast-check";
import { describe, expect, it, vi } from "vitest";
import {
  blake2b256,
  Chunker,
  gearTable,
  MAX_CHUNK,
  MIN_CHUNK,
  NORMAL_CHUNK,
} from "../src/index.js";
import { keyFromHex, vector } from "./helpers.js";

const prim = vector("primitives.json");
const chunker = Chunker.fromKey(keyFromHex(prim.gearTable.key));
const gear = gearTable(keyFromHex(prim.gearTable.key));

/** The vectors' test data: HASH(seed ‖ u32(0)) ‖ HASH(seed ‖ u32(1)) ‖ … cut to `length`. */
function seeded(seedHex: string, length: number): Buffer {
  const seed = Buffer.from(seedHex, "hex");
  const out = Buffer.alloc(Math.ceil(length / 32) * 32);
  const ctr = Buffer.alloc(4);
  for (let i = 0; i * 32 < length; i++) {
    ctr.writeUInt32BE(i);
    blake2b256(Buffer.concat([seed, ctr])).copy(out, i * 32);
  }
  return out.subarray(0, length);
}

/** Spec §8.1's cut() exactly as written, with BigInt arithmetic. Slow; for cross-checks only. */
function referenceCut(data: Uint8Array): number {
  if (data.length <= MIN_CHUNK) return data.length;
  let h = 0n;
  for (let i = MIN_CHUNK; i < Math.min(data.length, MAX_CHUNK); i++) {
    h = (2n * h + gear[data[i]!]!) & 0xffffffffffffffffn;
    const bits = i < NORMAL_CHUNK ? 22n : 18n;
    if (h >> (64n - bits) === 0n) return i + 1;
  }
  return Math.min(data.length, MAX_CHUNK);
}

async function streamCuts(data: Uint8Array, piece: (i: number) => number): Promise<number[]> {
  async function* pieces() {
    for (let at = 0, i = 0; at < data.length; i++) {
      const n = Math.max(1, piece(i));
      yield data.subarray(at, at + n);
      at += n;
    }
  }
  const cuts: number[] = [];
  let at = 0;
  const joined: Buffer[] = [];
  for await (const c of chunker.chunks(pieces())) {
    expect(c.length).toBeLessThanOrEqual(MAX_CHUNK);
    joined.push(c);
    at += c.length;
    cuts.push(at);
  }
  expect(Buffer.concat(joined).equals(Buffer.from(data))).toBe(true);
  return cuts;
}

describe("chunker vectors (primitives.json cutPoints)", () => {
  for (const c of prim.cutPoints.cases) {
    const data =
      c.seed !== undefined ? seeded(c.seed, c.length) : Buffer.alloc(c.length, c.byte as number);
    it(`${c.label}: whole`, () => {
      expect(chunker.cutPoints(data)).toEqual(c.cuts);
    });
    it(`${c.label}: streamed in uneven pieces`, async () => {
      expect(await streamCuts(data, (i) => [1, 4096, 65_537, 3_000_000][i % 4]!)).toEqual(c.cuts);
    });
  }
});

describe("chunker edge cases", () => {
  it("an empty file has no chunks; a small one is one chunk", async () => {
    expect(chunker.cutPoints(new Uint8Array(0))).toEqual([]);
    expect(await streamCuts(new Uint8Array(0), () => 1)).toEqual([]);
    expect(chunker.cutPoints(new Uint8Array(MIN_CHUNK))).toEqual([MIN_CHUNK]);
    expect(chunker.cutPoints(new Uint8Array(MIN_CHUNK + 1))).toEqual([MIN_CHUNK + 1]);
  });

  it("data with no cut point is cut at exactly 8 MiB", () => {
    const data = Buffer.alloc(2 * MAX_CHUNK + 5, 0x61);
    expect(chunker.cutPoints(data)).toEqual([MAX_CHUNK, 2 * MAX_CHUNK, 2 * MAX_CHUNK + 5]);
  });

  it("matches the spec's BigInt cut() on random data, both masks included", () => {
    fc.assert(
      fc.property(fc.integer({ min: 0, max: 2 ** 31 - 1 }), (seed) => {
        const data = seeded(seed.toString(16).padStart(8, "0"), 3 * 1024 * 1024);
        expect(chunker.cut(data)).toBe(referenceCut(data));
      }),
      { numRuns: 5 },
    );
  });

  it("an edit near the start changes only the chunks around it", () => {
    const a = seeded("0102", 12 * 1024 * 1024);
    const b = Buffer.concat([Buffer.from("inserted"), a]);
    const ca = chunker.cutPoints(a);
    const cb = chunker.cutPoints(b).map((x) => x - 8);
    expect(ca.length).toBeGreaterThan(5);
    // After the chunk holding the edit, every cut point agrees.
    expect(cb.slice(1)).toEqual(ca.slice(1));
  });

  /**
   * Constant data (which never cuts before the maximum) with a 64-byte patch ending at byte `i`.
   * h after byte i depends only on those 64 bytes. The patches were found by random search under
   * the vectors' gear key so that the first cut is exactly at i + 1, and passes only `bits`' mask.
   */
  function patched(i: number, patchHex: string): Buffer {
    const data = Buffer.alloc(i + 1 + 64, 0x61);
    Buffer.from(patchHex, "hex").copy(data, i - 63);
    return data;
  }

  it("switches masks at exactly 1 MiB into the chunk", () => {
    // At i = 1 MiB − 1 the top 22 bits of h are zero: the 22-bit mask still applies there.
    const before = patched(
      NORMAL_CHUNK - 1,
      "ff77a35f96c23878703874e530a7fcb0fd32691c63d21b1dc2eace241c060816ab963a2e831b342d43304b0083613fd27fadd52f4a36a4a56a6e880eb2cdce76",
    );
    expect(referenceCut(before)).toBe(NORMAL_CHUNK);
    expect(chunker.cut(before)).toBe(NORMAL_CHUNK);
    // At i = 1 MiB only the top 18 bits are zero: a cut only because the 18-bit mask applies.
    const at = patched(
      NORMAL_CHUNK,
      "1932bb4d234cc8a0d4705af892b4cfa0d7b85a390906f4b820cc3ceee2037a8c32c69b44a469b27f64a473c511cfb2d62707c90e1ec17e8a3b1ecd3ce201a0ca",
    );
    expect(referenceCut(at)).toBe(NORMAL_CHUNK + 1);
    expect(chunker.cut(at)).toBe(NORMAL_CHUNK + 1);
    // One byte earlier, the same h would not have been enough.
    const shifted = Buffer.concat([at.subarray(1), Buffer.from([0x61])]);
    expect(chunker.cut(shifted)).not.toBe(NORMAL_CHUNK);
  });

  it("refuses to cut once disposed", async () => {
    const c = Chunker.fromKey(keyFromHex(prim.gearTable.key));
    c.dispose();
    expect(() => c.cut(new Uint8Array(MIN_CHUNK + 10))).toThrow("disposed");
  });

  it("reads lazily: at most 2 × 8 MiB ahead of what it has yielded", async () => {
    let read = 0;
    let yielded = 0;
    let worst = 0;
    function* source() {
      for (let i = 0; i < 40; i++) {
        read += 1024 * 1024;
        worst = Math.max(worst, read - yielded);
        yield Buffer.alloc(1024 * 1024, i);
      }
    }
    for await (const c of chunker.chunks(source())) yielded += c.length;
    expect(yielded).toBe(40 * 1024 * 1024);
    expect(worst).toBeLessThanOrEqual(2 * MAX_CHUNK);
  });

  it("streams of about 1 MiB (where its buffer starts) cut as when whole", async () => {
    const M = 1024 * 1024;
    for (const n of [M - 1, M, M + 1, 3 * M + 17, 20 * M]) {
      const data = seeded(n.toString(16).padStart(8, "0"), n);
      for (const piece of [M, 65_536, 999_983, n])
        expect(await streamCuts(data, () => piece), `${n} in pieces of ${piece}`).toEqual(
          chunker.cutPoints(data),
        );
    }
  }, 60_000);

  it("wipes its buffers when done, small, grown, compacted, or stopped early", async () => {
    const M = 1024 * 1024;
    const real = Buffer.allocUnsafe.bind(Buffer);
    const held: Buffer[] = [];
    const spy = vi.spyOn(Buffer, "allocUnsafe").mockImplementation((n: number) => {
      const b = real(n);
      // The chunker's own buffers: start them clean, so anything left after is plaintext.
      if (n === M || n === 2 * MAX_CHUNK) held.push(b.fill(0));
      return b;
    });
    try {
      // Enough to grow and compact; repeats of 1 MiB are as good as any bytes for this.
      const one = seeded("77777777", M);
      const data = Buffer.concat(Array.from({ length: 21 }, (_, i) => one.map((x) => x ^ i)));
      const cases: [number, number, number][] = [
        [1000, 999, Infinity], // stays small
        [M, M, Infinity], // exactly fills the small buffer
        [3 * M, 65_536, Infinity], // grows
        [20 * M + 5, 999_983, Infinity], // grows and compacts
        [20 * M + 5, 3_000_000, 2], // the consumer stops early
      ];
      for (const [n, piece, stopAfter] of cases) {
        held.length = 0;
        const src = data.subarray(0, n);
        async function* pieces() {
          for (let at = 0; at < src.length; at += piece) yield src.subarray(at, at + piece);
        }
        let k = 0;
        for await (const c of chunker.chunks(pieces())) {
          expect(c.length).toBeGreaterThan(0);
          if (++k >= stopAfter) break;
        }
        expect(held.length, `${n}/${piece}`).toBeGreaterThan(0);
        for (const b of held) expect(b.equals(Buffer.alloc(b.length)), `${n}/${piece}`).toBe(true);
      }
    } finally {
      spy.mockRestore();
    }
  }, 60_000);

  it("stops reading its source when the consumer stops", async () => {
    let closed = false;
    async function* source() {
      try {
        for (;;) yield Buffer.alloc(1024 * 1024, 1);
      } finally {
        closed = true;
      }
    }
    for await (const c of chunker.chunks(source())) {
      expect(c.length).toBe(MAX_CHUNK);
      break;
    }
    expect(closed).toBe(true);
  });
});
