import { describe, expect, it } from "vitest";
import {
  putImmutable,
  randomBytes,
  sha256Base64,
  type ByteRange,
  type ObjectStore,
} from "../src/index.js";
import { errorName } from "./helpers.js";

/** Behaviour every ObjectStore must have. Run against MemoryStore always and S3 when configured. */
export function storeContract(label: string, makeStore: () => ObjectStore) {
  describe(`ObjectStore contract: ${label}`, () => {
    // Each test works under its own random prefix, so a shared bucket is fine.
    const prefix = () => `test-${randomBytes(6).toString("hex")}/`;
    const body = (s: string) => Buffer.from(s);

    it("creates once and refuses to overwrite", async () => {
      const s = makeStore();
      const k = prefix() + "a";
      await s.putIfAbsent(k, body("one"));
      expect(await errorName(() => s.putIfAbsent(k, body("two")))).toBe("ConflictError");
      expect((await s.get(k)).body.toString()).toBe("one");
    });

    it("replaces only when the ETag matches", async () => {
      const s = makeStore();
      const k = prefix() + "vault.json";
      const { etag } = await s.putIfAbsent(k, body("v1"));
      const { etag: etag2 } = await s.putIfMatch(k, body("v2"), etag);
      expect(etag2).not.toBe(etag);
      expect(await errorName(() => s.putIfMatch(k, body("v3"), etag))).toBe("ConflictError");
      const got = await s.get(k);
      expect(got.body.toString()).toBe("v2");
      expect(got.etag).toBe(etag2);
    });

    it("refuses to download an object over maxBytes", async () => {
      const s = makeStore();
      const k = prefix() + "big";
      await s.putIfAbsent(k, randomBytes(1000));
      expect(await errorName(() => s.get(k, { maxBytes: 999 }))).toBe("FormatError");
      expect((await s.get(k, { maxBytes: 1000 })).body.length).toBe(1000);
    });

    it("reports missing keys", async () => {
      const s = makeStore();
      const k = prefix() + "missing";
      expect(await errorName(() => s.get(k))).toBe("NotFoundError");
      expect(await s.head(k)).toBeNull();
      await s.delete(k); // not an error
    });

    it("reports size and the SHA-256 checksum", async () => {
      const s = makeStore();
      const k = prefix() + "c";
      const b = randomBytes(1000);
      await s.putIfAbsent(k, b);
      const h = await s.head(k);
      expect(h?.size).toBe(1000);
      expect(h?.checksumSha256).toBe(sha256Base64(b));
    });

    it("lists a prefix in order, honouring startAfter", async () => {
      const s = makeStore();
      const p = prefix();
      for (const n of ["00000000000000000003", "00000000000000000001", "00000000000000000002"]) {
        await s.putIfAbsent(`${p}sync/dev/${n}`, body(n));
      }
      await s.putIfAbsent(`${p}other`, body("x"));
      const all: string[] = [];
      for await (const o of s.list(`${p}sync/`)) all.push(o.key.slice(p.length));
      expect(all).toEqual([
        "sync/dev/00000000000000000001",
        "sync/dev/00000000000000000002",
        "sync/dev/00000000000000000003",
      ]);
      const after: string[] = [];
      for await (const o of s.list(`${p}sync/`, {
        startAfter: `${p}sync/dev/00000000000000000001`,
      }))
        after.push(o.key.slice(p.length));
      expect(after).toHaveLength(2);
    });

    it("deletes", async () => {
      const s = makeStore();
      const k = prefix() + "d";
      await s.putIfAbsent(k, body("x"));
      await s.delete(k);
      expect(await s.head(k)).toBeNull();
    });

    it("reads byte ranges and suffixes", async () => {
      const s = makeStore();
      const k = prefix() + "packs/ab/r";
      const b = randomBytes(5000);
      const { etag } = await s.putIfAbsent(k, b);
      const cases: [ByteRange, number, number][] = [
        [{ start: 0, end: 1 }, 0, 1],
        [{ start: 0, end: 5000 }, 0, 5000],
        [{ start: 1234, end: 4321 }, 1234, 4321],
        [{ start: 4999, end: 5000 }, 4999, 5000],
        [{ suffix: 4 }, 4996, 5000],
        [{ suffix: 5000 }, 0, 5000],
        [{ suffix: 64, clamp: true }, 4936, 5000],
        [{ suffix: 65536, clamp: true }, 0, 5000],
      ];
      for (const [range, from, to] of cases) {
        const r = await s.getRange(k, range);
        expect(r.size).toBe(5000);
        expect(r.etag).toBe(etag);
        expect(Buffer.from(r.body).equals(b.subarray(from, to))).toBe(true);
      }
    });

    it("refuses ranges outside the object and malformed ranges", async () => {
      const s = makeStore();
      const k = prefix() + "r2";
      await s.putIfAbsent(k, randomBytes(100));
      for (const range of [
        { start: 0, end: 101 },
        { start: 99, end: 200 },
        { start: 100, end: 101 },
        { start: 5000, end: 6000 },
        { suffix: 101 },
      ])
        expect(await errorName(() => s.getRange(k, range)), JSON.stringify(range)).toBe(
          "FormatError",
        );
      for (const range of [
        { start: 5, end: 5 },
        { start: 6, end: 5 },
        { start: -1, end: 5 },
        { start: 0.5, end: 5 },
        { suffix: 0 },
        { suffix: -3 },
      ])
        expect(await errorName(() => s.getRange(k, range)), JSON.stringify(range)).toBe(
          "RangeError",
        );
      expect(await errorName(() => s.getRange(prefix() + "missing", { suffix: 4 }))).toBe(
        "NotFoundError",
      );
      const empty = prefix() + "empty";
      await s.putIfAbsent(empty, Buffer.alloc(0));
      expect(await errorName(() => s.getRange(empty, { suffix: 1 }))).toBe("FormatError");
      expect(await errorName(() => s.getRange(empty, { start: 0, end: 1 }))).toBe("FormatError");
      const whole = await s.getRange(empty, { suffix: 16, clamp: true });
      expect([whole.body.length, whole.size]).toEqual([0, 0]);
    });

    it("uploads a pack-sized object in one PUT with its checksum", async () => {
      const s = makeStore();
      const k = prefix() + "packs/cd/big";
      const b = randomBytes(16 * 1024 * 1024 + 1024);
      await putImmutable(s, k, b);
      await putImmutable(s, k, b); // an identical retry is a success (§13)
      const h = await s.head(k);
      expect(h?.size).toBe(b.length);
      expect(h?.checksumSha256).toBe(sha256Base64(b));
      const t = await s.getRange(k, { suffix: 1024 });
      expect(Buffer.from(t.body).equals(b.subarray(-1024))).toBe(true);
    }, 60_000);

    it("putImmutable treats an identical retry as success and anything else as a conflict", async () => {
      const s = makeStore();
      const k = prefix() + "packs/ab/x";
      const b = randomBytes(200);
      await putImmutable(s, k, b);
      await putImmutable(s, k, b);
      expect(await errorName(() => putImmutable(s, k, randomBytes(200)))).toBe("ConflictError");
    });
  });
}
