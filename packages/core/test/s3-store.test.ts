/**
 * Runs the ObjectStore contract against a real S3 API. Skipped unless configured:
 *
 *   NAUTILUS_TEST_S3_ENDPOINT=http://localhost:9000   (MinIO; omit for AWS)
 *   NAUTILUS_TEST_S3_BUCKET=nautilus-test
 *   NAUTILUS_TEST_S3_REGION=us-east-1
 *   AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY
 *
 * CI (M0 step 8) runs it against a MinIO service container.
 */
import { describe, expect, it } from "vitest";
import { S3Store, UploadLimit } from "../src/index.js";
import { storeContract } from "./store.contract.js";

const bucket = process.env.NAUTILUS_TEST_S3_BUCKET;
const endpoint = process.env.NAUTILUS_TEST_S3_ENDPOINT;

if (bucket) {
  storeContract(`S3Store (${endpoint ?? "AWS"})`, () => {
    const opts: ConstructorParameters<typeof S3Store>[0] = {
      bucket,
      region: process.env.NAUTILUS_TEST_S3_REGION ?? "us-east-1",
    };
    if (endpoint) {
      opts.endpoint = endpoint;
      opts.forcePathStyle = true;
    }
    return new S3Store(opts);
  });

  const capped = (bytesPerSecond: number) =>
    new S3Store({
      bucket,
      region: process.env.NAUTILUS_TEST_S3_REGION ?? "us-east-1",
      ...(endpoint ? { endpoint, forcePathStyle: true } : {}),
      uploadLimit: new UploadLimit(bytesPerSecond),
    });

  // PUTs over a slice stream, paced, with their checksum given (M1-21).
  storeContract(`S3Store with an upload cap (${endpoint ?? "AWS"})`, () => capped(1e9));

  describe("S3Store upload cap", () => {
    it("keeps an upload to the rate, and the object arrives whole", async () => {
      const store = capped(200_000);
      const body = Buffer.alloc(600_000, 7);
      const key = `test/upload-cap/${Date.now()}-${Math.random()}`;
      const started = Date.now();
      await store.putIfAbsent(key, body);
      // 600 kB at 200 kB/s, less the one slice it may send at once.
      expect(Date.now() - started).toBeGreaterThan(2500);
      expect((await store.get(key)).body.equals(body)).toBe(true);
      await store.delete(key);
    }, 30_000);

    it("stops a paced upload at once when told to, and the stop isn't a failure to retry", async () => {
      const store = capped(100_000);
      const key = `test/upload-cap/${Date.now()}-${Math.random()}`;
      const stop = new AbortController();
      const reason = new Error("metered");
      setTimeout(() => stop.abort(reason), 500);
      const started = Date.now();
      // 2 MB would take 20 s at this rate.
      await expect(
        store.putIfAbsent(key, Buffer.alloc(2_000_000, 3), { signal: stop.signal }),
      ).rejects.toBe(reason);
      expect(Date.now() - started).toBeLessThan(3000);
      expect(await store.head(key)).toBeNull();
      // Already stopped: nothing is sent.
      await expect(store.putIfAbsent(key, Buffer.alloc(10), { signal: stop.signal })).rejects.toBe(
        reason,
      );
      expect(await store.head(key)).toBeNull();
    }, 30_000);

    it("doesn't pace a small body", async () => {
      const store = capped(1000);
      const key = `test/upload-cap/${Date.now()}-${Math.random()}`;
      const started = Date.now();
      // A slice's worth: 65 s at this rate, if it were paced.
      await store.putIfAbsent(key, Buffer.alloc(64 * 1024, 1));
      expect(Date.now() - started).toBeLessThan(5000);
      await store.delete(key);
    }, 30_000);
  });
} else {
  describe("S3Store contract", () => {
    it.skip("set NAUTILUS_TEST_S3_BUCKET to run against S3 or MinIO", () => {});
  });
}
