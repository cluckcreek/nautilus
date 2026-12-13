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

  // Every PUT streams, paced, with its checksum given (M1-21).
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
  });
} else {
  describe("S3Store contract", () => {
    it.skip("set NAUTILUS_TEST_S3_BUCKET to run against S3 or MinIO", () => {});
  });
}
