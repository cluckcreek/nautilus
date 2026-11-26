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
import { describe, it } from "vitest";
import { S3Store } from "../src/index.js";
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
} else {
  describe("S3Store contract", () => {
    it.skip("set NAUTILUS_TEST_S3_BUCKET to run against S3 or MinIO", () => {});
  });
}
