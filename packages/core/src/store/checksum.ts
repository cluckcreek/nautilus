import { createHash } from "node:crypto";

/** SHA-256 in the base64 form S3 uses for x-amz-checksum-sha256. */
export const sha256Base64 = (body: Uint8Array): string =>
  createHash("sha256").update(body).digest("base64");
