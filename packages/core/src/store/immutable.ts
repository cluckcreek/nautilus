import { ConflictError } from "../errors.js";
import { sha256Base64 } from "./checksum.js";
import type { ObjectStore, PutOptions } from "./object-store.js";

/**
 * Creates an immutable object (spec §13). If the key already exists, the write counts as
 * done only when the existing object is byte-identical (same SHA-256): that is a retry of
 * our own earlier write. Anything else is a ConflictError.
 *
 * Single-part uploads only, packs included (they are at most 64 MiB), so the checksum S3 reports
 * is the plain SHA-256 of the body.
 */
export async function putImmutable(
  store: ObjectStore,
  key: string,
  body: Uint8Array,
  opts?: PutOptions,
): Promise<void> {
  try {
    await store.putIfAbsent(key, body, opts);
  } catch (e) {
    if (!(e instanceof ConflictError)) throw e;
    const existing = await store.head(key);
    if (existing?.checksumSha256 !== undefined && existing.checksumSha256 === sha256Base64(body))
      return;
    throw e;
  }
}
