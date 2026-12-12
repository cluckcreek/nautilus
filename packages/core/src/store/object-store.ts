/**
 * The only way the engine talks to storage. There is deliberately no unconditional put:
 * every object is created with If-None-Match (immutable objects) or replaced with If-Match
 * (vault.json only), as spec §7.4 and §13 require.
 *
 * A write that throws ConflictError or RequestRefusedError was not applied by this call, though an
 * earlier attempt the store made may have been (ConflictError). Any other error leaves it open
 * whether the write was applied, or still will be.
 */
export interface ObjectInfo {
  key: string;
  size: number;
  etag: string;
  /** Base64 SHA-256 of the object, as S3 reports it for single-part uploads. */
  checksumSha256?: string;
}

export interface StoredObject {
  body: Buffer;
  etag: string;
}

export interface GetOptions {
  /** Throw FormatError, without downloading the body, if the object is larger than this. */
  maxBytes?: number;
}

export interface PutOptions {
  /** Defaults to application/octet-stream (spec §13). */
  contentType?: string;
}

export interface ListOptions {
  /** Return keys strictly after this one (ListObjectsV2 StartAfter). */
  startAfter?: string;
}

export interface ObjectStore {
  /** Throws NotFoundError if the key doesn't exist. */
  get(key: string, opts?: GetOptions): Promise<StoredObject>;
  /** Returns null if the key doesn't exist. */
  head(key: string): Promise<ObjectInfo | null>;
  /** Creates the object. Throws ConflictError if the key already exists. */
  putIfAbsent(key: string, body: Uint8Array, opts?: PutOptions): Promise<{ etag: string }>;
  /** Replaces the object only if its ETag still matches. Throws ConflictError otherwise. */
  putIfMatch(
    key: string,
    body: Uint8Array,
    etag: string,
    opts?: PutOptions,
  ): Promise<{ etag: string }>;
  /** Lists keys under `prefix` in lexicographic order. */
  list(prefix: string, opts?: ListOptions): AsyncIterable<ObjectInfo>;
  /** Deletes the object. Deleting a missing key is not an error. */
  delete(key: string): Promise<void>;
}

export const OCTET_STREAM = "application/octet-stream";
