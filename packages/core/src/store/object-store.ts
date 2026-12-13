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
  /**
   * Stops the upload (M1-21: a pause for a metered connection). The put then throws the signal's
   * reason, and whether the object landed is unknown, as after a lost response.
   */
  signal?: AbortSignal;
}

export interface ListOptions {
  /** Return keys strictly after this one (ListObjectsV2 StartAfter). */
  startAfter?: string;
}

/**
 * Part of an object: bytes [start, end), or its last `suffix` bytes (how a pack's trailer is read
 * without knowing the pack's size). With `clamp`, a suffix longer than the object gives the whole
 * object rather than an error, so a reader can over-read a small pack's trailer in one request.
 */
export type ByteRange = { start: number; end: number } | { suffix: number; clamp?: boolean };

export interface RangeResult {
  /**
   * The bytes asked for. A conforming store returns exactly those, but a reader of untrusted data
   * still checks the length it needs: fault injection (and a broken server) can return fewer.
   */
  body: Buffer;
  /** The whole object's size. */
  size: number;
  etag: string;
}

/** Throws RangeError for a range no caller should ask for: empty, negative or not an integer. */
export function checkByteRange(r: ByteRange): void {
  const ok =
    "suffix" in r
      ? Number.isSafeInteger(r.suffix) && r.suffix > 0
      : Number.isSafeInteger(r.start) &&
        Number.isSafeInteger(r.end) &&
        0 <= r.start &&
        r.start < r.end;
  if (!ok) throw new RangeError(`invalid byte range ${JSON.stringify(r)}`);
}

export interface ObjectStore {
  /** Throws NotFoundError if the key doesn't exist. */
  get(key: string, opts?: GetOptions): Promise<StoredObject>;
  /**
   * Reads part of an object. Throws NotFoundError if the key doesn't exist, and FormatError if the
   * range doesn't lie within the object: a reader that asks for bytes past the end was misled.
   */
  getRange(key: string, range: ByteRange): Promise<RangeResult>;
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

/** The [start, end) a range means in an object of `size` bytes; start < 0 or end > size is outside. */
export function suffixBounds(r: ByteRange, size: number): [number, number] {
  if (!("suffix" in r)) return [r.start, r.end];
  const start = size - r.suffix;
  return [r.clamp ? Math.max(0, start) : start, size];
}
