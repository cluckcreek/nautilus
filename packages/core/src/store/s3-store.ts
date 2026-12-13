import { Readable } from "node:stream";
import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  S3Client,
  type S3ClientConfig,
} from "@aws-sdk/client-s3";
import { sha256Base64 } from "./checksum.js";
import { UPLOAD_SLICE, type UploadLimit } from "./upload-limit.js";
import {
  ConflictError,
  FormatError,
  NautilusError,
  NotFoundError,
  RequestRefusedError,
  TransientError,
} from "../errors.js";
import {
  OCTET_STREAM,
  checkByteRange,
  suffixBounds,
  type ByteRange,
  type GetOptions,
  type ListOptions,
  type ObjectInfo,
  type ObjectStore,
  type PutOptions,
  type RangeResult,
  type StoredObject,
} from "./object-store.js";

export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

export interface S3StoreOptions {
  bucket: string;
  region: string;
  credentials?: AwsCredentials;
  /**
   * @internal Endpoint override for MinIO in tests and CI. Nautilus is AWS-only; this is
   * not a user-facing setting.
   */
  endpoint?: string;
  /** @internal Path-style addressing, needed by MinIO. */
  forcePathStyle?: boolean;
  /** @internal Inject a client (tests). */
  client?: S3Client;
  /**
   * Caps the upload rate (M1-21). While it has a rate, bodies over one slice (packs, large indexes)
   * stream a slice at a time, and those PUTs aren't retried by the SDK (a stream can't be sent
   * twice): a caller that wants them retried wraps the store in a RetryingStore, as the backup
   * engine does, which retries them whole. Smaller
   * bodies aren't paced, and keep the SDK's retries.
   */
  uploadLimit?: UploadLimit;
}

interface AwsError {
  name?: string;
  Code?: string;
  $metadata?: { httpStatusCode?: number; attempts?: number };
}

/** The same bytes as a Buffer, not a copy (Buffer.from(Uint8Array) copies: up to 16 MiB a read). */
const asBuffer = (a: Uint8Array): Buffer => Buffer.from(a.buffer, a.byteOffset, a.byteLength);

function status(e: unknown): number | undefined {
  return (e as AwsError)?.$metadata?.httpStatusCode;
}

/** `body` as a stream that sends a slice whenever the limit allows. */
function paced(body: Buffer, limit: UploadLimit, signal?: AbortSignal): Readable {
  return Readable.from(
    (async function* () {
      for (let at = 0; at < body.length; at += UPLOAD_SLICE) {
        const slice = body.subarray(at, at + UPLOAD_SLICE);
        await limit.take(slice.length, signal);
        yield slice;
      }
    })(),
    { objectMode: false },
  );
}

/** ", which has N bytes" from a 416's `Content-Range: bytes *\/N`, when the SDK kept it. */
function sizeFrom416(e: unknown): string {
  const h = (e as { $response?: { headers?: Record<string, string> } })?.$response?.headers;
  const m = /\/(\d+)$/.exec(h?.["content-range"] ?? "");
  return m ? `, which has ${m[1]} bytes` : "";
}

/** Errors of the connection itself, raised before any HTTP answer arrived. */
const NETWORK = new Set([
  "ECONNRESET",
  "ECONNREFUSED",
  "ECONNABORTED",
  "ETIMEDOUT",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EPIPE",
  "ENETUNREACH",
  "ENETDOWN",
  "EHOSTUNREACH",
  "TimeoutError",
  "RequestTimeout",
  "RequestTimeoutException",
  "NetworkingError",
]);
function isNetworkError(e: unknown): boolean {
  const x = e as { name?: string; code?: string; cause?: unknown };
  return (
    NETWORK.has(x?.name ?? "") ||
    NETWORK.has(x?.code ?? "") ||
    (x?.cause !== undefined && x.cause !== e && isNetworkError(x.cause))
  );
}

function mapError(e: unknown, key: string): never {
  const err = e as AwsError;
  const code = err?.name ?? err?.Code;
  const s = status(e);
  // 412: the condition failed. 409 ConditionalRequestConflict: a concurrent conditional write
  // to the same key is in progress; also a lost race, so the caller re-reads and retries.
  if (s === 412 || code === "PreconditionFailed" || code === "ConditionalRequestConflict") {
    throw new ConflictError(`conditional write failed: ${key}`, { cause: e });
  }
  if (s === 404 || code === "NoSuchKey" || code === "NotFound")
    throw new NotFoundError(`no such key: ${key}`, { cause: e });
  // A 4xx answer to the only attempt proves nothing was written. After an SDK retry it doesn't:
  // an earlier attempt may have landed. 408 and 429 ask to try again, so they prove nothing either.
  const refused = s !== undefined && s >= 400 && s < 500 && s !== 408 && s !== 429 && s !== 409;
  // No answer because of the network, a timeout, throttling or a server error: worth trying again.
  // (No answer for another reason, such as missing credentials, isn't.)
  const transient = s === undefined ? isNetworkError(e) : s >= 500 || s === 408 || s === 429;
  const E =
    refused && err.$metadata?.attempts === 1
      ? RequestRefusedError
      : transient
        ? TransientError
        : NautilusError;
  throw new E(`S3 request failed for ${key}: ${code ?? String(e)}`, { cause: e });
}

/**
 * ObjectStore over Amazon S3 (AWS SDK v3). Single-part PUTs only: packs are at most 64 MiB (§8.2),
 * far below S3's 5 GiB single-PUT limit, and a single part keeps the plain SHA-256 checksum.
 */
export class S3Store implements ObjectStore {
  readonly #client: S3Client;
  /** For capped PUTs: one attempt each. */
  readonly #once: S3Client;
  readonly #bucket: string;
  readonly #limit: UploadLimit | undefined;

  constructor(opts: S3StoreOptions) {
    this.#bucket = opts.bucket;
    this.#limit = opts.uploadLimit;
    const config: S3ClientConfig = { region: opts.region };
    if (opts.credentials) config.credentials = opts.credentials;
    if (opts.endpoint) config.endpoint = opts.endpoint;
    if (opts.forcePathStyle) config.forcePathStyle = true;
    this.#client = opts.client ?? new S3Client(config);
    // An injected client (tests) also serves capped PUTs, its own retries included: a retry would
    // resend a stream already read, so tests that inject one mustn't make it retry.
    this.#once =
      opts.client ??
      (opts.uploadLimit ? new S3Client({ ...config, maxAttempts: 1 }) : this.#client);
  }

  async get(key: string, opts?: GetOptions): Promise<StoredObject> {
    try {
      const r = await this.#client.send(new GetObjectCommand({ Bucket: this.#bucket, Key: key }));
      if (!r.Body || !r.ETag) {
        (r.Body as Readable | undefined)?.destroy();
        throw new NautilusError(`S3 returned no body or ETag for ${key}`);
      }
      // HTTP holds the body to ContentLength, so checking it bounds what we read into memory.
      const max = opts?.maxBytes;
      if (max !== undefined && !(r.ContentLength !== undefined && r.ContentLength <= max)) {
        (r.Body as Readable).destroy();
        throw new FormatError(`${key} is larger than ${max} bytes`);
      }
      return { body: asBuffer(await r.Body.transformToByteArray()), etag: r.ETag };
    } catch (e) {
      if (e instanceof NautilusError) throw e;
      mapError(e, key);
    }
  }

  async getRange(key: string, range: ByteRange): Promise<RangeResult> {
    checkByteRange(range);
    const header =
      "suffix" in range ? `bytes=-${range.suffix}` : `bytes=${range.start}-${range.end - 1}`;
    try {
      const r = await this.#client.send(
        new GetObjectCommand({ Bucket: this.#bucket, Key: key, Range: header }),
      );
      if (!r.Body || !r.ETag) {
        (r.Body as Readable | undefined)?.destroy();
        throw new NautilusError(`S3 returned no body or ETag for ${key}`);
      }
      // S3 shortens a range that runs past the end, and answers a suffix longer than the object
      // with all of it; Content-Range gives the real size, so both are caught here. For an empty
      // object AWS ignores the range and answers 200 with no Content-Range: the whole object.
      let first: number, last: number, size: number;
      const m = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(r.ContentRange ?? "");
      if (m) [first, last, size] = [Number(m[1]), Number(m[2]), Number(m[3])];
      else if (r.$metadata.httpStatusCode === 200 && r.ContentLength !== undefined)
        [first, last, size] = [0, r.ContentLength - 1, r.ContentLength];
      else {
        (r.Body as Readable).destroy();
        throw new NautilusError(`S3 returned no usable Content-Range for ${key}`);
      }
      const [start, end] = suffixBounds(range, size);
      if (start < 0 || end > size) {
        (r.Body as Readable).destroy();
        throw new FormatError(`range ${start}-${end} lies outside ${key} (${size} bytes)`);
      }
      if (first !== start || last !== end - 1) {
        (r.Body as Readable).destroy();
        throw new NautilusError(
          `S3 returned bytes ${first}-${last} of ${key}, not ${start}-${end - 1}`,
        );
      }
      const body = asBuffer(await r.Body.transformToByteArray());
      if (body.length !== end - start)
        throw new NautilusError(`S3 returned ${body.length} bytes of ${key}, not ${end - start}`);
      return { body, size, etag: r.ETag };
    } catch (e) {
      if (e instanceof NautilusError) throw e;
      // 416: the range starts at or past the end (or the object is empty).
      if (status(e) === 416 || (e as AwsError)?.name === "InvalidRange") {
        // Only an empty object refuses every suffix; some servers answer it with 416 (AWS with
        // 200). A clamped suffix of an empty object is the empty object.
        if ("suffix" in range && range.clamp) {
          const h = await this.head(key);
          if (h && h.size === 0) return { body: Buffer.alloc(0), size: 0, etag: h.etag };
        }
        throw new FormatError(`range ${header} lies outside ${key}${sizeFrom416(e)}`, {
          cause: e,
        });
      }
      mapError(e, key);
    }
  }

  async head(key: string): Promise<ObjectInfo | null> {
    try {
      const r = await this.#client.send(
        new HeadObjectCommand({ Bucket: this.#bucket, Key: key, ChecksumMode: "ENABLED" }),
      );
      const info: ObjectInfo = { key, size: r.ContentLength ?? 0, etag: r.ETag ?? "" };
      if (r.ChecksumSHA256) info.checksumSha256 = r.ChecksumSHA256;
      return info;
    } catch (e) {
      if (status(e) === 404 || (e as AwsError)?.name === "NotFound") return null;
      mapError(e, key);
    }
  }

  putIfAbsent(key: string, body: Uint8Array, opts?: PutOptions): Promise<{ etag: string }> {
    return this.#put(key, body, opts, { IfNoneMatch: "*" });
  }

  putIfMatch(
    key: string,
    body: Uint8Array,
    etag: string,
    opts?: PutOptions,
  ): Promise<{ etag: string }> {
    return this.#put(key, body, opts, { IfMatch: etag });
  }

  async #put(
    key: string,
    body: Uint8Array,
    opts: PutOptions | undefined,
    cond: { IfNoneMatch?: string; IfMatch?: string },
  ) {
    const limit = this.#limit;
    // Only bodies over a slice are paced: the small ones (vault.json, snapshots, most indexes) cost
    // next to nothing, and keep the SDK's retries, which callers outside a backup rely on.
    const capped =
      limit !== undefined && limit.bytesPerSecond > 0 && body.byteLength > UPLOAD_SLICE;
    const signal = opts?.signal;
    signal?.throwIfAborted();
    try {
      const r = await (capped ? this.#once : this.#client).send(
        new PutObjectCommand({
          Bucket: this.#bucket,
          Key: key,
          ContentType: opts?.contentType ?? OCTET_STREAM,
          ChecksumAlgorithm: "SHA256",
          ...(capped
            ? {
                // Paced a slice at a time. The checksum is given, so the SDK needn't read the
                // stream to compute it, and S3 still checks every byte.
                Body: paced(asBuffer(body), limit),
                ContentLength: body.byteLength,
                ChecksumSHA256: sha256Base64(body),
              }
            : { Body: body }),
          ...cond,
        }),
        signal ? { abortSignal: signal } : undefined,
      );
      return { etag: r.ETag ?? "" };
    } catch (e) {
      // Stopped on purpose: not a failure to retry.
      if (signal?.aborted) throw signal.reason;
      mapError(e, key);
    }
  }

  async *list(prefix: string, opts?: ListOptions): AsyncIterable<ObjectInfo> {
    let token: string | undefined;
    do {
      let r;
      try {
        r = await this.#client.send(
          new ListObjectsV2Command({
            Bucket: this.#bucket,
            Prefix: prefix,
            ...(token
              ? { ContinuationToken: token }
              : opts?.startAfter !== undefined
                ? { StartAfter: opts.startAfter }
                : {}),
          }),
        );
      } catch (e) {
        mapError(e, prefix);
      }
      for (const o of r.Contents ?? []) {
        if (o.Key) yield { key: o.Key, size: o.Size ?? 0, etag: o.ETag ?? "" };
      }
      token = r.IsTruncated ? r.NextContinuationToken : undefined;
    } while (token);
  }

  async delete(key: string): Promise<void> {
    try {
      await this.#client.send(new DeleteObjectCommand({ Bucket: this.#bucket, Key: key }));
    } catch (e) {
      mapError(e, key);
    }
  }
}
