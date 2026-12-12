import type { Readable } from "node:stream";
import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  S3Client,
  type S3ClientConfig,
} from "@aws-sdk/client-s3";
import {
  ConflictError,
  FormatError,
  NautilusError,
  NotFoundError,
  RequestRefusedError,
} from "../errors.js";
import {
  OCTET_STREAM,
  type GetOptions,
  type ListOptions,
  type ObjectInfo,
  type ObjectStore,
  type PutOptions,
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
}

interface AwsError {
  name?: string;
  Code?: string;
  $metadata?: { httpStatusCode?: number; attempts?: number };
}

function status(e: unknown): number | undefined {
  return (e as AwsError)?.$metadata?.httpStatusCode;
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
  const E = refused && err.$metadata?.attempts === 1 ? RequestRefusedError : NautilusError;
  throw new E(`S3 request failed for ${key}: ${code ?? String(e)}`, { cause: e });
}

/** ObjectStore over Amazon S3 (AWS SDK v3). Single-part PUTs; multipart arrives with packs in M1. */
export class S3Store implements ObjectStore {
  readonly #client: S3Client;
  readonly #bucket: string;

  constructor(opts: S3StoreOptions) {
    this.#bucket = opts.bucket;
    const config: S3ClientConfig = { region: opts.region };
    if (opts.credentials) config.credentials = opts.credentials;
    if (opts.endpoint) config.endpoint = opts.endpoint;
    if (opts.forcePathStyle) config.forcePathStyle = true;
    this.#client = opts.client ?? new S3Client(config);
  }

  async get(key: string, opts?: GetOptions): Promise<StoredObject> {
    try {
      const r = await this.#client.send(new GetObjectCommand({ Bucket: this.#bucket, Key: key }));
      if (!r.Body || !r.ETag) throw new NautilusError(`S3 returned no body or ETag for ${key}`);
      // HTTP holds the body to ContentLength, so checking it bounds what we read into memory.
      const max = opts?.maxBytes;
      if (max !== undefined && !(r.ContentLength !== undefined && r.ContentLength <= max)) {
        (r.Body as Readable).destroy();
        throw new FormatError(`${key} is larger than ${max} bytes`);
      }
      return { body: Buffer.from(await r.Body.transformToByteArray()), etag: r.ETag };
    } catch (e) {
      if (e instanceof NautilusError) throw e;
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
    try {
      const r = await this.#client.send(
        new PutObjectCommand({
          Bucket: this.#bucket,
          Key: key,
          Body: body,
          ContentType: opts?.contentType ?? OCTET_STREAM,
          ChecksumAlgorithm: "SHA256",
          ...cond,
        }),
      );
      return { etag: r.ETag ?? "" };
    } catch (e) {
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
