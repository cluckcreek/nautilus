/**
 * Where the reader gets objects from. Read-only by construction: nothing here can write to or
 * delete from the bucket.
 */
import {
  GetObjectCommand,
  ListObjectsV2Command,
  S3Client,
  type S3ClientConfig,
} from "@aws-sdk/client-s3";
import { FormatError, NotFoundError } from "./errors.js";

/** Bytes [start, end), or the last `suffix` bytes of an object (fewer if it is shorter). */
export type Span = { start: number; end: number } | { suffix: number };

export interface Source {
  /** A whole object; NotFoundError if there is none. Refuses one over `max` bytes. */
  get(key: string, max: number): Promise<Uint8Array>;
  /** Part of an object and the object's size. FormatError if `start`/`end` lie outside it. */
  getRange(key: string, span: Span): Promise<{ bytes: Uint8Array; size: number }>;
  /** Every key under a prefix, in order. */
  list(prefix: string): AsyncIterable<string>;
}

/** The bounds a span means for an object of `size` bytes. */
export function spanBounds(span: Span, size: number, key: string): [number, number] {
  const [start, end] =
    "suffix" in span ? [Math.max(0, size - span.suffix), size] : [span.start, span.end];
  if (!(
    Number.isSafeInteger(start) &&
    Number.isSafeInteger(end) &&
    0 <= start &&
    start <= end &&
    end <= size
  ))
    throw new FormatError(`bytes ${start}-${end} lie outside ${key} (${size} bytes)`);
  return [start, end];
}

/** Objects held in memory: tests, and a bucket copied to disk. */
export class MemorySource implements Source {
  constructor(readonly objects: Map<string, Uint8Array> = new Map()) {}
  #obj(key: string): Uint8Array {
    const o = this.objects.get(key);
    if (!o) throw new NotFoundError(`no object ${key}`);
    return o;
  }
  async get(key: string, max: number) {
    const o = this.#obj(key);
    if (o.length > max) throw new FormatError(`${key} is over ${max} bytes`);
    return o;
  }
  async getRange(key: string, span: Span) {
    const o = this.#obj(key);
    const [start, end] = spanBounds(span, o.length, key);
    return { bytes: o.subarray(start, end), size: o.length };
  }
  async *list(prefix: string) {
    yield* [...this.objects.keys()].filter((k) => k.startsWith(prefix)).sort();
  }
}

interface AwsError {
  name?: string;
  $metadata?: { httpStatusCode?: number };
}
const notFound = (e: unknown) =>
  (e as AwsError)?.$metadata?.httpStatusCode === 404 || (e as AwsError)?.name === "NoSuchKey";

export interface S3SourceOptions {
  bucket: string;
  region: string;
  /** Tests: an S3-compatible endpoint, path-style. */
  endpoint?: string;
  /** A vault kept under a prefix of the bucket rather than at its root (tests). */
  prefix?: string;
  client?: S3Client;
}

/** Reads a bucket with GET and LIST only. Credentials come from the SDK's default chain. */
export class S3Source implements Source {
  readonly #client: S3Client;
  readonly #bucket: string;
  readonly #prefix: string;

  constructor(o: S3SourceOptions) {
    this.#bucket = o.bucket;
    this.#prefix = o.prefix ?? "";
    const config: S3ClientConfig = { region: o.region };
    if (o.endpoint) Object.assign(config, { endpoint: o.endpoint, forcePathStyle: true });
    this.#client = o.client ?? new S3Client(config);
  }

  async #send(key: string, range?: string) {
    try {
      return await this.#client.send(
        new GetObjectCommand({
          Bucket: this.#bucket,
          Key: this.#prefix + key,
          ...(range && { Range: range }),
        }),
      );
    } catch (e) {
      if (notFound(e)) throw new NotFoundError(`no object ${key}`);
      if ((e as AwsError)?.$metadata?.httpStatusCode === 416)
        throw new FormatError(`range ${range} lies outside ${key}`);
      throw e;
    }
  }

  async get(key: string, max: number) {
    const r = await this.#send(key);
    if (!r.Body) throw new FormatError(`${key}: no body`);
    if (r.ContentLength === undefined || r.ContentLength > max) {
      (r.Body as { destroy?: () => void }).destroy?.();
      throw new FormatError(`${key} is over ${max} bytes`);
    }
    return r.Body.transformToByteArray();
  }

  async getRange(key: string, span: Span) {
    if ("suffix" in span ? !(span.suffix > 0) : !(span.end > span.start))
      throw new RangeError("empty span");
    const header =
      "suffix" in span ? `bytes=-${span.suffix}` : `bytes=${span.start}-${span.end - 1}`;
    const r = await this.#send(key, header);
    if (!r.Body) throw new FormatError(`${key}: no body`);
    try {
      // Content-Range says which bytes came and the size; a 200 without it is the whole object.
      const m = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(r.ContentRange ?? "");
      const size = m ? Number(m[3]) : r.ContentLength;
      const first = m ? Number(m[1]) : 0;
      if (size === undefined) throw new FormatError(`${key}: no size`);
      const [start, end] = spanBounds(span, size, key);
      // Check how much is coming before reading any of it.
      if (first !== start || r.ContentLength !== end - start)
        throw new FormatError(`${key}: the server sent other bytes than those asked for`);
      const bytes = await r.Body.transformToByteArray();
      if (bytes.length !== end - start) throw new FormatError(`${key}: short read`);
      return { bytes, size };
    } catch (e) {
      // An unread body holds its connection; the SDK's pool would run dry.
      (r.Body as { destroy?: () => void }).destroy?.();
      throw e;
    }
  }

  async *list(prefix: string) {
    let token: string | undefined;
    do {
      const r = await this.#client.send(
        new ListObjectsV2Command({
          Bucket: this.#bucket,
          Prefix: this.#prefix + prefix,
          ...(token && { ContinuationToken: token }),
        }),
      );
      for (const o of r.Contents ?? []) if (o.Key) yield o.Key.slice(this.#prefix.length);
      token = r.IsTruncated ? r.NextContinuationToken : undefined;
    } while (token);
  }
}
