import { decode, encode, rfc8949EncodeOptions } from "cborg";
import { FormatError, UnsupportedError } from "../errors.js";
import { describeValue, hasLoneSurrogate } from "./encoding.js";

/** Reserved, never a map key (spec §3): a plain JS object can't hold it as data. */
export const RESERVED_KEY = "__proto__";
/** Map keys are shorter than this many UTF-8 bytes (spec §3). */
export const MAX_KEY_BYTES = 24;
/** Deepest nesting of arrays and maps; the outermost is level 1 (spec §3). */
export const MAX_CBOR_DEPTH = 32;

/**
 * Encode with RFC 8949 core deterministic encoding (spec §3). Throws FormatError for a value the
 * profile doesn't allow, so that nothing is written that readers must reject.
 */
export function cborEncode(value: unknown): Buffer {
  checkValues(value, 1);
  return Buffer.from(encode(value, rfc8949EncodeOptions));
}

/**
 * Strict decode (spec §3): definite lengths only, no duplicate keys, no floats, no tags,
 * map keys under 24 bytes, at most 32 levels, and the bytes must be exactly the deterministic encoding of
 * the decoded value.
 */
export function cborDecode(bytes: Uint8Array): unknown {
  // As a plain Uint8Array, so that cborg copies byte strings out; from a Buffer it returns views.
  const data = new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.length);
  let value: unknown;
  try {
    value = decode(data, {
      strict: true,
      rejectDuplicateMapKeys: true,
      allowIndefinite: false,
      allowUndefined: false,
      allowInfinity: false,
      allowNaN: false,
      allowBigInt: false,
    });
  } catch (e) {
    throw new FormatError(`invalid CBOR: ${(e as Error).message}`, { cause: e });
  }
  if (!cborEncode(value).equals(Buffer.from(bytes))) {
    throw new FormatError("CBOR is not deterministically encoded");
  }
  return value;
}

/** Checks a value against the profile of spec §3. Recursion is bounded by the nesting limit. */
function checkValues(x: unknown, depth: number): void {
  if (typeof x === "number") {
    if (!Number.isSafeInteger(x)) throw new FormatError("CBOR float or unsafe integer");
    return;
  }
  if (typeof x === "string") {
    // An unpaired surrogate has no UTF-8 encoding; the encoder would quietly replace it.
    if (hasLoneSurrogate(x)) throw new FormatError("CBOR text is not valid Unicode");
    return;
  }
  if (x === null || typeof x === "boolean") return;
  if (x instanceof Uint8Array) {
    // A map whose "__proto__" key held bytes also passes instanceof: only a real view is bytes.
    if (!ArrayBuffer.isView(x)) throw new FormatError(`CBOR map key ${RESERVED_KEY} is reserved`);
    return;
  }
  if (typeof x !== "object") throw new FormatError(`CBOR can't hold a ${typeof x}`);
  if (depth > MAX_CBOR_DEPTH)
    throw new FormatError(`CBOR nests deeper than ${MAX_CBOR_DEPTH} levels`);
  if (Array.isArray(x)) {
    for (const v of x) checkValues(v, depth + 1);
    return;
  }
  // cborg turns a "__proto__" map key into the object's prototype rather than a property.
  if (!isMap(x) || Object.hasOwn(x, RESERVED_KEY))
    throw new FormatError(`CBOR map key ${RESERVED_KEY} is reserved`);
  for (const [k, v] of Object.entries(x)) {
    if (Buffer.byteLength(k) >= MAX_KEY_BYTES) throw new FormatError("CBOR map key too long");
    if (hasLoneSurrogate(k)) throw new FormatError("CBOR map key is not valid Unicode");
    checkValues(v, depth + 1);
  }
}

export type CborMap = Record<string, unknown>;

export function isMap(x: unknown): x is CborMap {
  return (
    x !== null &&
    typeof x === "object" &&
    !Array.isArray(x) &&
    !(x instanceof Uint8Array) &&
    Object.getPrototypeOf(x) === Object.prototype
  );
}

/** Decode a CBOR body that must be a map carrying `"v": 1` (spec §14). */
export function decodeBody(bytes: Uint8Array, what: string): CborMap {
  const v = cborDecode(bytes);
  if (!isMap(v)) throw new FormatError(`${what}: expected a CBOR map`);
  if (v.v !== 1)
    throw new UnsupportedError(`${what}: unsupported body version ${describeValue(v.v)}`);
  return v;
}

// Field readers that throw FormatError with a useful path.

export function bstr(m: CborMap, key: string, size?: number): Uint8Array {
  const v = m[key];
  if (!(v instanceof Uint8Array)) throw new FormatError(`${key}: expected a byte string`);
  if (size !== undefined && v.length !== size)
    throw new FormatError(`${key}: expected ${size} bytes`);
  return v;
}

export function tstr(m: CborMap, key: string): string {
  const v = m[key];
  if (typeof v !== "string") throw new FormatError(`${key}: expected a text string`);
  return v;
}

export function uint(m: CborMap, key: string): number {
  const v = m[key];
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) {
    throw new FormatError(`${key}: expected an unsigned integer`);
  }
  return v;
}

export function array(m: CborMap, key: string): unknown[] {
  const v = m[key];
  if (!Array.isArray(v)) throw new FormatError(`${key}: expected an array`);
  return v;
}

/**
 * A body as a writer passes it to an encoder: its known fields and any others, without `v`.
 * An optional field may be set to `undefined`, which the encoders leave out.
 */
export type Unversioned<T> = {
  [K in keyof T as string extends K ? never : K extends "v" ? never : K]: object extends Pick<T, K>
    ? T[K] | undefined
    : T[K];
} & CborMap;

/** A shallow copy without the keys whose value is `undefined`: optional fields left unset. */
export function withoutUndefined<T extends object>(x: T): T {
  return Object.fromEntries(Object.entries(x).filter(([, v]) => v !== undefined)) as T;
}
