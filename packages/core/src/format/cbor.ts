import { decode, encode, rfc8949EncodeOptions } from "cborg";
import { FormatError, UnsupportedError } from "../errors.js";
import { describeValue } from "./encoding.js";

/** Reserved, never a map key (spec §3): a plain JS object can't hold it as data. */
const RESERVED_KEY = "__proto__";

/** Encode with RFC 8949 core deterministic encoding (spec §3). */
export function cborEncode(value: unknown): Buffer {
  checkNoReservedKeys(value);
  return Buffer.from(encode(value, rfc8949EncodeOptions));
}

function checkNoReservedKeys(root: unknown): void {
  const stack = [root];
  while (stack.length) {
    const x = stack.pop();
    if (Array.isArray(x)) stack.push(...x);
    else if (x !== null && typeof x === "object" && !(x instanceof Uint8Array)) {
      if (Object.hasOwn(x, RESERVED_KEY))
        throw new FormatError(`CBOR map key ${RESERVED_KEY} is reserved`);
      stack.push(...Object.values(x));
    }
  }
}

/**
 * Strict decode (spec §3): definite lengths only, no duplicate keys, no floats, no tags,
 * map keys under 24 bytes, and the bytes must be exactly the deterministic encoding of
 * the decoded value.
 */
export function cborDecode(bytes: Uint8Array): unknown {
  let value: unknown;
  try {
    value = decode(bytes, {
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
  checkValues(value);
  if (!cborEncode(value).equals(Buffer.from(bytes))) {
    throw new FormatError("CBOR is not deterministically encoded");
  }
  return value;
}

function checkValues(x: unknown): void {
  if (typeof x === "number") {
    if (!Number.isSafeInteger(x)) throw new FormatError("CBOR float or unsafe integer");
  } else if (Array.isArray(x)) {
    x.forEach(checkValues);
  } else if (isMap(x)) {
    for (const [k, v] of Object.entries(x)) {
      if (Buffer.byteLength(k) >= 24) throw new FormatError("CBOR map key too long");
      checkValues(v);
    }
  } else if (x !== null && typeof x === "object" && !(x instanceof Uint8Array)) {
    // The only non-plain object cborg can yield here: it turns a "__proto__" map key into
    // the object's prototype rather than a property.
    throw new FormatError(`CBOR map key ${RESERVED_KEY} is reserved`);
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
