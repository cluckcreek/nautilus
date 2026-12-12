/** Byte encodings of spec §3: hex, base64url, deterministic CBOR and strict JSON. */
import { decode as cborDecodeRaw, encode as cborEncode, rfc8949EncodeOptions } from "cborg";
import { FormatError, UnsupportedError } from "./errors.js";

export const fromHex = (s: string): Buffer => {
  if (!/^(?:[0-9a-f]{2})*$/.test(s)) throw new FormatError("bad hex");
  return Buffer.from(s, "hex");
};
export const toHex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

/** Strict base64url, no padding, canonical trailing bits (spec §3). */
export function fromB64u(s: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new FormatError("bad base64url");
  const b = Buffer.from(s, "base64url");
  if (b.toString("base64url") !== s) throw new FormatError("non-canonical base64url");
  return b;
}

/** Deterministic CBOR (spec §3), as writers must produce it. */
export const cborEncodeDeterministic = (v: unknown): Uint8Array =>
  cborEncode(v, rfc8949EncodeOptions);

/** Strict deterministic CBOR (spec §3): reject anything that doesn't re-encode identically. */
export function cborDecode(bytes: Uint8Array): unknown {
  let v: unknown;
  try {
    v = cborDecodeRaw(bytes, {
      strict: true,
      rejectDuplicateMapKeys: true,
      allowIndefinite: false,
      allowUndefined: false,
    });
  } catch (e) {
    throw new FormatError(`CBOR: ${(e as Error).message}`);
  }
  const walk = (x: unknown, level: number): void => {
    if (level > 32 && x && typeof x === "object" && !(x instanceof Uint8Array))
      throw new FormatError("CBOR nested too deeply");
    // cborg returns integers beyond 2^53 - 1 as bigint.
    if (typeof x === "bigint" || (typeof x === "number" && !Number.isSafeInteger(x)))
      throw new FormatError("CBOR float, or integer out of range");
    if (Array.isArray(x)) for (const item of x) walk(item, level + 1);
    else if (x && typeof x === "object" && !(x instanceof Uint8Array)) {
      // A "__proto__" key replaces the prototype of the object cborg builds.
      if (Object.getPrototypeOf(x) !== Object.prototype)
        throw new FormatError("CBOR __proto__ key");
      for (const [k, val] of Object.entries(x)) {
        if (Buffer.byteLength(k) >= 24) throw new FormatError("CBOR map key too long");
        walk(val, level + 1);
      }
    }
  };
  walk(v, 1);
  if (!Buffer.from(cborEncodeDeterministic(v)).equals(Buffer.from(bytes))) {
    throw new FormatError("CBOR not deterministically encoded");
  }
  return v;
}

// ---------- structure checks ----------

export type Obj = Record<string, unknown>;
export const isObj = (x: unknown): x is Obj =>
  !!x && typeof x === "object" && !Array.isArray(x) && !(x instanceof Uint8Array);

/** A CBOR body (spec §3): a map with "v": 1; another version is UnsupportedError. */
export function body(payload: Uint8Array, what: string): Obj {
  const v = cborDecode(payload);
  if (!isObj(v)) throw new FormatError(`${what}: not a map`);
  if (v.v !== 1) throw new UnsupportedError(`${what}: v=${String(v.v)}`);
  return v;
}
export const bstr = (x: unknown, n: number, what: string): Uint8Array => {
  if (!(x instanceof Uint8Array) || x.length !== n)
    throw new FormatError(`${what}: expected ${n}-byte bstr`);
  return x;
};
export const uint = (x: unknown, what: string): number => {
  if (!Number.isSafeInteger(x) || (x as number) < 0) throw new FormatError(`${what}: not a uint`);
  return x as number;
};
export const tstr = (x: unknown, what: string): string => {
  if (typeof x !== "string") throw new FormatError(`${what}: not text`);
  return x;
};
export const textOrBytes = (x: unknown, what: string): string | Uint8Array => {
  if (typeof x !== "string" && !(x instanceof Uint8Array))
    throw new FormatError(`${what}: not text or bytes`);
  return x;
};
export const list = (x: unknown, what: string): unknown[] => {
  if (!Array.isArray(x)) throw new FormatError(`${what}: not an array`);
  return x as unknown[];
};
export const map = (x: unknown, what: string): Obj => {
  if (!isObj(x)) throw new FormatError(`${what}: not a map`);
  return x;
};
/** An array of n-byte strings, optionally required to be non-empty. */
export const ids = (x: unknown, n: number, what: string, nonEmpty = false): Uint8Array[] => {
  const l = list(x, what);
  if (nonEmpty && l.length === 0) throw new FormatError(`${what}: empty`);
  return l.map((id) => bstr(id, n, what));
};

/**
 * A strict JSON reader (RFC 8259) that rejects repeated keys and deep nesting (spec §7), which
 * JSON.parse can't. Scalars go through JSON.parse.
 */
export function parseJson(text: string): unknown {
  let i = 0;
  const bad = (what: string): never => {
    throw new FormatError(`JSON: ${what} at ${i}`);
  };
  const space = () => {
    while (i < text.length && " \t\n\r".includes(text[i]!)) i++;
  };
  const scalar = (re: RegExp): unknown => {
    re.lastIndex = i;
    const m = re.exec(text);
    if (!m) return bad("unexpected character");
    i = re.lastIndex;
    try {
      return JSON.parse(m[0]) as unknown;
    } catch {
      return bad("invalid value");
    }
  };
  const STRING = /"(?:[^"\\]|\\.)*"/y;
  // Only plain integers (spec §7). What follows must not continue the number: 1.5, 1e3, 01.
  const OTHER = /(?:0|-?[1-9][0-9]*)(?![0-9.eE+-])|true|false|null/y;
  const checked = (v: unknown): unknown => {
    if (typeof v === "number" && !Number.isSafeInteger(v)) return bad("integer out of range");
    if (typeof v === "string" && Buffer.from(v, "utf8").toString("utf8") !== v)
      return bad("unpaired surrogate");
    return v;
  };
  const value = (depth: number): unknown => {
    space();
    const c = text[i];
    if (c === '"') return checked(scalar(STRING));
    if (c !== "{" && c !== "[") return checked(scalar(OTHER));
    if (depth > 32) return bad("nested too deeply");
    i++;
    const close = c === "{" ? "}" : "]";
    const arr: unknown[] = [];
    const entries = new Map<string, unknown>();
    space();
    if (text[i] === close) i++;
    else
      for (;;) {
        if (c === "{") {
          space();
          if (text[i] !== '"') bad("expected a key");
          const key = checked(scalar(STRING)) as string;
          if (key === "__proto__" || Buffer.byteLength(key) > 23) bad("reserved or long key");
          if (entries.has(key)) bad("repeated key");
          space();
          if (text[i++] !== ":") bad("expected a colon");
          entries.set(key, value(depth + 1));
        } else arr.push(value(depth + 1));
        space();
        const next = text[i++];
        if (next === close) break;
        if (next !== ",") bad("expected a comma");
      }
    return c === "{" ? Object.fromEntries(entries) : arr;
  };
  const v = value(1);
  space();
  if (i !== text.length) bad("text after the document");
  return v;
}
