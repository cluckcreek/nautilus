import { FormatError } from "../errors.js";

export const toHex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

export function fromHex(s: string): Buffer {
  if (!/^(?:[0-9a-f]{2})*$/.test(s)) throw new FormatError("invalid hex");
  return Buffer.from(s, "hex");
}

export const toB64u = (b: Uint8Array): string => Buffer.from(b).toString("base64url");

/** Strict base64url without padding (spec §3): rejects padding, foreign characters, non-canonical bits. */
export function fromB64u(s: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new FormatError("invalid base64url");
  const b = Buffer.from(s, "base64url");
  if (b.toString("base64url") !== s) throw new FormatError("non-canonical base64url");
  return b;
}

/**
 * A short, safe description of an untrusted decoded value for an error message. Never calls the
 * value's own toString: parsed JSON can carry {"toString": null}, and String() on that throws.
 */
export function describeValue(v: unknown): string {
  switch (typeof v) {
    case "string":
      return JSON.stringify(v.length > 40 ? `${v.slice(0, 40)}…` : v);
    case "number":
    case "bigint":
    case "boolean":
    case "undefined":
      return String(v);
    default:
      if (v === null) return "null";
      return Array.isArray(v) ? "an array" : `a ${typeof v}`;
  }
}

/** True if `s` holds half of a surrogate pair, which no UTF-8 can represent (spec §7). */
export const hasLoneSurrogate = (s: string): boolean => /\p{Surrogate}/u.test(s);

export function u16be(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n);
  return b;
}
