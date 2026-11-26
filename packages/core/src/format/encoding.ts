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

export function u16be(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n);
  return b;
}
