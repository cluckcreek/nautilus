import { FormatError, UnsupportedError } from "../errors.js";
import { blake2b256 } from "../crypto/hash.js";
import type { Argon2Params } from "../crypto/kdf.js";
import { cborEncode, MAX_KEY_BYTES, RESERVED_KEY } from "./cbor.js";
import { describeValue, fromB64u, hasLoneSurrogate, toB64u } from "./encoding.js";

/** Feature names this implementation understands in `requires` (spec §7.1). v1 defines none. */
export const SUPPORTED_FEATURES: readonly string[] = [];

/** Reader limits (spec §7): bounded so rewriting the document can't overflow the stack. */
export const MAX_VAULT_JSON = 2 * 1024 * 1024;
export const MAX_VAULT_JSON_DEPTH = 32;
/** Most passphrase or recovery slots a document may hold (spec §7.2): each costs a KDF run. */
export const MAX_SLOTS_PER_TYPE = 8;
/** The length of a key slot's wrappedKey: header, nonce, the VK padded to 64 bytes, tag (spec §7.2). */
export const WRAPPED_KEY_BYTES = 2 + 24 + 64 + 16;
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Rejects nesting deeper than MAX_VAULT_JSON_DEPTH. Iterative, so depth itself can't hurt it. */
function checkDepth(root: unknown): void {
  const stack: [unknown, number][] = [[root, 1]];
  while (stack.length) {
    const [v, depth] = stack.pop()!;
    if (typeof v !== "object" || v === null) continue;
    if (depth > MAX_VAULT_JSON_DEPTH)
      throw new FormatError(`vault.json nests deeper than ${MAX_VAULT_JSON_DEPTH} levels`);
    for (const child of Object.values(v)) stack.push([child, depth + 1]);
  }
}

/** A plain integer (spec §7): what every JSON reader and writer handles the same way. */
const INTEGER = /^(?:0|-?[1-9][0-9]*)$/;

/**
 * Enforces what spec §7 asks of the JSON text beyond RFC 8259, none of which JSON.parse checks:
 * no repeated keys (it keeps the last value, other parsers the first), keys that CBOR can hold,
 * no unpaired surrogates, and only integers that survive a rewrite. `text` must already have
 * parsed as JSON, so this only has to follow strings, numbers and brackets.
 */
function checkTokens(text: string): void {
  const stack: (Set<string> | null)[] = []; // the keys of each open object; null for an array
  let atKey = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    switch (c) {
      case '"': {
        const start = i++;
        while (text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
        const value = JSON.parse(text.slice(start, i + 1)) as string; // "\u0061" is "a"
        if (hasLoneSurrogate(value))
          throw new FormatError("vault.json has text that is not valid Unicode");
        if (!atKey) break;
        atKey = false;
        const keys = stack[stack.length - 1]!;
        if (keys.has(value)) throw new FormatError("vault.json repeats an object key");
        if (value === RESERVED_KEY || Buffer.byteLength(value) >= MAX_KEY_BYTES)
          throw new FormatError("vault.json has an object key that is reserved or too long");
        keys.add(value);
        break;
      }
      case "{":
        stack.push(new Set());
        atKey = true;
        break;
      case "[":
        stack.push(null);
        atKey = false;
        break;
      case "}":
      case "]":
        stack.pop();
        atKey = false;
        break;
      case ",":
        atKey = stack[stack.length - 1] !== null;
        break;
      default:
        if (c === "-" || (c >= "0" && c <= "9")) {
          const start = i;
          while (i + 1 < text.length && /[0-9.eE+-]/.test(text[i + 1]!)) i++;
          const number = text.slice(start, i + 1);
          if (!INTEGER.test(number) || !Number.isSafeInteger(Number(number)))
            throw new FormatError("vault.json has a number that is not a plain integer");
        }
    }
  }
}

type Json = Record<string, unknown>;
const isObject = (x: unknown): x is Json =>
  typeof x === "object" && x !== null && !Array.isArray(x);

/** A key slot as stored. Unknown fields are kept as-is (spec §7.1). */
export interface KeySlotJson extends Json {
  id: string;
  type: string;
  wrappedKey: string;
}

/**
 * The hash of everything in a slot, known field or not (spec §7.3). The body records it, so a slot
 * changed by someone without the vault key is noticed even if nobody tries to unlock with it.
 */
export const slotHash = (slot: KeySlotJson): Buffer => blake2b256(cborEncode(slot));

export interface PassphraseKdfJson extends Json {
  alg: string;
  opslimit: number;
  memlimit: number;
  salt: string;
}

/**
 * A parsed vault.json. `json` holds the whole document, including fields this version
 * doesn't know about, so rewriting it preserves them (spec §7.1).
 */
export class VaultDocument {
  readonly vaultId: Buffer;

  private constructor(readonly json: Json) {
    this.vaultId = fromB64u(json.vaultId as string);
  }

  static parse(text: string | Uint8Array): VaultDocument {
    const size = typeof text === "string" ? Buffer.byteLength(text, "utf8") : text.length;
    if (size > MAX_VAULT_JSON) throw new FormatError("vault.json is larger than 2 MiB");
    let str: string;
    if (typeof text === "string") str = text;
    else {
      try {
        str = utf8.decode(text);
      } catch (e) {
        throw new FormatError("vault.json is not valid UTF-8", { cause: e });
      }
    }
    if (str.charCodeAt(0) === 0xfeff)
      throw new FormatError("vault.json must not start with a byte order mark");
    let json: unknown;
    try {
      json = JSON.parse(str);
    } catch (e) {
      throw new FormatError("vault.json is not valid JSON", { cause: e });
    }
    checkDepth(json);
    checkTokens(str);
    if (!isObject(json)) throw new FormatError("vault.json must be a JSON object");
    if (json.format !== "nautilus-vault")
      throw new UnsupportedError("not a Nautilus vault (format field)");
    if (json.version !== 1)
      throw new UnsupportedError(
        `vault.json version ${describeValue(json.version)} is not supported`,
      );
    const requires = json.requires;
    if (!Array.isArray(requires) || !requires.every((r) => typeof r === "string")) {
      throw new FormatError("requires must be an array of strings");
    }
    const unknown = requires.filter((r) => !SUPPORTED_FEATURES.includes(r));
    if (unknown.length)
      throw new UnsupportedError(`vault requires unsupported features: ${unknown.join(", ")}`);
    if (typeof json.vaultId !== "string" || fromB64u(json.vaultId).length !== 16) {
      throw new FormatError("vaultId must be 16 bytes of base64url");
    }
    if (typeof json.created !== "string") throw new FormatError("created must be a string");
    if (typeof json.body !== "string") throw new FormatError("body must be a string");
    fromB64u(json.body);
    const slots = json.keySlots;
    if (!Array.isArray(slots) || slots.length === 0)
      throw new FormatError("keySlots must be a non-empty array");
    const ids = new Set<string>();
    for (const s of slots) {
      if (
        !isObject(s) ||
        typeof s.id !== "string" ||
        typeof s.type !== "string" ||
        typeof s.wrappedKey !== "string"
      ) {
        throw new FormatError("each key slot needs string id, type and wrappedKey");
      }
      if (fromB64u(s.id).length !== 8)
        throw new FormatError("key slot id must be 8 bytes of base64url");
      if (ids.has(s.id)) throw new FormatError(`duplicate key slot id ${s.id}`);
      ids.add(s.id);
    }
    for (const type of ["passphrase", "recovery"]) {
      if (slots.filter((s) => s.type === type).length > MAX_SLOTS_PER_TYPE)
        throw new FormatError(`more than ${MAX_SLOTS_PER_TYPE} ${type} slots`);
    }
    return new VaultDocument(json);
  }

  /** Builds a new document (vault creation). */
  static create(init: {
    vaultId: Buffer;
    created: string;
    keySlots: KeySlotJson[];
    body: string;
  }): VaultDocument {
    return VaultDocument.parse(
      JSON.stringify({
        format: "nautilus-vault",
        version: 1,
        requires: [],
        vaultId: toB64u(init.vaultId),
        created: init.created,
        keySlots: init.keySlots,
        body: init.body,
      }),
    );
  }

  get requires(): readonly string[] {
    return this.json.requires as string[];
  }

  get keySlots(): readonly KeySlotJson[] {
    return this.json.keySlots as KeySlotJson[];
  }

  get body(): Buffer {
    return fromB64u(this.json.body as string);
  }

  slotsOfType(type: string): KeySlotJson[] {
    return this.keySlots.filter((s) => s.type === type);
  }

  /** A copy with every slot of `type` replaced by `replacement`, keeping its position. */
  withSlotsReplaced(type: string, replacement: KeySlotJson): VaultDocument {
    const out: KeySlotJson[] = [];
    let placed = false;
    for (const s of this.keySlots) {
      if (s.type !== type) out.push(s);
      else if (!placed) {
        out.push(replacement);
        placed = true;
      }
    }
    if (!placed) out.push(replacement);
    return VaultDocument.parse(JSON.stringify({ ...this.json, keySlots: out }));
  }

  withBody(body: string): VaultDocument {
    return VaultDocument.parse(JSON.stringify({ ...this.json, body }));
  }

  /**
   * The document as stored: indented, unless that would pass the 2 MiB that readers accept (spec §7).
   * FormatError if even the compact form does, so a writer never sends a file nobody can open.
   */
  serialize(): Buffer {
    const pretty = Buffer.from(JSON.stringify(this.json, null, 2) + "\n", "utf8");
    if (pretty.length <= MAX_VAULT_JSON) return pretty;
    const compact = Buffer.from(JSON.stringify(this.json), "utf8");
    if (compact.length > MAX_VAULT_JSON)
      throw new FormatError("vault.json would be larger than 2 MiB");
    return compact;
  }
}

/**
 * A slot's wrapped key. FormatError unless it is exactly as long as one holding a VK: a longer
 * ciphertext can be made to open under many keys (spec §7.2, §14.1).
 */
export function wrappedKeyOf(slot: KeySlotJson): Buffer {
  const w = fromB64u(slot.wrappedKey);
  if (w.length !== WRAPPED_KEY_BYTES)
    throw new FormatError(`key slot ${slot.id}'s wrapped key is not ${WRAPPED_KEY_BYTES} bytes`);
  return w;
}

/** Reads and bounds-checks a passphrase slot's kdf (spec §5.3, §7.2). */
export function parsePassphraseKdf(slot: KeySlotJson): { params: Argon2Params; salt: Buffer } {
  const kdf = slot.kdf;
  if (!isObject(kdf)) throw new FormatError(`passphrase slot ${slot.id} has no kdf`);
  if (kdf.alg !== "argon2id13")
    throw new UnsupportedError(`KDF ${describeValue(kdf.alg)} is not supported`);
  if (
    typeof kdf.opslimit !== "number" ||
    typeof kdf.memlimit !== "number" ||
    typeof kdf.salt !== "string"
  ) {
    throw new FormatError(`passphrase slot ${slot.id} has a malformed kdf`);
  }
  const salt = fromB64u(kdf.salt);
  if (salt.length !== 16) throw new FormatError("Argon2id salt must be 16 bytes");
  return { params: { opslimit: kdf.opslimit, memlimit: kdf.memlimit }, salt };
}
