/**
 * Error classes. The first three are the reader error classes of spec §6.2; callers
 * can rely on `instanceof` and on `name`, which test vectors use.
 */
export class NautilusError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = new.target.name;
  }
}

/** Malformed input: bad lengths, padding, flags, encodings, or structure. */
export class FormatError extends NautilusError {}

/** Authentication failed: wrong key, tampered bytes, or an object read under the wrong name. */
export class AuthError extends NautilusError {}

/** A version, type, algorithm or required feature this implementation doesn't support. */
export class UnsupportedError extends NautilusError {}

/** An object store key that doesn't exist. */
export class NotFoundError extends NautilusError {}

/** A conditional write lost: the object exists (create) or changed since it was read (update). */
export class ConflictError extends NautilusError {}

/** The key slot being replaced was itself replaced on another device (spec §7.4). Nothing was written. */
export class SlotReplacedError extends ConflictError {}

/**
 * vault.json is older than, or not the successor of, the one this device last saw (spec §7.5):
 * someone restored an old copy, or swapped in another vault.
 */
export class RollbackError extends NautilusError {}

/** A vault already exists where one was being created. */
export class VaultExistsError extends NautilusError {}
