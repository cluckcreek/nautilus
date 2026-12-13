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

/**
 * A saved vault key ("Back up without asking") that isn't this vault's: the body doesn't open
 * with it. Unlike other AuthErrors, it says nothing about vault.json, only about the key.
 */
export class VaultKeyError extends AuthError {}

/** A version, type, algorithm or required feature this implementation doesn't support. */
export class UnsupportedError extends NautilusError {}

/** An object store key that doesn't exist. */
export class NotFoundError extends NautilusError {}

/** A conditional write lost: the object exists (create) or changed since it was read (update). */
export class ConflictError extends NautilusError {}

/**
 * Storage refused a request outright (no permission, no such bucket), so nothing was written.
 * Other storage errors leave that open: a request whose response was lost may have been applied.
 */
export class RequestRefusedError extends NautilusError {}

/**
 * Storage couldn't be reached, or asked to be tried again: the network is down, the request timed
 * out, it was throttled (408, 429) or the server failed (5xx). The same request may well succeed
 * later. Like any failed write, it may also have been applied.
 */
export class TransientError extends NautilusError {}

/**
 * An update of vault.json failed in a way that doesn't show whether it was applied (spec §7.4).
 * Never tell the user it failed: after replacing a passphrase or recovery key, they must keep both
 * the old and the new one until this is known.
 */
export class OutcomeUnknownError extends NautilusError {}

/** The key slot being replaced was itself replaced on another device (spec §7.2). Nothing was written. */
export class SlotReplacedError extends ConflictError {}

/**
 * The key slot was changed outside Nautilus (spec §7.3), so the secret that opens it can't be
 * confirmed. Offer to replace it.
 */
export class SlotDamagedError extends NautilusError {}

/** Identifies one version of vault.json: what the user accepts when they accept a change. */
export interface DocumentId {
  /** Hex. */
  vaultId: string;
  /** Hex BLAKE2b-256 of the body envelope. */
  bodyHash: string;
}

/**
 * vault.json is older than the one this device last saw, belongs to another vault, or wasn't built
 * on the one this device saw (spec §7.5): someone restored an old copy, or swapped in another vault.
 * Also thrown when so much has changed since that the device can't tell.
 */
export class RollbackError extends NautilusError {
  constructor(
    message: string,
    /** The refused document, to pass as `accept` to openVault if the user expected the change. */
    readonly refused: DocumentId,
  ) {
    super(message);
  }
}

/** A vault already exists where one was being created. */
export class VaultExistsError extends NautilusError {}
