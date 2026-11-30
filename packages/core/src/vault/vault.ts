import { AuthError, ConflictError, FormatError, VaultExistsError } from "../errors.js";
import { deriveSubkeys, disposeSubkeys, recoveryKek, type Subkeys } from "../crypto/hkdf.js";
import { ARGON2_DEFAULTS, argon2id, type Argon2Params } from "../crypto/kdf.js";
import { recoveryKeyToWords, wordsToRecoveryKey } from "../crypto/recovery.js";
import { randomBytes, SecretKey } from "../crypto/secret.js";
import { fromB64u, toB64u } from "../format/encoding.js";
import { EnvelopeType, openEnvelope, sealEnvelope } from "../format/envelope.js";
import { keySlotBindingName, VAULT_JSON_KEY } from "../format/names.js";
import {
  emptyVaultBody,
  encodeVaultBody,
  parseVaultBody,
  type VaultBody,
} from "../format/vault-body.js";
import { parsePassphraseKdf, VaultDocument, type KeySlotJson } from "../format/vault-document.js";
import type { ObjectStore } from "../store/object-store.js";

const JSON_TYPE = { contentType: "application/json" };
const BODY_NAME = "vault.json";
/** How often an update re-reads and retries after losing a conditional write. */
const MAX_UPDATE_ATTEMPTS = 5;

const rfc3339 = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");

export interface CreateVaultOptions {
  store: ObjectStore;
  passphrase: string;
  /** Argon2id parameters. Pass `calibrateArgon2()` output; defaults to the spec's writer defaults. */
  kdf?: Argon2Params;
  /** Clock, for tests. */
  now?: () => Date;
}

export interface CreatedVault {
  vault: UnlockedVault;
  /**
   * The 24 recovery words. Show them once and have the user confirm them before backups
   * start. They are not stored anywhere.
   */
  recoveryWords: string;
}

async function passphraseSlot(
  vk: SecretKey,
  vaultId: Buffer,
  passphrase: string,
  kdf: Argon2Params,
  created: string,
): Promise<KeySlotJson> {
  const id = toB64u(randomBytes(8));
  const salt = randomBytes(16);
  const kek = await argon2id(passphrase, salt, kdf);
  try {
    return {
      id,
      type: "passphrase",
      created,
      kdf: {
        alg: "argon2id13",
        opslimit: kdf.opslimit,
        memlimit: kdf.memlimit,
        salt: toB64u(salt),
      },
      wrappedKey: toB64u(wrap(vk, kek, vaultId, id)),
    };
  } finally {
    kek.dispose();
  }
}

function wrap(vk: SecretKey, kek: SecretKey, vaultId: Buffer, slotId: string): Buffer {
  return sealEnvelope({
    type: EnvelopeType.KeySlot,
    key: kek,
    vaultId,
    name: keySlotBindingName(slotId),
    payload: vk.bytes,
    compress: false,
  });
}

function sealBody(keys: Subkeys, vaultId: Buffer, body: VaultBody): string {
  return toB64u(
    sealEnvelope({
      type: EnvelopeType.VaultBody,
      key: keys.meta,
      vaultId,
      name: BODY_NAME,
      payload: encodeVaultBody(body),
    }),
  );
}

function openBody(keys: Subkeys, doc: VaultDocument): VaultBody {
  return parseVaultBody(
    openEnvelope(doc.body, {
      expectedType: EnvelopeType.VaultBody,
      key: keys.meta,
      vaultId: doc.vaultId,
      name: BODY_NAME,
    }),
  );
}

function recoverySlot(vk: SecretKey, vaultId: Buffer, recovery: SecretKey, created: string) {
  const rkek = recoveryKek(recovery);
  try {
    const id = toB64u(randomBytes(8));
    const slot: KeySlotJson = {
      id,
      type: "recovery",
      created,
      wrappedKey: toB64u(wrap(vk, rkek, vaultId, id)),
    };
    return slot;
  } finally {
    rkek.dispose();
  }
}

/** The id of the recovery slot in `doc` that `words` unwrap. AuthError if none does. */
function recoverySlotFor(doc: VaultDocument, words: string): string {
  const recovery = wordsToRecoveryKey(words);
  try {
    const kek = recoveryKek(recovery);
    try {
      for (const slot of doc.slotsOfType("recovery")) {
        try {
          openEnvelope(fromB64u(slot.wrappedKey), {
            expectedType: EnvelopeType.KeySlot,
            key: kek,
            vaultId: doc.vaultId,
            name: keySlotBindingName(slot.id),
          }).fill(0);
          return slot.id;
        } catch (e) {
          if (!(e instanceof AuthError)) throw e;
        }
      }
    } finally {
      kek.dispose();
    }
  } finally {
    recovery.dispose();
  }
  throw new AuthError("those words are not this vault's recovery key");
}

/** True if the body names one of the document's recovery slots as confirmed (spec §7.3). */
function isRecoveryConfirmed(doc: VaultDocument, body: VaultBody): boolean {
  return doc.slotsOfType("recovery").some((s) => s.id === body.recoveryConfirmed);
}

/**
 * A new recovery key, not yet in the vault (spec §7.2). Show `words`, have the user type them
 * back, and pass what they typed to `confirm`, which writes the new slot. `discard` if the user
 * gives up; the old recovery key stays in place.
 */
export class PendingRecoveryKey {
  #key: SecretKey | null;
  readonly words: string;

  /** @internal Use UnlockedVault.newRecoveryKey. */
  constructor(
    key: SecretKey,
    readonly confirm: (typed: string) => Promise<void>,
  ) {
    this.#key = key;
    this.words = recoveryKeyToWords(key);
  }

  /** @internal */
  matches(typed: string): boolean {
    if (!this.#key) throw new AuthError("this recovery key was discarded");
    const k = wordsToRecoveryKey(typed);
    try {
      return k.bytes.equals(this.#key.bytes);
    } finally {
      k.dispose();
    }
  }

  /** @internal */
  get key(): SecretKey {
    if (!this.#key) throw new AuthError("this recovery key was discarded");
    return this.#key;
  }

  discard(): void {
    this.#key?.dispose();
    this.#key = null;
  }
}

/** Creates a new vault: random VK, a passphrase slot, a recovery slot and an empty body (spec §7). */
export async function createVault(o: CreateVaultOptions): Promise<CreatedVault> {
  const now = o.now ?? (() => new Date());
  const created = rfc3339(now());
  const vaultId = randomBytes(16);
  const vk = SecretKey.random(32);
  const recovery = SecretKey.random(32);
  const keys = deriveSubkeys(vk);
  try {
    const pass = await passphraseSlot(vk, vaultId, o.passphrase, o.kdf ?? ARGON2_DEFAULTS, created);
    const recSlot = recoverySlot(vk, vaultId, recovery, created);
    const recoveryWords = recoveryKeyToWords(recovery);
    const doc = VaultDocument.create({
      vaultId,
      created,
      keySlots: [pass, recSlot],
      body: sealBody(keys, vaultId, emptyVaultBody()),
    });
    const bytes = doc.serialize();
    let etag: string;
    try {
      ({ etag } = await o.store.putIfAbsent(VAULT_JSON_KEY, bytes, JSON_TYPE));
    } catch (e) {
      if (!(e instanceof ConflictError)) throw e;
      // A lost response looks like a conflict when the SDK retries: was the vault ours?
      const mine = await ownWrite(o.store, bytes);
      if (mine === undefined)
        throw new VaultExistsError("a vault already exists in this bucket", { cause: e });
      etag = mine;
    }
    return {
      vault: new UnlockedVault(o.store, doc, etag, vk, keys, emptyVaultBody()),
      recoveryWords,
    };
  } catch (e) {
    disposeSubkeys(keys);
    vk.dispose();
    throw e;
  } finally {
    recovery.dispose();
  }
}

/**
 * After a conditional write of vault.json reports a conflict: the current ETag if vault.json
 * holds exactly `bytes`, i.e. our write landed and only its response was lost (an SDK retry
 * then fails its own condition). Every write we make contains fresh random bytes (a vault ID,
 * salt or nonce), so no other writer produces the same document. Undefined otherwise.
 */
async function ownWrite(store: ObjectStore, bytes: Buffer): Promise<string | undefined> {
  const latest = await store.get(VAULT_JSON_KEY);
  return latest.body.equals(bytes) ? latest.etag : undefined;
}

/** Reads vault.json. Nothing is decrypted until one of the unlock methods is called. */
export async function openVault(store: ObjectStore): Promise<LockedVault> {
  const { body, etag } = await store.get(VAULT_JSON_KEY);
  return new LockedVault(store, VaultDocument.parse(body), etag);
}

export class LockedVault {
  constructor(
    readonly store: ObjectStore,
    readonly document: VaultDocument,
    readonly etag: string,
  ) {}

  get vaultId(): Buffer {
    return this.document.vaultId;
  }

  /** Throws AuthError for a wrong passphrase. */
  async unlockWithPassphrase(passphrase: string): Promise<UnlockedVault> {
    return this.#unlock("passphrase", async (slot) => {
      const { params, salt } = parsePassphraseKdf(slot);
      return argon2id(passphrase, salt, params);
    });
  }

  /** Throws FormatError for words that aren't a valid recovery key, AuthError if they don't match. */
  async unlockWithRecoveryWords(words: string): Promise<UnlockedVault> {
    const recovery = wordsToRecoveryKey(words);
    try {
      return await this.#unlock("recovery", async () => recoveryKek(recovery));
    } finally {
      recovery.dispose();
    }
  }

  async #unlock(
    type: string,
    kekFor: (slot: KeySlotJson) => Promise<SecretKey>,
  ): Promise<UnlockedVault> {
    const slots = this.document.slotsOfType(type);
    if (slots.length === 0) throw new AuthError(`this vault has no ${type} slot`);
    const errors: unknown[] = [];
    for (const slot of slots) {
      let vkBytes: Buffer;
      try {
        const kek = await kekFor(slot);
        try {
          vkBytes = openEnvelope(fromB64u(slot.wrappedKey), {
            expectedType: EnvelopeType.KeySlot,
            key: kek,
            vaultId: this.vaultId,
            name: keySlotBindingName(slot.id),
          });
        } finally {
          kek.dispose();
        }
      } catch (e) {
        errors.push(e);
        continue;
      }
      if (vkBytes.length !== 32) throw new FormatError("wrapped vault key must be 32 bytes");
      const vk = SecretKey.take(vkBytes);
      const keys = deriveSubkeys(vk);
      try {
        return new UnlockedVault(
          this.store,
          this.document,
          this.etag,
          vk,
          keys,
          openBody(keys, this.document),
        );
      } catch (e) {
        disposeSubkeys(keys);
        vk.dispose();
        throw e;
      }
    }
    throw errors.find((e) => e instanceof AuthError) ?? errors[0];
  }
}

export class UnlockedVault {
  #vk: SecretKey | null;
  #keys: Subkeys | null;
  #doc: VaultDocument;
  #etag: string;
  #body: VaultBody;

  /** @internal Use createVault or LockedVault.unlock*. */
  constructor(
    readonly store: ObjectStore,
    doc: VaultDocument,
    etag: string,
    vk: SecretKey,
    keys: Subkeys,
    body: VaultBody,
  ) {
    this.#doc = doc;
    this.#etag = etag;
    this.#vk = vk;
    this.#keys = keys;
    this.#body = body;
  }

  get vaultId(): Buffer {
    return this.#doc.vaultId;
  }
  get document(): VaultDocument {
    return this.#doc;
  }
  get etag(): string {
    return this.#etag;
  }
  get body(): VaultBody {
    return structuredClone(this.#body);
  }
  get locked(): boolean {
    return this.#keys === null;
  }

  /**
   * True once the user has confirmed the current recovery key (spec §7.3). Until then the app
   * offers to confirm or replace it, and doesn't start backups.
   */
  get recoveryConfirmed(): boolean {
    return isRecoveryConfirmed(this.#doc, this.#body);
  }

  /**
   * Records that the user re-typed the recovery words: `typed` must unwrap one of the vault's
   * recovery slots (AuthError otherwise, FormatError if it isn't a valid set of words).
   */
  async confirmRecovery(typed: string): Promise<void> {
    const id = recoverySlotFor(this.#doc, typed);
    await this.#update((doc) => {
      if (!doc.slotsOfType("recovery").some((s) => s.id === id))
        throw new AuthError("the recovery key was replaced on another device");
      const body = openBody(this.keys, doc);
      body.recoveryConfirmed = id;
      return doc.withBody(sealBody(this.keys, doc.vaultId, body));
    });
  }

  /**
   * Starts replacing the recovery key (spec §7.2). Nothing is written until the returned key's
   * `confirm` is called with the words typed back correctly; then the new slot replaces the
   * old one, marked confirmed, in one write, and the old words stop opening this vault.json.
   */
  newRecoveryKey(opts: { now?: () => Date } = {}): PendingRecoveryKey {
    const created = rfc3339((opts.now ?? (() => new Date()))());
    const pending: PendingRecoveryKey = new PendingRecoveryKey(
      SecretKey.random(32),
      async (typed) => {
        if (!pending.matches(typed)) throw new AuthError("the words typed don't match");
        // Built once, so a retried write re-applies exactly the same slot (spec §7.4).
        const slot = recoverySlot(this.#vaultKey(), this.vaultId, pending.key, created);
        await this.#update((doc) => {
          const body = openBody(this.keys, doc);
          body.recoveryConfirmed = slot.id;
          return doc
            .withSlotsReplaced("recovery", slot)
            .withBody(sealBody(this.keys, doc.vaultId, body));
        });
        pending.discard();
      },
    );
    return pending;
  }

  /** The subkeys (spec §5.2). Throws once the vault is locked. */
  get keys(): Subkeys {
    if (!this.#keys) throw new AuthError("vault is locked");
    return this.#keys;
  }

  #vaultKey(): SecretKey {
    if (!this.#vk) throw new AuthError("vault is locked");
    return this.#vk;
  }

  /**
   * Replaces the passphrase slot (spec §7.2). The VK doesn't change, so anyone holding an
   * old copy of vault.json can still use the old passphrase (spec §2).
   */
  async changePassphrase(
    newPassphrase: string,
    opts: { kdf?: Argon2Params; now?: () => Date } = {},
  ): Promise<void> {
    const created = rfc3339((opts.now ?? (() => new Date()))());
    const slot = await passphraseSlot(
      this.#vaultKey(),
      this.vaultId,
      newPassphrase,
      opts.kdf ?? ARGON2_DEFAULTS,
      created,
    );
    await this.#update((doc) => doc.withSlotsReplaced("passphrase", slot));
  }

  /**
   * Applies `mutate` to the vault body and writes it back. If another device wrote first,
   * `mutate` runs again on the newer body, so it must be idempotent: written as "make it so"
   * (add the device unless present) rather than "do it again" (append), since in rare cases
   * (our write lands, its response is lost, and another device writes before we re-read) the
   * newer body already contains our change.
   */
  async updateBody(mutate: (body: VaultBody) => VaultBody | void): Promise<void> {
    await this.#update((doc) => {
      const body = openBody(this.keys, doc);
      const next = mutate(body) ?? body;
      return doc.withBody(sealBody(this.keys, doc.vaultId, next));
    });
  }

  async #update(apply: (current: VaultDocument) => VaultDocument): Promise<void> {
    let current = this.#doc;
    let etag = this.#etag;
    for (let attempt = 1; ; attempt++) {
      // Never write our key material into a document for some other vault key.
      openBody(this.keys, current);
      const next = apply(current);
      const bytes = next.serialize();
      const commit = (newEtag: string) => {
        this.#doc = next;
        this.#etag = newEtag;
        this.#body = openBody(this.keys, next);
      };
      try {
        commit((await this.store.putIfMatch(VAULT_JSON_KEY, bytes, etag, JSON_TYPE)).etag);
        return;
      } catch (e) {
        if (!(e instanceof ConflictError)) throw e;
        if (attempt >= MAX_UPDATE_ATTEMPTS) {
          const mine = await ownWrite(this.store, bytes);
          if (mine === undefined) throw e;
          return commit(mine);
        }
      }
      const latest = await this.store.get(VAULT_JSON_KEY);
      if (latest.body.equals(bytes)) return commit(latest.etag); // ours landed; response lost
      current = VaultDocument.parse(latest.body);
      etag = latest.etag;
      if (!current.vaultId.equals(this.vaultId))
        throw new AuthError("vault.json now belongs to a different vault");
    }
  }

  /** Zeroes the VK and subkeys. The object is unusable afterwards. */
  lock(): void {
    if (this.#keys) disposeSubkeys(this.#keys);
    this.#vk?.dispose();
    this.#keys = null;
    this.#vk = null;
  }
}
