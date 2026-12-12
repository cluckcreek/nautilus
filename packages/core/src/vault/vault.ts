import {
  AuthError,
  ConflictError,
  FormatError,
  RollbackError,
  SlotReplacedError,
  UnsupportedError,
  VaultExistsError,
} from "../errors.js";
import { blake2b256 } from "../crypto/hash.js";
import { deriveSubkeys, disposeSubkeys, recoveryKek, type Subkeys } from "../crypto/hkdf.js";
import {
  ARGON2_DEFAULTS,
  argon2id,
  checkArgon2Params,
  checkDeviceMemory,
  type Argon2Params,
} from "../crypto/kdf.js";
import { recoveryKeyToWords, wordsToRecoveryKey } from "../crypto/recovery.js";
import { randomBytes, SecretKey, wipe } from "../crypto/secret.js";
import { fromB64u, toB64u, toHex } from "../format/encoding.js";
import { EnvelopeType, openEnvelope, sealEnvelope } from "../format/envelope.js";
import { keySlotBindingName, VAULT_JSON_KEY } from "../format/names.js";
import {
  emptyVaultBody,
  encodeVaultBody,
  parseVaultBody,
  type SlotRecord,
  type VaultBody,
} from "../format/vault-body.js";
import {
  MAX_VAULT_JSON,
  parsePassphraseKdf,
  SUPPORTED_FEATURES,
  VaultDocument,
  type KeySlotJson,
} from "../format/vault-document.js";
import type { ObjectStore } from "../store/object-store.js";

const JSON_TYPE = { contentType: "application/json" };
const BODY_NAME = "vault.json";
/** How often an update re-reads and retries after losing a conditional write. */
const MAX_UPDATE_ATTEMPTS = 5;

/** Reads vault.json, refusing an oversized one before downloading it (spec §7). */
const readVaultJson = (store: ObjectStore) =>
  store.get(VAULT_JSON_KEY, { maxBytes: MAX_VAULT_JSON });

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
): Promise<KeySlotJson> {
  const id = toB64u(randomBytes(8));
  const salt = randomBytes(16);
  const kek = await argon2id(passphrase, salt, kdf);
  try {
    return {
      id,
      type: "passphrase",
      kdf: {
        alg: "argon2id13",
        opslimit: kdf.opslimit,
        memlimit: kdf.memlimit,
        salt: toB64u(salt),
      },
      wrappedKey: toB64u(wrap(vk, kek, vaultId, "passphrase", id)),
    };
  } finally {
    kek.dispose();
  }
}

function wrap(
  vk: SecretKey,
  kek: SecretKey,
  vaultId: Buffer,
  slotType: string,
  slotId: string,
): Buffer {
  return sealEnvelope({
    type: EnvelopeType.KeySlot,
    key: kek,
    vaultId,
    name: keySlotBindingName(slotType, slotId),
    payload: vk.bytes,
    compress: false,
  });
}

/** `doc` with `body` sealed into it. The body must already describe `doc` (spec §7.3). */
function withSealedBody(keys: Subkeys, doc: VaultDocument, body: VaultBody): VaultDocument {
  checkBodyMatches(doc, body);
  return doc.withBody(
    toB64u(
      sealEnvelope({
        type: EnvelopeType.VaultBody,
        key: keys.meta,
        vaultId: doc.vaultId,
        name: BODY_NAME,
        payload: encodeVaultBody(body),
      }),
    ),
  );
}

function openBody(keys: Subkeys, doc: VaultDocument): VaultBody {
  const body = parseVaultBody(
    openEnvelope(doc.body, {
      expectedType: EnvelopeType.VaultBody,
      key: keys.meta,
      vaultId: doc.vaultId,
      name: BODY_NAME,
    }),
  );
  checkBodyMatches(doc, body);
  return body;
}

/**
 * The plaintext `requires` and slot list must be the ones the body authenticates (spec §7.3).
 * Otherwise someone without the vault key edited them, or spliced in another document's body.
 */
function checkBodyMatches(doc: VaultDocument, body: VaultBody): void {
  const unknown = body.requires.filter((r) => !SUPPORTED_FEATURES.includes(r));
  if (unknown.length)
    throw new UnsupportedError(`vault requires unsupported features: ${unknown.join(", ")}`);
  const same = <A, B>(a: readonly A[], b: readonly B[], eq: (x: A, y: B) => boolean) =>
    a.length === b.length && a.every((x, i) => eq(x, b[i]!));
  if (!same(doc.requires, body.requires, (x, y) => x === y))
    throw new AuthError("vault.json's required features were changed outside Nautilus");
  if (!same(doc.keySlots, body.slots, (x, y) => x.id === y.id && x.type === y.type))
    throw new AuthError("vault.json's key slots were changed outside Nautilus");
}

/**
 * What a device remembers about the newest vault.json it has seen, to notice an older one being
 * put back (spec §7.5). Not secret, but keep it where a bucket writer can't reach it.
 */
export interface VaultAnchor {
  /** Hex. */
  vaultId: string;
  rev: number;
  /** Hex BLAKE2b-256 of the body envelope: tells apart two documents with the same `rev`. */
  bodyHash: string;
}

const anchorOf = (doc: VaultDocument, body: VaultBody): VaultAnchor => ({
  vaultId: toHex(doc.vaultId),
  rev: body.rev,
  bodyHash: toHex(blake2b256(doc.body)),
});

function checkSameVault(seen: VaultAnchor, doc: VaultDocument): void {
  if (toHex(doc.vaultId) !== seen.vaultId)
    throw new RollbackError("vault.json now belongs to a different vault");
}

/** Throws RollbackError unless `doc` is the document `seen` describes or a later one (spec §7.5). */
function checkNotRolledBack(seen: VaultAnchor, doc: VaultDocument, body: VaultBody): void {
  checkSameVault(seen, doc);
  const now = anchorOf(doc, body);
  if (now.rev < seen.rev)
    throw new RollbackError(
      `vault.json is an old copy: revision ${now.rev}, but this device has seen ${seen.rev}`,
    );
  if (now.rev === seen.rev && now.bodyHash !== seen.bodyHash)
    throw new RollbackError(
      `vault.json has a different revision ${now.rev} than the one this device has seen`,
    );
}

function recoverySlot(vk: SecretKey, vaultId: Buffer, recovery: SecretKey) {
  const rkek = recoveryKek(recovery);
  try {
    const id = toB64u(randomBytes(8));
    const slot: KeySlotJson = {
      id,
      type: "recovery",
      wrappedKey: toB64u(wrap(vk, rkek, vaultId, "recovery", id)),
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
            name: keySlotBindingName(slot.type, slot.id),
          }).fill(0);
          return slot.id;
        } catch (e) {
          // A malformed slot is skipped like one that doesn't unwrap (spec §7.2).
          if (!(e instanceof AuthError || e instanceof FormatError)) throw e;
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
      return k.equals(this.#key);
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
  const created = now();
  const vaultId = randomBytes(16);
  const vk = SecretKey.random(32);
  const recovery = SecretKey.random(32);
  const keys = deriveSubkeys(vk);
  try {
    const pass = await passphraseSlot(vk, vaultId, o.passphrase, o.kdf ?? ARGON2_DEFAULTS);
    const recSlot = recoverySlot(vk, vaultId, recovery);
    const recoveryWords = recoveryKeyToWords(recovery);
    const keySlots = [pass, recSlot];
    const body = emptyVaultBody(
      keySlots.map(({ id, type }) => ({ id, type, created: created.getTime() })),
    );
    const doc = withSealedBody(
      keys,
      VaultDocument.create({ vaultId, created: rfc3339(created), keySlots, body: "" }),
      body,
    );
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
      vault: new UnlockedVault(o.store, doc, etag, vk, keys, body),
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
  const latest = await readVaultJson(store);
  return latest.body.equals(bytes) ? latest.etag : undefined;
}

export interface OpenVaultOptions {
  /**
   * The anchor this device saved when it last had this vault open (`UnlockedVault.anchor`).
   * With it, an older vault.json or another vault's is refused with RollbackError (spec §7.5).
   */
  anchor?: VaultAnchor | undefined;
}

/** Reads vault.json. Nothing is decrypted until one of the unlock methods is called. */
export async function openVault(
  store: ObjectStore,
  opts: OpenVaultOptions = {},
): Promise<LockedVault> {
  const { body, etag } = await readVaultJson(store);
  const doc = VaultDocument.parse(body);
  if (opts.anchor) checkSameVault(opts.anchor, doc);
  return new LockedVault(store, doc, etag, opts.anchor);
}

export class LockedVault {
  constructor(
    readonly store: ObjectStore,
    readonly document: VaultDocument,
    readonly etag: string,
    readonly anchor?: VaultAnchor,
  ) {}

  get vaultId(): Buffer {
    return this.document.vaultId;
  }

  /** Throws AuthError for a wrong passphrase. */
  async unlockWithPassphrase(passphrase: string): Promise<UnlockedVault> {
    return this.#unlock("passphrase", async (slot) => {
      const { params, salt } = parsePassphraseKdf(slot);
      checkArgon2Params(params);
      checkDeviceMemory(params);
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
            name: keySlotBindingName(slot.type, slot.id),
          });
        } finally {
          kek.dispose();
        }
        if (vkBytes.length !== 32) {
          wipe(vkBytes);
          throw new FormatError("wrapped vault key must be 32 bytes");
        }
      } catch (e) {
        errors.push(e);
        continue;
      }
      const vk = SecretKey.take(vkBytes);
      const keys = deriveSubkeys(vk);
      try {
        const body = openBody(keys, this.document);
        if (this.anchor) checkNotRolledBack(this.anchor, this.document, body);
        return new UnlockedVault(this.store, this.document, this.etag, vk, keys, body);
      } catch (e) {
        disposeSubkeys(keys);
        vk.dispose();
        throw e;
      }
    }
    throw errors.find((e) => e instanceof AuthError) ?? errors[0];
  }
}

/** What an update does to vault.json. Core itself maintains the body's rev, requires and slots. */
interface Change {
  doc: VaultDocument;
  body: VaultBody;
  /** The body's record of a slot that `doc` adds. */
  added?: SlotRecord;
}

export class UnlockedVault {
  #vk: SecretKey | null;
  #keys: Subkeys | null;
  #doc: VaultDocument;
  #etag: string;
  #body: VaultBody;
  /** Slots this session tried to write. A failed write may have landed, so they are not a surprise. */
  readonly #ownSlots = new Set<string>();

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
  /** Save this after every unlock and update, and pass it to openVault next time (spec §7.5). */
  get anchor(): VaultAnchor {
    return anchorOf(this.#doc, this.#body);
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
   * SlotReplacedError if another device has replaced the recovery key since.
   */
  async confirmRecovery(typed: string): Promise<void> {
    const id = recoverySlotFor(this.#doc, typed);
    await this.#update((doc, body) => {
      if (!doc.slotsOfType("recovery").some((s) => s.id === id))
        throw new SlotReplacedError("the recovery key was changed on another device");
      return { doc, body: { ...body, recoveryConfirmed: id } };
    });
  }

  /**
   * Starts replacing the recovery key (spec §7.2). Nothing is written until the returned key's
   * `confirm` is called with the words typed back correctly; then the new slot replaces the
   * old one, marked confirmed, in one write, and the old words stop opening this vault.json.
   *
   * `confirm` throws SlotReplacedError if another device replaced the recovery key after this
   * call: that device's user has confirmed words that must keep working (spec §7.4).
   */
  newRecoveryKey(opts: { now?: () => Date } = {}): PendingRecoveryKey {
    const created = (opts.now ?? (() => new Date()))().getTime();
    const replacing = this.#slotIds("recovery");
    // Built once, so a retry, here or by the caller, recognises its own earlier write.
    let slot: KeySlotJson | undefined;
    const pending: PendingRecoveryKey = new PendingRecoveryKey(
      SecretKey.random(32),
      async (typed) => {
        if (!pending.matches(typed)) throw new AuthError("the words typed don't match");
        slot ??= recoverySlot(this.#vaultKey(), this.vaultId, pending.key);
        await this.#replaceSlot(slot, created, replacing);
        pending.discard();
      },
    );
    return pending;
  }

  #slotIds(type: string): string[] {
    return this.#doc.slotsOfType(type).map((s) => s.id);
  }

  /**
   * Puts `slot` in place of the slots of its type, as a compare-and-swap: only while the document
   * still holds the ones the caller meant to replace (spec §7.4). A new recovery slot is marked
   * confirmed in the same write.
   */
  async #replaceSlot(slot: KeySlotJson, created: number, replacing: string[]): Promise<void> {
    const { id, type } = slot;
    this.#ownSlots.add(id);
    await this.#update((doc, body) => {
      const held = doc.slotsOfType(type).map((s) => s.id);
      if (held.includes(id)) return null; // an earlier attempt landed and its response was lost
      const expected = held.every((h) => replacing.includes(h) || this.#ownSlots.has(h));
      if (!expected || (held.length === 0 && replacing.length > 0))
        throw new SlotReplacedError(
          `the ${type === "recovery" ? "recovery key" : type} was changed on another device`,
        );
      return {
        doc: doc.withSlotsReplaced(type, slot),
        body: type === "recovery" ? { ...body, recoveryConfirmed: id } : body,
        added: { id, type, created },
      };
    });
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
   * old copy of vault.json can still use the old passphrase (spec §2). SlotReplacedError if
   * another device changed the passphrase since this one last read vault.json; by then this
   * vault holds the newer document, so the caller can ask the user and try again.
   */
  async changePassphrase(
    newPassphrase: string,
    opts: { kdf?: Argon2Params; now?: () => Date } = {},
  ): Promise<void> {
    const created = (opts.now ?? (() => new Date()))().getTime();
    const replacing = this.#slotIds("passphrase");
    const slot = await passphraseSlot(
      this.#vaultKey(),
      this.vaultId,
      newPassphrase,
      opts.kdf ?? ARGON2_DEFAULTS,
    );
    await this.#replaceSlot(slot, created, replacing);
  }

  /**
   * Applies `mutate` to the vault body and writes it back. If another device wrote first,
   * `mutate` runs again on the newer body, so it must be idempotent: written as "make it so"
   * (add the device unless present) rather than "do it again" (append), since in rare cases
   * (our write lands, its response is lost, and another device writes before we re-read) the
   * newer body already contains our change. Changes to `rev`, `requires` and `slots` are ignored:
   * core maintains them.
   */
  async updateBody(mutate: (body: VaultBody) => VaultBody | void): Promise<void> {
    await this.#update((doc, body) => ({ doc, body: mutate(body) ?? body }));
  }

  /** Runs one read-change-write cycle (spec §7.4). `apply` returns null if there is nothing to do. */
  async #update(apply: (doc: VaultDocument, body: VaultBody) => Change | null): Promise<void> {
    for (let attempt = 1; ; attempt++) {
      const keys = this.keys; // throws if locked, including while a write was in flight
      const body = this.#body;
      const change = apply(this.#doc, structuredClone(body));
      if (!change) return;
      const requires = [...change.doc.requires];
      const slots = change.doc.keySlots.map(({ id }) => {
        const known = [...body.slots, ...(change.added ? [change.added] : [])];
        return known.find((s) => s.id === id)!;
      });
      const nextBody: VaultBody = { ...change.body, rev: body.rev + 1, requires, slots };
      const next = withSealedBody(keys, change.doc, nextBody);
      const bytes = next.serialize();
      const commit = (etag: string) => {
        this.#doc = next;
        this.#etag = etag;
        this.#body = parseVaultBody(encodeVaultBody(nextBody)); // a copy the caller can't reach
      };
      try {
        const r = await this.store.putIfMatch(VAULT_JSON_KEY, bytes, this.#etag, JSON_TYPE);
        return commit(r.etag);
      } catch (e) {
        if (!(e instanceof ConflictError)) throw e;
        if (attempt >= MAX_UPDATE_ATTEMPTS) {
          const mine = await ownWrite(this.store, bytes);
          if (mine === undefined) throw e;
          return commit(mine);
        }
      }
      const latest = await readVaultJson(this.store);
      if (latest.body.equals(bytes)) return commit(latest.etag); // ours landed; response lost
      const doc = VaultDocument.parse(latest.body);
      checkSameVault(this.anchor, doc);
      // Opening the body also proves the document is for our vault key, before we write into it.
      const latestBody = openBody(this.keys, doc);
      checkNotRolledBack(this.anchor, doc, latestBody);
      this.#doc = doc;
      this.#etag = latest.etag;
      this.#body = latestBody;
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
