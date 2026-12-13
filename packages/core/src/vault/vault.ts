import {
  AuthError,
  ConflictError,
  FormatError,
  NotFoundError,
  OutcomeUnknownError,
  RequestRefusedError,
  RollbackError,
  SlotDamagedError,
  SlotReplacedError,
  UnsupportedError,
  VaultExistsError,
  VaultKeyError,
  type DocumentId,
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
import { toB64u, toHex } from "../format/encoding.js";
import { EnvelopeType, openEnvelope, sealEnvelope } from "../format/envelope.js";
import { keySlotBindingName, VAULT_JSON_KEY } from "../format/names.js";
import {
  emptyVaultBody,
  encodeVaultBody,
  MAX_HISTORY,
  parseVaultBody,
  type SlotRecord,
  type VaultBody,
} from "../format/vault-body.js";
import {
  MAX_VAULT_JSON,
  parsePassphraseKdf,
  slotHash,
  SUPPORTED_FEATURES,
  VaultDocument,
  wrappedKeyOf,
  type KeySlotJson,
} from "../format/vault-document.js";
import type { ObjectStore } from "../store/object-store.js";

const JSON_TYPE = { contentType: "application/json" };
const BODY_NAME = "vault.json";
/** How often a write of vault.json is tried in all, after losing a race or an unclear failure. */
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
  const payload = encodeVaultBody(body);
  try {
    return doc.withBody(
      toB64u(
        sealEnvelope({
          type: EnvelopeType.VaultBody,
          key: keys.body,
          vaultId: doc.vaultId,
          name: BODY_NAME,
          payload,
        }),
      ),
    );
  } finally {
    wipe(payload);
  }
}

function openBody(keys: Subkeys, doc: VaultDocument, wrongKey?: () => Error): VaultBody {
  let payload: Buffer;
  try {
    payload = openEnvelope(doc.body, {
      expectedType: EnvelopeType.VaultBody,
      key: keys.body,
      vaultId: doc.vaultId,
      name: BODY_NAME,
    });
  } catch (e) {
    throw wrongKey && e instanceof AuthError ? wrongKey() : e;
  }
  try {
    const body = parseVaultBody(payload);
    checkBodyMatches(doc, body);
    return body;
  } finally {
    wipe(payload); // the body holds copies
  }
}

/** The body's record of a slot this device just made (spec §7.3). */
const slotRecord = (slot: KeySlotJson, created: number): SlotRecord => ({
  id: slot.id,
  type: slot.type,
  created,
  hash: slotHash(slot),
});

/** The slots that something other than Nautilus changed since they were written (spec §7.3). */
const damagedSlotsOf = (doc: VaultDocument, body: VaultBody): KeySlotJson[] =>
  doc.keySlots.filter((slot, i) => !slotHash(slot).equals(body.slots[i]!.hash));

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

const bodyHashOf = (doc: VaultDocument): Buffer => blake2b256(doc.body);

const documentId = (doc: VaultDocument): DocumentId => ({
  vaultId: toHex(doc.vaultId),
  bodyHash: toHex(bodyHashOf(doc)),
});

const anchorOf = (doc: VaultDocument, body: VaultBody): VaultAnchor => ({
  ...documentId(doc),
  rev: body.rev,
});

function checkSameVault(seen: VaultAnchor, doc: VaultDocument): void {
  if (toHex(doc.vaultId) !== seen.vaultId)
    throw new RollbackError("vault.json now belongs to a different vault", documentId(doc));
}

/**
 * True if the document `doc`, with this `body`, is revision `rev` with body hash `hash` or was built
 * on it. False if it wasn't, undefined if its history doesn't reach back that far (spec §7.5).
 */
function descendsFrom(
  doc: VaultDocument,
  body: VaultBody,
  rev: number,
  hash: string,
): boolean | undefined {
  const ahead = body.rev - rev;
  if (ahead < 0) return false;
  if (ahead === 0) return toHex(bodyHashOf(doc)) === hash;
  if (ahead > body.history.length) return undefined;
  return toHex(body.history[ahead - 1]!) === hash;
}

/** Throws RollbackError unless `doc` is the document `seen` describes or was built on it (spec §7.5). */
function checkNotRolledBack(seen: VaultAnchor, doc: VaultDocument, body: VaultBody): void {
  checkSameVault(seen, doc);
  const ok = descendsFrom(doc, body, seen.rev, seen.bodyHash);
  if (ok) return;
  throw new RollbackError(
    body.rev < seen.rev
      ? `vault.json is an old copy: revision ${body.rev}, but this device has seen ${seen.rev}`
      : ok === undefined
        ? `vault.json has changed too often (revision ${seen.rev} to ${body.rev}) to tell whether it was rolled back in between`
        : `vault.json was not built on the revision ${seen.rev} that this device has seen`,
    documentId(doc),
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

/** The id of the recovery slot in `doc` from which `words` unwrap `vk`. AuthError if none does. */
function recoverySlotFor(doc: VaultDocument, vk: SecretKey, words: string): string {
  const recovery = wordsToRecoveryKey(words);
  try {
    const kek = recoveryKek(recovery);
    try {
      for (const slot of doc.slotsOfType("recovery")) {
        try {
          const held = SecretKey.take(
            openEnvelope(wrappedKeyOf(slot), {
              expectedType: EnvelopeType.KeySlot,
              key: kek,
              vaultId: doc.vaultId,
              name: keySlotBindingName(slot.type, slot.id),
            }),
          );
          try {
            // A slot that opens but holds some other key is of no use to the user (spec §7.2).
            if (held.equals(vk)) return slot.id;
          } finally {
            held.dispose();
          }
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

/** True if the body names an undamaged recovery slot of the document as confirmed (spec §7.3). */
function isRecoveryConfirmed(doc: VaultDocument, body: VaultBody): boolean {
  const damaged = damagedSlotsOf(doc, body);
  return doc
    .slotsOfType("recovery")
    .some((s) => s.id === body.recoveryConfirmed && !damaged.includes(s));
}

/**
 * A new recovery key, not yet in the vault (spec §7.2). Show `words`, have the user type them
 * back, and pass what they typed to `confirm`, which writes the new slot. If the user gives up, call
 * `cancel`.
 *
 * If `confirm` throws OutcomeUnknownError, the new words may or may not have replaced the old ones.
 * Tell the user to keep both, and call `confirm` again or `cancel` to find out.
 */
export class PendingRecoveryKey {
  #key: SecretKey | null;
  readonly words: string;

  /** @internal Use UnlockedVault.newRecoveryKey. */
  constructor(
    key: SecretKey,
    readonly confirm: (typed: string) => Promise<void>,
    readonly settle: () => Promise<boolean>,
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

  /**
   * Gives up on the new key. If an earlier `confirm` ended without a clear outcome, this first finds
   * out, or makes sure, whether it took effect. `replaced` is true if it did: then the new words
   * are the vault's recovery key, and the old ones no longer work. Throws OutcomeUnknownError, and
   * keeps the new key, if it still can't tell.
   */
  async cancel(): Promise<{ replaced: boolean }> {
    const replaced = await this.settle();
    this.discard();
    return { replaced };
  }

  /** Wipes the new key without finding out anything: for when the vault locks. See `cancel`. */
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
    const body = emptyVaultBody(keySlots.map((s) => slotRecord(s, created.getTime())));
    const doc = withSealedBody(
      keys,
      VaultDocument.create({ vaultId, created: rfc3339(created), keySlots, body: "" }),
      body,
    );
    const etag = await putNewVault(o.store, doc);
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
 * Creates vault.json and returns its ETag. A failure doesn't prove that nothing was written: the
 * response may have been lost (spec §7.4). So look, and try again if nothing is there.
 */
async function putNewVault(store: ObjectStore, doc: VaultDocument): Promise<string> {
  const bytes = doc.serialize();
  for (let attempt = 1; ; attempt++) {
    let failure: unknown;
    try {
      return (await store.putIfAbsent(VAULT_JSON_KEY, bytes, JSON_TYPE)).etag;
    } catch (e) {
      if (e instanceof RequestRefusedError && attempt === 1) throw e;
      failure = e;
    }
    try {
      const latest = await readVaultJson(store);
      if (latest.body.equals(bytes)) return latest.etag;
      if (!VaultDocument.parse(latest.body).vaultId.equals(doc.vaultId)) break;
    } catch (e) {
      if (e instanceof UnsupportedError) break; // someone's vault, from a later version
      if (e instanceof NotFoundError && attempt < MAX_UPDATE_ATTEMPTS) continue;
      failure = e;
    }
    throw new OutcomeUnknownError("can't tell whether the vault was created", { cause: failure });
  }
  throw new VaultExistsError("a vault already exists in this bucket");
}

export interface OpenVaultOptions {
  /**
   * The anchor this device saved when it last had this vault open (`UnlockedVault.anchor`).
   * With it, an older vault.json or another vault's is refused with RollbackError (spec §7.5).
   */
  anchor?: VaultAnchor | undefined;
  /**
   * A document the user was asked about after a RollbackError and accepted (`RollbackError.refused`).
   * The anchor is not checked against that one document. It still is against any other.
   */
  accept?: DocumentId | undefined;
}

/** Reads vault.json. Nothing is decrypted until one of the unlock methods is called. */
export async function openVault(
  store: ObjectStore,
  opts: OpenVaultOptions = {},
): Promise<LockedVault> {
  const { body, etag } = await readVaultJson(store);
  const doc = VaultDocument.parse(body);
  const { accept } = opts;
  const id = documentId(doc);
  const accepted = accept?.vaultId === id.vaultId && accept.bodyHash === id.bodyHash;
  const anchor = accepted ? undefined : opts.anchor;
  if (anchor) checkSameVault(anchor, doc);
  return new LockedVault(store, doc, etag, anchor);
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

  /**
   * Opens the vault with its key itself, as kept on this device for "Back up without asking"
   * (`UnlockedVault.exportVaultKey`). Throws VaultKeyError (an AuthError) if it isn't this vault's
   * key, and the errors the other unlocks throw for vault.json itself (RollbackError and others). The caller keeps `key` and wipes it.
   */
  async unlockWithVaultKey(key: Uint8Array): Promise<UnlockedVault> {
    if (key.length !== 32) throw new VaultKeyError("a vault key is 32 bytes");
    const vk = SecretKey.from(key);
    const keys = deriveSubkeys(vk);
    try {
      // A body that doesn't open says the key is wrong (or the body was damaged, which the
      // passphrase couldn't open either).
      const body = openBody(keys, this.document, () => new VaultKeyError("not this vault's key"));
      if (this.anchor) checkNotRolledBack(this.anchor, this.document, body);
      return new UnlockedVault(this.store, this.document, this.etag, vk, keys, body);
    } catch (e) {
      disposeSubkeys(keys);
      vk.dispose();
      throw e;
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
        const wrapped = wrappedKeyOf(slot); // before the KDF, which may be the expensive part
        const kek = await kekFor(slot);
        try {
          vkBytes = openEnvelope(wrapped, {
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
  #body: VaultBody | null;
  #anchor: VaultAnchor;
  /** The last update queued. They run one at a time, so an older one can't finish last. */
  #updates: Promise<unknown> = Promise.resolve();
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
    this.#anchor = anchorOf(doc, body);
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
  /** A copy of the decrypted body. Throws once the vault is locked. */
  get body(): VaultBody {
    return structuredClone(this.#openBody());
  }
  #openBody(): VaultBody {
    if (!this.#body) throw new AuthError("vault is locked");
    return this.#body;
  }
  /**
   * Save this after every unlock and update, failed ones too, and pass it to openVault next time
   * (spec §7.5). Still available after `lock`.
   */
  get anchor(): VaultAnchor {
    return { ...this.#anchor };
  }
  get locked(): boolean {
    return this.#keys === null;
  }

  /**
   * True once the user has confirmed the current recovery key, and its slot is still as it was
   * written (spec §7.3). Until then the app offers to confirm or replace it, and doesn't start
   * backups.
   */
  get recoveryConfirmed(): boolean {
    return isRecoveryConfirmed(this.#doc, this.#openBody());
  }

  /**
   * The key slots that something other than Nautilus changed (spec §7.3). The passphrase or recovery
   * key they belong to may no longer open the vault: tell the user, and offer to replace it.
   */
  get damagedSlots(): { id: string; type: string }[] {
    return damagedSlotsOf(this.#doc, this.#openBody()).map(({ id, type }) => ({ id, type }));
  }

  /**
   * Records that the user re-typed the recovery words: `typed` must unwrap this vault's key from
   * one of its recovery slots (AuthError otherwise, FormatError if it isn't a valid set of words).
   * SlotReplacedError if another device has replaced the recovery key since. SlotDamagedError if
   * that slot was changed outside Nautilus: then offer a new recovery key (spec §7.2).
   */
  async confirmRecovery(typed: string): Promise<void> {
    const id = recoverySlotFor(this.#doc, this.#vaultKey(), typed);
    if (this.damagedSlots.some((s) => s.id === id))
      throw new SlotDamagedError("the recovery key's slot was changed outside Nautilus");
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
    /** True while a write of `slot` may have landed, or may still land. */
    let unsettled = false;
    const pending: PendingRecoveryKey = new PendingRecoveryKey(
      SecretKey.random(32),
      async (typed) => {
        if (!pending.matches(typed)) throw new AuthError("the words typed don't match");
        slot ??= recoverySlot(this.#vaultKey(), this.vaultId, pending.key);
        // Unsettled from before the request goes out: a cancel meanwhile must wait for the answer.
        const before = unsettled;
        unsettled = true;
        try {
          await this.#replaceSlot(slot, created, replacing);
        } catch (e) {
          if (e instanceof ConflictError) unsettled = false;
          else if (e instanceof RequestRefusedError) unsettled = before;
          throw e;
        }
        unsettled = false;
        pending.discard();
      },
      async () => {
        if (!unsettled) return false;
        let held = false;
        // Either finds the slot, or lands a write that the earlier one can't follow.
        await this.#update((doc, body) => {
          held = doc.slotsOfType("recovery").some((s) => s.id === slot!.id);
          return held ? null : { doc, body };
        });
        unsettled = false;
        return held;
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
   * confirmed in the same write. Any error but ConflictError and RequestRefusedError leaves it open
   * whether the slot was replaced.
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
        added: slotRecord(slot, created),
      };
    });
  }

  /** The subkeys (spec §5.2). Throws once the vault is locked. */
  get keys(): Subkeys {
    if (!this.#keys) throw new AuthError("vault is locked");
    return this.#keys;
  }

  /**
   * A copy of the vault key, for "Back up without asking" only: whoever holds it can read every
   * backup without the passphrase. The caller wipes it.
   */
  exportVaultKey(): Buffer {
    return Buffer.from(this.#vaultKey().bytes);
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
   * OutcomeUnknownError if it can't tell whether the change was saved: the user then needs to keep
   * both passphrases until one of them has opened the vault.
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
   * `mutate` runs again on the newer body. It should still be written as "make it so" (add the
   * device unless present) rather than "do it again" (append): core notices when its earlier write
   * had landed after all, but only for the last 64 revisions. Changes to `rev`, `history`, `requires`
   * and `slots` are ignored: core maintains them. OutcomeUnknownError if it can't tell whether the
   * change was saved.
   */
  async updateBody(mutate: (body: VaultBody) => VaultBody | void): Promise<void> {
    await this.#update((doc, body) => ({ doc, body: mutate(body) ?? body }));
  }

  /** Runs one read-change-write cycle (spec §7.4). `apply` returns null if there is nothing to do. */
  #update(apply: (doc: VaultDocument, body: VaultBody) => Change | null): Promise<void> {
    const run = this.#updates.then(() => this.#updateNow(apply));
    this.#updates = run.catch(() => {});
    return run;
  }

  async #updateNow(apply: (doc: VaultDocument, body: VaultBody) => Change | null): Promise<void> {
    /** What was last sent, for as long as it may still land: then only the same bytes are sent again. */
    let sent: { doc: VaultDocument; body: VaultBody; bytes: Buffer } | undefined;
    for (let attempt = 1; ; attempt++) {
      const resending = sent !== undefined;
      if (!sent) {
        const change = apply(this.#doc, structuredClone(this.#openBody()));
        if (!change) return;
        sent = this.#nextVersion(change);
      }
      let failure: unknown;
      try {
        const { etag } = await this.store.putIfMatch(
          VAULT_JSON_KEY,
          sent.bytes,
          this.#etag,
          JSON_TYPE,
        );
        return this.#adopt(sent.doc, etag, sent.body);
      } catch (e) {
        if (e instanceof RequestRefusedError && !resending) throw e;
        failure = e;
      }
      // It may have landed all the same: its response may be lost, and a retry by the store then
      // fails its own condition. Only vault.json can tell.
      const unknown = (cause: unknown) =>
        new OutcomeUnknownError("can't tell whether the change to vault.json was saved", { cause });
      if (!this.#keys) throw unknown(failure); // locked meanwhile, so the body can't be opened
      let latest: { doc: VaultDocument; body: VaultBody; etag: string };
      try {
        latest = await this.#readLatest();
      } catch (e) {
        // A document that fails a check is worth reporting as that. Failing to read one is not.
        if (
          e instanceof RollbackError ||
          e instanceof UnsupportedError ||
          e instanceof NotFoundError
        )
          throw e;
        if (e instanceof AuthError && !this.locked) throw e;
        throw unknown(e);
      }
      const unchanged = latest.etag === this.#etag;
      const landed = descendsFrom(
        latest.doc,
        latest.body,
        sent.body.rev,
        toHex(bodyHashOf(sent.doc)),
      );
      this.#adopt(latest.doc, latest.etag, latest.body);
      if (landed) return;
      if (attempt >= MAX_UPDATE_ATTEMPTS) throw unchanged ? unknown(failure) : failure;
      // Once the document has changed, what was sent can't land any more. Start over on the new one.
      if (!unchanged) sent = undefined;
    }
  }

  /** The current document after `change`, sealed, with everything core maintains brought up to date. */
  #nextVersion(change: Change): { doc: VaultDocument; body: VaultBody; bytes: Buffer } {
    const current = this.#openBody();
    const known = [...current.slots, ...(change.added ? [change.added] : [])];
    const body: VaultBody = {
      ...change.body,
      rev: current.rev + 1,
      history: [bodyHashOf(this.#doc), ...current.history].slice(0, MAX_HISTORY),
      requires: [...change.doc.requires],
      // Records of slots that stay are copied, never made anew from the slot (spec §7.3).
      slots: change.doc.keySlots.map(({ id }) => known.find((s) => s.id === id)!),
    };
    const encoded = encodeVaultBody(body);
    try {
      const doc = withSealedBody(this.keys, change.doc, body);
      // Decoded again, so the caller of updateBody holds no reference into it.
      return { doc, body: parseVaultBody(encoded), bytes: doc.serialize() };
    } finally {
      wipe(encoded);
    }
  }

  /**
   * Reads vault.json again if it changed since this session last read it, with every check an
   * unlock makes (spec §7.4, §7.5): RollbackError, AuthError and the rest if it no longer holds.
   * A HEAD request tells whether it changed, so an unchanged document isn't downloaded. True if
   * it had changed. Runs after any update in progress.
   */
  refresh(): Promise<boolean> {
    const run = this.#updates.then(async () => {
      const info = await this.store.head(VAULT_JSON_KEY);
      if (info?.etag === this.#etag) return false;
      const { doc, body, etag } = await this.#readLatest();
      this.#adopt(doc, etag, body);
      return true;
    });
    this.#updates = run.catch(() => {});
    return run;
  }

  /** Reads vault.json and makes every check before this session builds on it (spec §7.3, §7.5). */
  async #readLatest(): Promise<{ doc: VaultDocument; body: VaultBody; etag: string }> {
    const { body: bytes, etag } = await readVaultJson(this.store);
    const doc = VaultDocument.parse(bytes);
    checkSameVault(this.#anchor, doc);
    // Opening the body also proves the document is for our vault key, before we write into it.
    const body = openBody(this.keys, doc);
    checkNotRolledBack(this.#anchor, doc, body);
    return { doc, body, etag };
  }

  #adopt(doc: VaultDocument, etag: string, body: VaultBody): void {
    this.#doc = doc;
    this.#etag = etag;
    this.#anchor = anchorOf(doc, body);
    if (this.locked) wipeBody(body);
    else this.#body = body;
  }

  /**
   * Zeroes the VK, the subkeys and the private keys in the body. The object is unusable afterwards,
   * apart from `anchor`. Copies handed out by `body` are the caller's.
   */
  lock(): void {
    if (this.#keys) disposeSubkeys(this.#keys);
    this.#vk?.dispose();
    if (this.#body) wipeBody(this.#body);
    this.#keys = null;
    this.#vk = null;
    this.#body = null;
  }
}

function wipeBody(body: VaultBody): void {
  for (const r of body.fileRequests) r.priv.fill(0);
}
