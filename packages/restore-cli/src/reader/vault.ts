/** vault.json (spec §7): parsing, unlocking a key slot, and opening the vault body. */
import sodium from "sodium-native";
import {
  body,
  bstr,
  cborEncodeDeterministic,
  fromB64u,
  isObj,
  list,
  map,
  parseJson,
  tstr,
  uint,
  type Obj,
} from "./encoding.js";
import { openEnvelope } from "./envelope.js";
import { AuthError, FormatError, UnsupportedError } from "./errors.js";
import { deriveSubkeys, passphraseKek, recoveryKek, wordsToRecoveryKey } from "./keys.js";

export const VAULT_JSON = "vault.json";

export interface VaultJson {
  doc: Obj;
  vaultId: Buffer;
  requires: string[];
  slots: Obj[];
  body: Buffer;
}

export function parseVaultJson(bytes: Uint8Array): VaultJson {
  if (bytes.length > 2 * 2 ** 20) throw new FormatError("vault.json over 2 MiB");
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new FormatError("vault.json is not UTF-8");
  }
  const doc = parseJson(text); // a byte order mark is not JSON, so this rejects it
  if (!isObj(doc)) throw new FormatError("vault.json not an object");
  if (doc.format !== "nautilus-vault" || doc.version !== 1)
    throw new UnsupportedError("vault format/version");
  const requires = doc.requires;
  if (!Array.isArray(requires) || requires.some((f) => typeof f !== "string"))
    throw new FormatError("requires");
  if (requires.length > 0) throw new UnsupportedError(`requires: ${requires.join(", ")}`);
  if (typeof doc.vaultId !== "string") throw new FormatError("vaultId");
  const vaultId = fromB64u(doc.vaultId);
  if (vaultId.length !== 16) throw new FormatError("vaultId length");
  if (typeof doc.created !== "string") throw new FormatError("created");
  if (!Array.isArray(doc.keySlots) || doc.keySlots.length === 0) throw new FormatError("keySlots");
  const ids = new Set<string>();
  const perType = { passphrase: 0, recovery: 0 } as Record<string, number>;
  for (const s of doc.keySlots as unknown[]) {
    if (
      !isObj(s) ||
      typeof s.id !== "string" ||
      typeof s.type !== "string" ||
      typeof s.wrappedKey !== "string"
    )
      throw new FormatError("slot");
    if (fromB64u(s.id).length !== 8) throw new FormatError("slot id length");
    if (ids.has(s.id)) throw new FormatError("duplicate slot id");
    ids.add(s.id);
    if (Object.hasOwn(perType, s.type) && ++perType[s.type]! > 8)
      throw new FormatError(`more than 8 ${s.type} slots`);
  }
  if (typeof doc.body !== "string") throw new FormatError("body");
  return {
    doc,
    vaultId,
    requires: requires as string[],
    slots: doc.keySlots as Obj[],
    body: fromB64u(doc.body),
  };
}

/** Unkeyed HASH of a slot's JSON object as deterministic CBOR (spec §7.3). */
function slotHash(slot: Obj): Buffer {
  const out = Buffer.alloc(32);
  sodium.crypto_generichash(out, Buffer.from(cborEncodeDeterministic(slot)));
  return out;
}

/** The vault body's payload (spec §7.3), checked on its own; openVaultBody checks it against the document. */
export function parseVaultBody(payload: Uint8Array): Obj {
  const b = body(payload, "vault body");
  if (!Number.isInteger(b.rev) || (b.rev as number) < 1) throw new FormatError("rev");
  if (!Array.isArray(b.requires) || b.requires.some((f) => typeof f !== "string"))
    throw new FormatError("body requires");
  if (
    !Array.isArray(b.slots) ||
    b.slots.some(
      (s) =>
        !isObj(s) ||
        typeof s.id !== "string" ||
        typeof s.type !== "string" ||
        !Number.isInteger(s.created) ||
        (s.created as number) < 0,
    )
  )
    throw new FormatError("body slots");
  for (const s of b.slots as Obj[]) bstr(s.hash, 32, "slot hash");
  const history = list(b.history, "history");
  for (const h of history) bstr(h, 32, "history entry");
  if (history.length !== Math.min((b.rev as number) - 1, 64))
    throw new FormatError("history length");
  for (const x of list(b.devices, "devices")) {
    const d = map(x, "device");
    bstr(d.id, 16, "device id");
    tstr(d.name, "device name");
    bstr(d.pub, 32, "device key");
    uint(d.added, "device added");
    if ("revoked" in d) uint(d.revoked, "device revoked");
  }
  for (const x of list(b.fileRequests, "fileRequests")) {
    const q = map(x, "file request");
    bstr(q.id, 16, "request id");
    bstr(q.pub, 32, "request public key");
    bstr(q.priv, 32, "request private key");
    uint(q.created, "request created");
    uint(q.expires, "request expires");
    tstr(q.folder, "request folder");
  }
  if ("recoveryConfirmed" in b) tstr(b.recoveryConfirmed, "recoveryConfirmed");
  return b;
}

/** Opens the vault body and checks that it describes this document (spec §7.3). */
export function openVaultBody(v: VaultJson, vk: Uint8Array) {
  const payload = openEnvelope({
    envelope: v.body,
    expectedType: 0x02,
    key: deriveSubkeys(vk).body,
    vaultId: v.vaultId,
    name: VAULT_JSON,
  });
  const b = parseVaultBody(payload);
  const requires = b.requires as string[];
  // Like the document's, the body's features must all be known (none are, in v1).
  if (requires.length > 0) throw new UnsupportedError(`requires: ${requires.join(", ")}`);
  if (v.requires.length !== (b.requires as string[]).length)
    throw new AuthError("requires lists differ");
  const names = (slots: Obj[]) => JSON.stringify(slots.map((s) => [s.id, s.type]));
  if (names(v.slots) !== names(b.slots as Obj[])) throw new AuthError("slot lists differ");
  const damaged = v.slots
    .filter((s, i) => !slotHash(s).equals((b.slots as Obj[])[i]!.hash as Uint8Array))
    .map((s) => s.id as string);
  return { payload, body: b, damaged };
}

export type Secret = { passphrase: string } | { words: string };

/** Finds the vault key: tries every slot of the secret's type (spec §7.2). */
export function unlock(v: VaultJson, secret: Secret): Buffer {
  const wanted = "passphrase" in secret ? "passphrase" : "recovery";
  // Words are read once: a mistyped word is reported as such, not as some slot's failure.
  const recovery = "words" in secret ? recoveryKek(wordsToRecoveryKey(secret.words)) : undefined;
  const errors: unknown[] = [];
  for (const s of v.slots) {
    if (s.type !== wanted) continue; // unknown types are skipped (spec §7.2)
    try {
      // A genuine slot is 106 bytes; longer ones could open under many keys (spec §7.2).
      if (fromB64u(s.wrappedKey as string).length !== 106)
        throw new FormatError("wrapped key length");
      const kek = recovery ?? passphraseKek((secret as { passphrase: string }).passphrase, s.kdf);
      const vk = openEnvelope({
        envelope: fromB64u(s.wrappedKey as string),
        expectedType: 0x01,
        key: kek,
        vaultId: v.vaultId,
        name: `keyslot/${wanted}/${s.id as string}`,
      });
      if (vk.length !== 32) throw new FormatError("VK length");
      return vk;
    } catch (e) {
      errors.push(e); // a malformed slot is skipped too
    }
  }
  if (errors.length === 0) throw new AuthError("no matching slot");
  throw errors.find((e) => e instanceof AuthError) ?? errors[0];
}
