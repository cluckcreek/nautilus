import type { ErrorInfo, Method, NautilusApi, Params, Results } from "../shared/api.js";

declare global {
  interface Window {
    nautilus: NautilusApi;
  }
}

export class BridgeError extends Error {
  constructor(readonly info: ErrorInfo) {
    super(info.message);
    this.name = info.name;
  }
}

/** Calls a bridge method; a failure becomes a thrown BridgeError. */
export async function call<M extends Method>(m: M, ...args: Params<M>): Promise<Results[M]> {
  const fn = window.nautilus[m] as (...a: Params<M>) => ReturnType<NautilusApi[M]>;
  const r = await fn(...args);
  if (!r.ok) throw new BridgeError(r.error);
  return r.value as Results[M];
}

/** The RollbackError that says the device can't tell, rather than that something is wrong. */
export const CANT_TELL = /changed too often/;

/** What to tell the user about a failed call. */
export function explain(
  e: unknown,
  context: "connect" | "create" | "passphrase" | "words" | "newWords" | "other",
): string {
  const err = e instanceof BridgeError ? e.info : { name: "Error", message: String(e) };
  const m = err.message;
  if (context === "connect") {
    if (/InvalidAccessKeyId|SignatureDoesNotMatch|InvalidClientTokenId/.test(m))
      return "AWS didn't accept that access key. Check the key ID and secret, and that the key is active.";
    if (/NoSuchBucket/.test(m))
      return "There's no bucket with that name. Check the stack's BucketName output.";
    if (/PermanentRedirect|AuthorizationHeaderMalformed|IllegalLocationConstraint/.test(m))
      return "The bucket is in a different region. Check the stack's Region output.";
    if (/AccessDenied|Forbidden/.test(m))
      return "AWS refused access. Make sure the key belongs to a user in the stack's devices group.";
    if (/ENOTFOUND|ECONNREFUSED|ETIMEDOUT|NetworkingError|getaddrinfo/.test(m))
      return "Couldn't reach AWS. Check your internet connection.";
  }
  if (err.name === "AuthError") {
    // The passphrase or words were right; the document around them was not.
    if (/changed outside Nautilus/.test(m))
      return "The vault file in this bucket was modified by something other than Nautilus, so it can't be trusted. Nautilus hasn't changed it.";
    if (/vault is locked/.test(m)) return "The vault has locked. Unlock it and start again.";
    if (context === "newWords")
      return "Those aren't the new words. Check them against what you wrote down.";
    if (context === "passphrase") return "That passphrase doesn't unlock this vault.";
    if (context === "words") return "Those words don't match this vault's recovery key.";
  }
  if (err.name === "FormatError" && (context === "words" || context === "newWords"))
    return "Those aren't valid recovery words. Check each word and that there are 24 of them.";
  if (err.name === "OutcomeUnknownError") {
    if (context === "newWords")
      return "Nautilus lost contact with AWS and can't tell whether the new recovery key was saved. Keep both the old words and the new ones until it can. Try again.";
    if (context === "create")
      return "Nautilus lost contact with AWS and can't tell whether your vault was created. Keep this passphrase and try again. If the vault turns out to exist already, restart Nautilus and unlock it with this passphrase.";
    return "Nautilus lost contact with AWS and can't tell whether the change was saved. Try again.";
  }
  if (err.name === "SlotDamagedError")
    return "These are the right words, but the part of the vault file they open was changed outside Nautilus, so they may stop working. Make a new recovery key instead.";
  if (err.name === "SlotReplacedError")
    return "The recovery key was changed on another device in the meantime, so nothing was changed here. The words confirmed on that device are the ones that work.";
  if (err.name === "RollbackError" && context === "newWords")
    return "Nautilus can't tell whether the new recovery key was saved, because the vault file in the bucket is now an older or different one. Keep both the old and the new words. Lock the vault, then unlock it to look into this.";
  if (err.name === "RollbackError" && CANT_TELL.test(m))
    return "This vault has changed so often since this computer last opened it that Nautilus can't check whether someone put an old copy back in between. That is expected if this computer hasn't been used for a long time.";
  if (err.name === "RollbackError")
    return "The vault in this bucket is older than the one this computer last opened, was built on an older copy, or is a different vault. Someone may have put an old copy back, which can bring back a passphrase or recovery key you replaced.";
  if (err.name === "VaultExistsError") return "This bucket already has a vault. Unlock it instead.";
  return `Something went wrong: ${m}`;
}
