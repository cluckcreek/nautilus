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

/** What to tell the user about a failed call. */
export function explain(e: unknown, context: "connect" | "passphrase" | "words" | "other"): string {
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
    if (context === "passphrase") return "That passphrase doesn't unlock this vault.";
    if (context === "words") return "Those words don't match this vault's recovery key.";
  }
  if (err.name === "FormatError" && context === "words")
    return "Those aren't valid recovery words. Check each word and that there are 24 of them.";
  if (err.name === "VaultExistsError") return "This bucket already has a vault. Unlock it instead.";
  return `Something went wrong: ${m}`;
}
