/** The error classes of spec §6.2. Each sets `name`, which callers and tests compare. */
export class FormatError extends Error {
  override name = "FormatError";
}
export class AuthError extends Error {
  override name = "AuthError";
}
export class UnsupportedError extends Error {
  override name = "UnsupportedError";
}
/** The bucket has no object under a key the reader needs. */
export class NotFoundError extends Error {
  override name = "NotFoundError";
}
/** Past a limit the reader sets itself, not the spec: the vault may be valid, just too big. */
export class LimitError extends Error {
  override name = "LimitError";
}
