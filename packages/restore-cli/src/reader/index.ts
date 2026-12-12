/**
 * An independent reader of Nautilus vaults, written from docs/format/v1.md alone. It shares no
 * code with @nautilus/core (lint forbids the import), so the two can check each other.
 */
export { AuthError, FormatError, LimitError, NotFoundError, UnsupportedError } from "./errors.js";
export {
  body,
  bstr,
  ids,
  isObj,
  list,
  map,
  textOrBytes,
  tstr,
  uint,
  cborDecode,
  cborEncodeDeterministic,
  fromB64u,
  fromHex,
  parseJson,
  toHex,
  type Obj,
} from "./encoding.js";
export {
  checkKdf,
  chunkId,
  deriveSubkeys,
  passphraseKek,
  recoveryKek,
  wordsToRecoveryKey,
  type Keys,
} from "./keys.js";
export {
  CHUNK_TYPES,
  MAX_PAYLOAD,
  MIN_ENVELOPE,
  decompressBounded,
  openEnvelope,
  openRecord,
  type OpenArgs,
} from "./envelope.js";
export {
  VAULT_JSON,
  openVaultBody,
  parseVaultBody,
  parseVaultJson,
  unlock,
  type Secret,
  type VaultJson,
} from "./vault.js";
export {
  MAX_PACK,
  MIN_RECORD,
  openChunk,
  openTrailer,
  packKey,
  parseLoc,
  parseTrailer,
  readPack,
  trailerSpan,
  type Loc,
} from "./pack.js";
export { indexKey, liveIndexes, parseIndex, type Index, type IndexPack } from "./index-file.js";
export {
  MAX_DEPTH,
  fileChunkIds,
  fileChunks,
  nameBytes,
  parseChunkList,
  parseEntry,
  parseTreePage,
  readDir,
  type DirEntry,
  type Entry,
  type Kind,
  type LoadPage,
} from "./tree.js";
export { parseSnapshot, snapshotKey, type Root, type Snapshot } from "./snapshot.js";
export {
  MemorySource,
  S3Source,
  spanBounds,
  type S3SourceOptions,
  type Source,
  type Span,
} from "./source.js";
export { VaultReader, type Located, type SnapshotInfo, type Unreadable } from "./vault-reader.js";
