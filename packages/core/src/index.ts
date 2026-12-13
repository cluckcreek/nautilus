/**
 * @nautilus/core — the Nautilus storage engine.
 *
 * The format this package implements is specified in docs/format/v1.md. That document is
 * normative; this code follows it.
 */
export const FORMAT_VERSION = 1 as const;

export * from "./errors.js";

export {
  SecretKey,
  randomBytes,
  wipe,
  secureMemory,
  setSecureMemoryForTests,
  type SecureMemory,
} from "./crypto/secret.js";
export {
  deriveSubkeys,
  disposeSubkeys,
  recoveryKek,
  hkdfSha256,
  SUBKEY_INFO,
  type Subkeys,
} from "./crypto/hkdf.js";
export { chunkId, blake2b256, gearTable } from "./crypto/hash.js";
export { Chunker, MAX_CHUNK, MIN_CHUNK, NORMAL_CHUNK } from "./chunk/chunker.js";
export {
  argon2id,
  calibrateArgon2,
  checkArgon2Params,
  checkDeviceMemory,
  normalizePassphrase,
  ARGON2_BOUNDS,
  ARGON2_DEFAULTS,
  ARGON2_TEST_PARAMS,
  type Argon2Params,
  type CalibrateOptions,
} from "./crypto/kdf.js";
export { recoveryKeyToWords, wordsToRecoveryKey } from "./crypto/recovery.js";
export {
  generateDeviceKeyPair,
  devicePublicKey,
  newDeviceId,
  type DeviceKeyPair,
} from "./crypto/device.js";

export {
  cborDecode,
  cborEncode,
  decodeBody,
  MAX_CBOR_DEPTH,
  type CborMap,
  type Unversioned,
} from "./format/cbor.js";
export { fromB64u, toB64u, fromHex, toHex } from "./format/encoding.js";
export {
  EnvelopeType,
  ENVELOPE_VERSION,
  MAX_PAYLOAD,
  MIN_ENVELOPE,
  isChunkType,
  openEnvelope,
  openRecord,
  paddedLength,
  sealEnvelope,
  sealRecord,
  type OpenOptions,
  type SealOptions,
} from "./format/envelope.js";
export * from "./format/names.js";
export {
  VaultDocument,
  MAX_VAULT_JSON,
  MAX_VAULT_JSON_DEPTH,
  MAX_SLOTS_PER_TYPE,
  parsePassphraseKdf,
  SUPPORTED_FEATURES,
  slotHash,
  type KeySlotJson,
} from "./format/vault-document.js";
export {
  emptyVaultBody,
  encodeVaultBody,
  parseVaultBody,
  MAX_HISTORY,
  type DeviceRecord,
  type FileRequestRecord,
  type SlotRecord,
  type VaultBody,
} from "./format/vault-body.js";

export {
  encodePackTrailer,
  packTrailerSpan,
  parseChunkLoc,
  parsePackTrailer,
  splitPack,
  MAX_PACK_BYTES,
  MAX_RECORD,
  MIN_RECORD,
  TRAILER_LEN_BYTES,
  type ChunkLoc,
  type ChunkType,
  type PackTrailer,
} from "./format/pack.js";
export {
  encodeIndexFile,
  liveIndexNames,
  parseIndexFile,
  type IndexFile,
  type IndexPack,
} from "./format/index-file.js";
export {
  checkTreeEntry,
  encodeChunkList,
  encodeTreePage,
  fileChunkIds,
  isValidName,
  nameBytes,
  parseChunkList,
  parseTreePage,
  readDirectory,
  CHUNK_LIST_SIZE,
  CHUNK_LIST_THRESHOLD,
  MAX_MODE,
  type ChunkList,
  type Directory,
  type EntryKind,
  type LoadTreeChunk,
  type Timespec,
  type TreeEntry,
  type TreePage,
} from "./format/tree.js";
export {
  encodeSnapshot,
  parseSnapshot,
  type Snapshot,
  type SnapshotRoot,
  type SnapshotStats,
} from "./format/snapshot.js";
export { encodeLock, parseLock, type Lock, type LockKind } from "./format/lock.js";

export {
  StateDb,
  STATE_SCHEMA_VERSION,
  type BackupRoot,
  type FileState,
  type KnownChunk,
  type OpenedState,
  type OpenStateOptions,
  type PackRecord,
  type SnapshotRecord,
} from "./state/state-db.js";
export { rebuildState, type RebuildReport, type RebuildSource } from "./state/rebuild.js";

export {
  createVault,
  openVault,
  LockedVault,
  PendingRecoveryKey,
  UnlockedVault,
  type CreateVaultOptions,
  type CreatedVault,
  type OpenVaultOptions,
  type VaultAnchor,
} from "./vault/vault.js";

export type {
  ObjectStore,
  ObjectInfo,
  StoredObject,
  GetOptions,
  PutOptions,
  ListOptions,
  ByteRange,
  RangeResult,
} from "./store/object-store.js";
export { checkByteRange } from "./store/object-store.js";
export { MemoryStore } from "./store/memory-store.js";
export { S3Store, type S3StoreOptions, type AwsCredentials } from "./store/s3-store.js";
export { putImmutable } from "./store/immutable.js";
export { RetryingStore, withRetry, type RetryOptions } from "./store/retrying-store.js";
export { UploadLimit, UPLOAD_SLICE, type UploadLimitOptions } from "./store/upload-limit.js";
export { sha256Base64 } from "./store/checksum.js";

export {
  MemorySecretStore,
  SecretNames,
  type SecretName,
  type SecretStore,
} from "./secrets/secret-store.js";

export {
  acquireLock,
  conflicts,
  HeldLock,
  listLocks,
  LOCK_CLOCK_SLACK_MS,
  LOCK_REFRESH_MS,
  LOCK_TTL_MS,
  LOCK_VERIFY_MARGIN_MS,
  LockedError,
  LockLostError,
  type AcquireOptions,
  type LockHolder,
  type LockOptions,
} from "./lock/lock.js";
export * from "./pack/index.js";
export * from "./scan/index.js";
export * from "./tree/index.js";
export * from "./restore/index.js";
export * from "./backup/index.js";
