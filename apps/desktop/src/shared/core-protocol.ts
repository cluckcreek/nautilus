/**
 * Messages between main and the core utility process. Only main talks to the core process;
 * the renderer never does. Vault keys exist only in the core process.
 */
import type { AwsCredentials, DocumentId, VaultAnchor } from "@nautilus/core";
import type {
  CancelOutcome,
  ErrorInfo,
  FlaggedFile,
  RestoreResult,
  RestoreStatus,
  RootsInfo,
  SnapshotsInfo,
  VaultInfo,
} from "./api.js";

export interface StorageConfig {
  bucket: string;
  region: string;
  credentials: AwsCredentials;
  /** Dev and test builds only: an S3-compatible emulator. Ignored in packaged builds. */
  endpoint?: string;
}

/** This device, as recorded in the vault's device registry. */
export interface DeviceInfo {
  id: string; // hex, 16 bytes
  name: string;
  pub: string; // hex, 32 bytes
}

/** What this device knows about vault.json from before, for openVault (spec §7.5). */
export interface Known {
  anchor: VaultAnchor | undefined;
  /** The document the user accepted after it was refused. */
  accept: DocumentId | undefined;
}

export interface CoreCalls {
  configure: [StorageConfig | null];
  probe: [StorageConfig];
  hasVault: [];
  status: [];
  create: [passphrase: string, device: DeviceInfo, fastKdf: boolean];
  confirmRecovery: [words: string];
  unlockWithPassphrase: [passphrase: string, device: DeviceInfo, known: Known];
  unlockWithRecoveryWords: [words: string, device: DeviceInfo, known: Known];
  /** `saved`: what exportVaultKey gave, the vault ID (16 bytes) then its key (32). */
  unlockWithVaultKey: [saved: Uint8Array, device: DeviceInfo, known: Known];
  /** The open vault's ID and key, for "Back up without asking" only. */
  exportVaultKey: [];
  newRecoveryKey: [];
  confirmNewRecoveryKey: [words: string];
  cancelNewRecoveryKey: [];
  lock: [];
  /** The computer woke from sleep: a backup under way checks its lock before writing again. */
  wake: [];
  /** One backup run of every root. `full`: a full rescan rather than only what changed. */
  backup: [{ full: boolean }];
  /** Cancels the run in progress, if any; it then ends "cancelled". */
  cancelBackup: [];
  /** Stops the run in progress because the connection is metered; it ends "paused". */
  pauseBackup: [];
  /**
   * Caps uploads, in bytes a second; 0: no cap. An upload already paced keeps to the new rate from
   * its next slice; one that began with no cap goes on unpaced.
   */
  setUploadLimit: [bytesPerSecond: number];
  /** The run in progress, or null. */
  backupProgress: [];
  listRoots: [];
  /** `path`: a folder the user picked in main's dialog. */
  addRoot: [path: string];
  removeRoot: [id: number];
  setExcludes: [rootId: number | null, patterns: string[]];
  listSnapshots: [];
  restore: [snapshot: string, into: string];
  restoreStatus: [];
  cancelRestore: [];
}

/** How a backup run ended. Failures are errors instead. */
export type BackupOutcome =
  | {
      outcome: "done";
      snapshot: string;
      files: number;
      bytes: number;
      newBytes: number;
      /** Entries left out or left at an older version. */
      issueCount: number;
      /** The first 100 of them. */
      issues: FlaggedFile[];
    }
  /** The vault is locked, or its recovery key not yet confirmed: nothing ran. */
  | { outcome: "locked" }
  /** There is nothing to back up yet: no folders chosen. */
  | { outcome: "nothing" }
  | { outcome: "cancelled" }
  /** Stopped by pauseBackup: the connection became metered. */
  | { outcome: "paused" };

export interface BackupProgressInfo {
  phase: string;
  files?: number;
  bytes?: number;
  newBytes?: number;
  packs?: number;
}

export interface CoreResults {
  configure: void;
  probe: void;
  hasVault: boolean;
  status: VaultInfo | null;
  create: { recoveryWords: string };
  confirmRecovery: void;
  unlockWithPassphrase: void;
  unlockWithRecoveryWords: void;
  unlockWithVaultKey: void;
  exportVaultKey: Uint8Array;
  newRecoveryKey: { recoveryWords: string };
  confirmNewRecoveryKey: void;
  cancelNewRecoveryKey: CancelOutcome;
  lock: void;
  wake: void;
  backup: BackupOutcome;
  cancelBackup: void;
  pauseBackup: void;
  setUploadLimit: void;
  backupProgress: BackupProgressInfo | null;
  listRoots: RootsInfo;
  addRoot: RootsInfo;
  removeRoot: RootsInfo;
  setExcludes: RootsInfo;
  listSnapshots: SnapshotsInfo;
  restore: RestoreResult;
  restoreStatus: RestoreStatus;
  cancelRestore: void;
}

export type CoreMethod = keyof CoreCalls;

/**
 * What the core process tells main unasked. "changes": the watcher gathered a batch of changes,
 * so a backup run is due.
 */
export interface CoreEvent {
  event: "changes";
}

export interface CoreRequest<M extends CoreMethod = CoreMethod> {
  id: number;
  method: M;
  args: CoreCalls[M];
}

export type CoreResponse = {
  id: number;
  /**
   * The newest vault.json this process has opened or written, whether or not the call worked. Main
   * saves it, to notice an older one being put back (spec §7.5).
   */
  anchor?: VaultAnchor;
  /** The bucket `anchor` belongs to. */
  bucket?: string;
} & (
  | { ok: true; value: unknown }
  | {
      ok: false;
      error: ErrorInfo;
      /** With a RollbackError: the document that was refused. */
      refused?: DocumentId;
    }
);
