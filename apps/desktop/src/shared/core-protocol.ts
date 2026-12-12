/**
 * Messages between main and the core utility process. Only main talks to the core process;
 * the renderer never does. Vault keys exist only in the core process.
 */
import type { AwsCredentials, VaultAnchor } from "@nautilus/core";
import type { ErrorInfo, VaultInfo } from "./api.js";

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

/** An open vault, with the anchor main saves to notice a rolled-back vault.json (spec §7.5). */
export interface OpenVault {
  info: VaultInfo;
  anchor: VaultAnchor;
}

export interface CoreCalls {
  configure: [StorageConfig | null];
  probe: [StorageConfig];
  hasVault: [];
  status: [];
  create: [passphrase: string, device: DeviceInfo, fastKdf: boolean];
  confirmRecovery: [words: string];
  unlockWithPassphrase: [passphrase: string, device: DeviceInfo, seen: VaultAnchor | undefined];
  unlockWithRecoveryWords: [words: string, device: DeviceInfo, seen: VaultAnchor | undefined];
  newRecoveryKey: [];
  confirmNewRecoveryKey: [words: string];
  discardNewRecoveryKey: [];
  lock: [];
}

export interface CoreResults {
  configure: void;
  probe: void;
  hasVault: boolean;
  status: VaultInfo | null;
  create: OpenVault & { recoveryWords: string };
  confirmRecovery: OpenVault;
  unlockWithPassphrase: OpenVault;
  unlockWithRecoveryWords: OpenVault;
  newRecoveryKey: { recoveryWords: string };
  confirmNewRecoveryKey: OpenVault;
  discardNewRecoveryKey: void;
  lock: void;
}

export type CoreMethod = keyof CoreCalls;

export interface CoreRequest<M extends CoreMethod = CoreMethod> {
  id: number;
  method: M;
  args: CoreCalls[M];
}

export type CoreResponse =
  { id: number; ok: true; value: unknown } | { id: number; ok: false; error: ErrorInfo };
