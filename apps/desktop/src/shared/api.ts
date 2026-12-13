/**
 * The renderer's whole view of the app: these methods, called through the preload bridge.
 * Main validates every call's params with these schemas before acting on it.
 *
 * Nothing here carries key material. The passphrase and recovery words travel renderer → main
 * → core process because the user types them; the only secret that travels back is a new set
 * of recovery words, shown once.
 */
import { z } from "zod";
import { METHOD_NAMES } from "./method-names.js";

export const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
export const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;

/** How often backups run (M1-14). Kept in the app config. */
export const ScheduleSchema = z.object({
  /** Minutes between scheduled runs. */
  intervalMinutes: z
    .number()
    .int()
    .min(5)
    .max(24 * 60),
  /** A full rescan at least this often. */
  fullScanHours: z
    .number()
    .int()
    .min(1)
    .max(7 * 24),
});
export type Schedule = z.infer<typeof ScheduleSchema>;

const passphrase = z.string().min(1).max(1024);
const words = z.string().min(1).max(1024);

export const methods = {
  state: z.tuple([]),
  saveTemplate: z.tuple([]),
  openConsole: z.tuple([z.string().regex(REGION)]),
  connect: z.tuple([
    z.object({
      region: z.string().regex(REGION),
      bucket: z.string().regex(BUCKET),
      accessKeyId: z.string().regex(/^[A-Z0-9]{16,128}$/),
      secretAccessKey: z.string().min(16).max(128),
    }),
  ]),
  disconnect: z.tuple([]),
  createVault: z.tuple([passphrase]),
  confirmRecovery: z.tuple([words]),
  unlockWithPassphrase: z.tuple([passphrase]),
  unlockWithRecoveryWords: z.tuple([words]),
  /** The user expected the vault.json that was just refused: let the next unlock open that one. */
  acceptVaultChange: z.tuple([]),
  newRecoveryKey: z.tuple([]),
  confirmNewRecoveryKey: z.tuple([words]),
  /** Gives up on a new recovery key, and finds out whether it had been saved after all. */
  cancelNewRecoveryKey: z.tuple([]),
  lock: z.tuple([]),
  /** Starts a backup run now, or once the one under way ends. */
  backupNow: z.tuple([]),
  cancelBackup: z.tuple([]),
  backupStatus: z.tuple([]),
  setSchedule: z.tuple([ScheduleSchema]),
} as const;

export type Method = keyof typeof methods;
// Every schema has a bridge method and every bridge method a schema.
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : never) : never;
const _namesMatch: Same<Method, (typeof METHOD_NAMES)[number]> = true;
void _namesMatch;

/**
 * What became of a new recovery key the user gave up on: the old one still works, the new one had
 * replaced it already, or the vault locked before Nautilus could tell.
 */
export type CancelOutcome = "unchanged" | "replaced" | "unknown";

export interface VaultInfo {
  vaultId: string;
  recoveryConfirmed: boolean;
  /** Something other than Nautilus changed the key slot of this secret (spec §7.3). */
  damaged: { passphrase: boolean; recovery: boolean };
  devices: { name: string; thisDevice: boolean }[];
}

export type AppState =
  /** The OS has no usable keychain, so Nautilus refuses to store an AWS key. */
  | { stage: "no-keychain"; message: string }
  | { stage: "connect" }
  /** Connected, but the bucket couldn't be reached right now. */
  | { stage: "unreachable"; bucket: string; region: string; message: string }
  /** `vanished`: this computer had opened a vault in this bucket, and its vault.json is gone. */
  | { stage: "create"; bucket: string; region: string; vanished: boolean }
  | { stage: "unlock"; bucket: string; region: string }
  | { stage: "unlocked"; bucket: string; region: string; vault: VaultInfo };

export interface Results {
  state: AppState;
  saveTemplate: { saved: boolean };
  openConsole: void;
  connect: AppState;
  disconnect: AppState;
  createVault: { recoveryWords: string; state: AppState };
  confirmRecovery: AppState;
  unlockWithPassphrase: AppState;
  unlockWithRecoveryWords: AppState;
  acceptVaultChange: void;
  newRecoveryKey: { recoveryWords: string };
  confirmNewRecoveryKey: AppState;
  cancelNewRecoveryKey: { outcome: CancelOutcome; state: AppState };
  lock: AppState;
  backupNow: BackupStatus;
  cancelBackup: BackupStatus;
  backupStatus: BackupStatus;
  setSchedule: BackupStatus;
}

export interface BackupRequestInfo {
  full: boolean;
  reason: "schedule" | "manual" | "changes";
}

/** Where backups stand: what's running or waiting, and when the next one is due. */
export interface BackupStatus {
  schedule: Schedule;
  running: BackupRequestInfo | null;
  /** The run in progress, as far as it has got. */
  progress: {
    phase: string;
    files?: number;
    bytes?: number;
    newBytes?: number;
    packs?: number;
  } | null;
  /** Asked for during the current run: it starts when that ends. */
  queued: BackupRequestInfo | null;
  /** Waiting for the vault to be unlocked. */
  waitingForUnlock: BackupRequestInfo | null;
  /** When the next scheduled run is due (ms since the epoch). */
  next: number | null;
  lastRun: number | null;
  lastOutcome: "done" | "nothing" | "failed" | "cancelled" | null;
  /** Why the last run failed, if it did. */
  lastError: string | null;
}

export type Params<M extends Method> = z.infer<(typeof methods)[M]>;

/** Errors cross the bridge as name + message only: no stacks, no causes. */
export interface ErrorInfo {
  name: string;
  message: string;
}
export type Result<T> = { ok: true; value: T } | { ok: false; error: ErrorInfo };

export type NautilusApi = {
  [M in Method]: (...args: Params<M>) => Promise<Result<Results[M]>>;
};

export { CHANNEL, METHOD_NAMES } from "./method-names.js";
