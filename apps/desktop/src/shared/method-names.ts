/** The bridge's method names, kept free of zod so the preload stays tiny. api.ts checks they match. */
export const METHOD_NAMES = [
  "state",
  "saveTemplate",
  "openConsole",
  "connect",
  "disconnect",
  "createVault",
  "confirmRecovery",
  "unlockWithPassphrase",
  "unlockWithRecoveryWords",
  "acceptVaultChange",
  "newRecoveryKey",
  "confirmNewRecoveryKey",
  "cancelNewRecoveryKey",
  "lock",
  "backupNow",
  "cancelBackup",
  "backupStatus",
  "setSchedule",
] as const;

export const CHANNEL = "nautilus";
