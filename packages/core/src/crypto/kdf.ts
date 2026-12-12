import { totalmem } from "node:os";
import sodium from "sodium-native";
import { FormatError, UnsupportedError } from "../errors.js";
import { SecretKey, wipe } from "./secret.js";

export interface Argon2Params {
  /** Argon2 time cost `t`. */
  readonly opslimit: number;
  /** Memory in bytes; Argon2 `m` in KiB is memlimit / 1024. */
  readonly memlimit: number;
}

const MiB = 1024 * 1024;

/** Reader bounds (spec §5.3). Parameters outside them are rejected before running Argon2id. */
export const ARGON2_BOUNDS = {
  opslimit: { min: 2, max: 10 },
  memlimit: { min: 64 * MiB, max: 1024 * MiB },
} as const;

export const ARGON2_DEFAULTS: Argon2Params = { opslimit: 3, memlimit: 256 * MiB };

/** The minimum parameters. Only for tests and test vectors; real vaults use calibrated parameters. */
export const ARGON2_TEST_PARAMS: Argon2Params = { opslimit: 2, memlimit: 64 * MiB };

export function checkArgon2Params(p: Argon2Params): void {
  const { opslimit, memlimit } = p;
  if (
    !Number.isSafeInteger(opslimit) ||
    !Number.isSafeInteger(memlimit) ||
    opslimit < ARGON2_BOUNDS.opslimit.min ||
    opslimit > ARGON2_BOUNDS.opslimit.max ||
    memlimit < ARGON2_BOUNDS.memlimit.min ||
    memlimit > ARGON2_BOUNDS.memlimit.max ||
    memlimit % 1024 !== 0
  ) {
    throw new FormatError(
      `Argon2id parameters out of bounds (opslimit ${opslimit}, memlimit ${memlimit})`,
    );
  }
}

/**
 * Refuses parameters that need more than half this device's RAM (spec §5.3): better a clear
 * error than a machine that swaps itself to a halt on a tampered or foreign vault.json.
 */
export function checkDeviceMemory(p: Argon2Params, totalMemory = totalmem()): void {
  if (p.memlimit > totalMemory / 2) {
    throw new UnsupportedError(
      `unlocking needs ${Math.round(p.memlimit / MiB)} MiB of memory, over half of this device's`,
    );
  }
}

/** UTF-8 of the NFKC form, no trimming or case folding (spec §5.3). The caller wipes it. */
export function normalizePassphrase(passphrase: string): Buffer {
  return Buffer.from(passphrase.normalize("NFKC"), "utf8");
}

/** Passphrase KEK (spec §5.3). Runs on libsodium's worker thread, off the event loop. */
export async function argon2id(
  passphrase: string,
  salt: Uint8Array,
  params: Argon2Params,
): Promise<SecretKey> {
  checkArgon2Params(params);
  if (salt.length !== 16) throw new FormatError("Argon2id salt must be 16 bytes");
  // The derivation writes straight into the key's own secure memory.
  const key = SecretKey.random(32);
  const pw = normalizePassphrase(passphrase);
  try {
    await new Promise<void>((resolve, reject) => {
      sodium.crypto_pwhash_async(
        key.bytes,
        pw,
        Buffer.from(salt),
        params.opslimit,
        params.memlimit,
        sodium.crypto_pwhash_ALG_ARGON2ID13,
        (err) => (err ? reject(err) : resolve()),
      );
    });
  } catch (e) {
    key.dispose();
    throw e;
  } finally {
    wipe(pw);
  }
  return key;
}

export interface CalibrateOptions {
  /** Target duration of one derivation. Default 1000 ms. */
  targetMs?: number;
  /** Total device RAM in bytes. Default `os.totalmem()`. */
  totalMemory?: number;
  /** Measures one derivation in ms. Injected by tests; defaults to a real Argon2id run. */
  measure?: (params: Argon2Params) => Promise<number>;
}

/**
 * Picks writer parameters for this device (spec §5.3, non-normative): 256 MiB (128 MiB under
 * 4 GiB of RAM), then raise opslimit from 3 until one derivation takes about `targetMs`.
 */
export async function calibrateArgon2(opts: CalibrateOptions = {}): Promise<Argon2Params> {
  const targetMs = opts.targetMs ?? 1000;
  const memlimit = (opts.totalMemory ?? totalmem()) < 4096 * MiB ? 128 * MiB : 256 * MiB;
  const measure =
    opts.measure ??
    (async (p: Argon2Params) => {
      const start = performance.now();
      (await argon2id("calibration", Buffer.alloc(16), p)).dispose();
      return performance.now() - start;
    });
  const base = ARGON2_DEFAULTS.opslimit;
  const elapsed = await measure({ opslimit: base, memlimit });
  // Argon2 time scales linearly with t, so one measurement is enough.
  const scaled = elapsed > 0 ? Math.floor((base * targetMs) / elapsed) : ARGON2_BOUNDS.opslimit.max;
  const opslimit = Math.min(ARGON2_BOUNDS.opslimit.max, Math.max(base, scaled));
  return { opslimit, memlimit };
}
