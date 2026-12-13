import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { hostname } from "node:os";
import { dirname, join } from "node:path";
import { randomBytes } from "node:crypto";
import { z } from "zod";
import { BUCKET, NetworkSchema, REGION, ScheduleSchema } from "../shared/api.js";

/** Non-secret settings, in the user data directory. Secrets go in SafeStorageSecretStore. */
const ConfigSchema = z.object({
  version: z.literal(1),
  deviceId: z.string().regex(/^[0-9a-f]{32}$/),
  deviceName: z.string().min(1).max(64),
  storage: z
    .object({
      bucket: z.string().regex(BUCKET),
      region: z.string().regex(REGION),
      /** The newest vault.json this device has seen in the bucket (spec §7.5). */
      seen: z
        .object({
          vaultId: z.string().regex(/^[0-9a-f]{32}$/),
          rev: z.number().int().positive(),
          bodyHash: z.string().regex(/^[0-9a-f]{64}$/),
        })
        .optional(),
    })
    .optional(),
  /** How often backups run; the defaults (hourly, a full rescan daily) when absent. */
  schedule: ScheduleSchema.optional(),
  /** Upload cap and metered connections; no cap, and pausing on metered, when absent. */
  network: NetworkSchema.optional(),
  /** When the last backup run ended, and the last full rescan that worked (ms since the epoch). */
  lastRun: z.number().int().nonnegative().optional(),
  lastFullScan: z.number().int().nonnegative().optional(),
  /** When the last run that walked every folder ended (runs for changes alone don't). */
  lastWalk: z.number().int().nonnegative().optional(),
});
export type Config = z.infer<typeof ConfigSchema>;

export class ConfigFile {
  readonly path: string;
  constructor(dir: string) {
    this.path = join(dir, "config.json");
  }

  /** The config, created with a new device ID on first run. */
  async load(): Promise<Config> {
    try {
      return ConfigSchema.parse(JSON.parse(await readFile(this.path, "utf8")));
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
    }
    const fresh: Config = {
      version: 1,
      deviceId: randomBytes(16).toString("hex"),
      deviceName: hostname().slice(0, 64) || "This computer",
    };
    await this.save(fresh);
    return fresh;
  }

  async save(c: Config): Promise<void> {
    await mkdir(dirname(this.path), { recursive: true });
    const tmp = `${this.path}.tmp`;
    await writeFile(tmp, JSON.stringify(ConfigSchema.parse(c), null, 2) + "\n");
    await rename(tmp, this.path);
  }

  async remove(): Promise<void> {
    await rm(this.path, { force: true });
  }
}
