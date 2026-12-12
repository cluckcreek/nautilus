import type { SecretKey } from "../crypto/secret.js";
import { AuthError, FormatError, UnsupportedError } from "../errors.js";
import { fromHex } from "../format/encoding.js";
import { EnvelopeType, openEnvelope } from "../format/envelope.js";
import { liveIndexNames, parseIndexFile, type IndexFile } from "../format/index-file.js";
import { parseSnapshot } from "../format/snapshot.js";
import type { ObjectStore } from "../store/object-store.js";
import type { StateDb } from "./state-db.js";

export interface RebuildSource {
  store: ObjectStore;
  vaultId: Uint8Array;
  /** The meta subkey (spec §5.2), which opens index files and snapshots. */
  metaKey: SecretKey;
}

export interface RebuildReport {
  indexFiles: number;
  chunks: number;
  snapshots: number;
  /** Objects that couldn't be read, with why. They are left out; nothing else depends on them. */
  skipped: { key: string; reason: string }[];
}

const NAME = /^[0-9a-f]{64}$/;
const isReadError = (e: unknown) =>
  e instanceof FormatError || e instanceof AuthError || e instanceof UnsupportedError;

/**
 * Refills a new or replaced state database from the bucket (spec §8.3, §10): the chunk cache from
 * the index files that count, and the snapshot list from `snapshots/`. File state isn't in the
 * bucket in a form worth fetching: the next run rescans instead. Safe to run again after an
 * interruption: it only adds what is missing, and marks the database rebuilt when it finishes.
 *
 * The chunk cache says where chunks were, not that they are still there. A run checks pack
 * listings before it relies on it (spec §8.3).
 */
export async function rebuildState(db: StateDb, src: RebuildSource): Promise<RebuildReport> {
  const report: RebuildReport = { indexFiles: 0, chunks: 0, snapshots: 0, skipped: [] };
  const open = async <T>(
    key: string,
    type: EnvelopeType,
    parse: (p: Uint8Array) => T,
  ): Promise<T | null> => {
    try {
      const { body } = await src.store.get(key);
      return parse(
        openEnvelope(body, {
          expectedType: type,
          key: src.metaKey,
          vaultId: src.vaultId,
          name: key,
        }),
      );
    } catch (e) {
      if (!isReadError(e)) throw e;
      report.skipped.push({ key, reason: `${(e as Error).name}: ${(e as Error).message}` });
      return null;
    }
  };

  const files = new Map<string, IndexFile>();
  for await (const o of src.store.list("index/")) {
    const name = o.key.slice("index/".length);
    if (!NAME.test(name)) continue;
    const f = await open(o.key, EnvelopeType.Index, parseIndexFile);
    if (f) files.set(name, f);
  }
  const live = liveIndexNames(files);
  db.transaction(() => {
    for (const name of live) {
      report.indexFiles++;
      for (const p of files.get(name)!.packs) {
        db.putChunks(p.pack, p.chunks);
        report.chunks += p.chunks.length;
      }
    }
  });

  for await (const o of src.store.list("snapshots/")) {
    const name = o.key.slice("snapshots/".length);
    if (!NAME.test(name)) continue;
    const s = await open(o.key, EnvelopeType.Snapshot, parseSnapshot);
    if (!s) continue;
    db.addSnapshot({ name: fromHex(name), time: s.time, device: s.device, runId: null });
    report.snapshots++;
  }
  // Only now is it complete: an interrupted rebuild leaves this unset, so the next open runs again.
  db.markRebuilt();
  return report;
}
