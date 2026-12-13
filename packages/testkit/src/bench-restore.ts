/**
 * The benchmark's restore step in a process of its own (bench.ts, `restoreIn`), so its peak memory
 * is a restore's and not what the backups before it left behind: as the restore CLI, or the app
 * opened just to restore, would run it.
 *
 * Input, as JSON in argv[2]: { endpoint, bucket, region, passphrase, snapshot, into }.
 * Output: one line of JSON on stdout: { failed, peakRss, startRss, requests }. With
 * NAUTILUS_BENCH_DEBUG set, the process's memory at its peak goes to stderr (heap, buffers).
 */
import { openVault, restoreSnapshot, S3Store } from "@nautilus/core";
import { CountingStore, peakRss } from "./bench.js";

const a = JSON.parse(process.argv[2]!) as {
  endpoint: string;
  bucket: string;
  region: string;
  passphrase: string;
  snapshot: string;
  into: string;
};
const store = new CountingStore(
  new S3Store({ bucket: a.bucket, region: a.region, endpoint: a.endpoint, forcePathStyle: true }),
);
const vault = await (await openVault(store)).unlockWithPassphrase(a.passphrase);
store.take(); // the restore's own requests only
let worst = process.memoryUsage();
const sampler = setInterval(() => {
  const m = process.memoryUsage();
  if (m.rss > worst.rss) worst = m;
}, 20);
const {
  value,
  peakRss: peak,
  startRss,
} = await peakRss(() =>
  restoreSnapshot(
    { store, keys: vault.keys, vaultId: vault.vaultId },
    { snapshot: a.snapshot, into: a.into },
  ),
);
clearInterval(sampler);
if (process.env.NAUTILUS_BENCH_DEBUG) console.error(JSON.stringify(worst));
process.stdout.write(
  JSON.stringify({ failed: value.failed, peakRss: peak, startRss, requests: store.take() }) + "\n",
);
