/**
 * fast-check settings for every property test.
 *
 *   NAUTILUS_FC_RUNS  runs per property (default 200; the nightly job raises it)
 *   NAUTILUS_FC_SEED  replay a failing run: fast-check prints the seed and path on failure
 */
import fc from "fast-check";

const runs = Number(process.env.NAUTILUS_FC_RUNS ?? 200);
const seed = process.env.NAUTILUS_FC_SEED;
fc.configureGlobal({
  numRuns: runs,
  ...(seed !== undefined ? { seed: Number(seed) } : {}),
});
