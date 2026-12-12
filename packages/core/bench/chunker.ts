/**
 * Chunker throughput (spec §8.1, ticket M1-02): `pnpm --filter @nautilus/core bench:chunker`.
 * Chunks 256 MiB of random data in memory, whole and streamed, and prints MiB/s. The target is
 * 150 MiB/s on a CI runner; below that, a WASM build is the follow-up.
 */
import { randomFillSync } from "node:crypto";
import { Chunker, SecretKey } from "../src/index.js";

const MiB = 1024 * 1024;
const size = Number(process.env.NAUTILUS_BENCH_MIB ?? 256) * MiB;
const data = Buffer.allocUnsafe(size);
for (let at = 0; at < size; at += 64 * 1024)
  randomFillSync(data, at, Math.min(64 * 1024, size - at));
const chunker = Chunker.fromKey(SecretKey.from(Buffer.alloc(32, 7)));

function report(label: string, ms: number, chunks: number) {
  const rate = size / MiB / (ms / 1000);
  console.log(
    `${label}: ${rate.toFixed(0)} MiB/s (${chunks} chunks, ${(size / chunks / MiB).toFixed(2)} MiB average)`,
  );
  return rate;
}

chunker.cutPoints(data.subarray(0, 32 * MiB)); // warm up
let t = performance.now();
const cuts = chunker.cutPoints(data);
const whole = report("whole buffer", performance.now() - t, cuts.length);

async function* pieces() {
  for (let at = 0; at < size; at += MiB) yield data.subarray(at, at + MiB);
}
t = performance.now();
let n = 0;
for await (const c of chunker.chunks(pieces())) n += c.length > 0 ? 1 : 0;
const streamed = report("streamed, 1 MiB reads", performance.now() - t, n);

if (Math.min(whole, streamed) < 150)
  console.log("::warning::chunker below the 150 MiB/s target: consider the WASM follow-up");
