import binding from "zstd-napi/binding.js";
import { FormatError } from "../errors.js";

/**
 * zstd for envelope bodies (spec §6.1, §6.2 step 6), with one compression and one
 * decompression context reused for the life of the process.
 *
 * Contexts are native objects freed only by finalizers, which Node runs when the event loop
 * turns. Making one per call means any long synchronous stretch (packing a batch of chunks,
 * a fuzzing loop) piles up megabytes of native memory per call until the process is killed,
 * so we never do that. JavaScript is single-threaded, so sharing them is safe as long as no
 * call yields midway, and none does.
 */

const LEVEL = 3; // zstd's default; cheap, and backups are mostly bounded by upload speed
let cctx: binding.CCtx | undefined;
let dctx: binding.DCtx | undefined;

/**
 * Compresses `src` as one frame. Single-pass compression records the content size, so the
 * frame's window is no larger than the payload, as readers require (spec §6.2 step 6).
 */
export function zstdCompress(src: Uint8Array): Buffer {
  cctx ??= new binding.CCtx();
  const dst = Buffer.allocUnsafe(binding.compressBound(src.length));
  const n = cctx.compress(dst, src, LEVEL);
  return Buffer.from(dst.subarray(0, n));
}

const OUT_STEP = binding.dStreamOutSize();

/**
 * Decompresses exactly one zstd frame, failing as soon as output passes `max` or the frame asks
 * for a window larger than `max` rounded up to a power of two (spec §6.2 step 6), so a small
 * frame can't make us allocate gigabytes.
 */
export function zstdDecompressBounded(frame: Buffer, max: number): Buffer {
  dctx ??= new binding.DCtx();
  // Clears any state a previous, failed call left behind, then sets this call's limit.
  dctx.reset(binding.ResetDirective.sessionAndParameters);
  dctx.setParameter(binding.DParameter.windowLogMax, Math.max(10, Math.ceil(Math.log2(max))));
  const parts: Buffer[] = [];
  let total = 0;
  let pos = 0;
  const out = Buffer.allocUnsafe(Math.min(OUT_STEP, max + 1));
  for (;;) {
    let ret: number, produced: number, consumed: number;
    try {
      [ret, produced, consumed] = dctx.decompressStream(out, frame.subarray(pos));
    } catch (e) {
      throw new FormatError(`invalid zstd frame: ${(e as Error).message}`, { cause: e });
    }
    pos += consumed;
    total += produced;
    if (total > max) throw new FormatError("decompressed payload exceeds the limit for its type");
    if (produced > 0) parts.push(Buffer.from(out.subarray(0, produced)));
    if (ret === 0) break; // frame complete
    if (produced === 0 && consumed === 0) throw new FormatError("truncated zstd frame");
  }
  if (pos !== frame.length) throw new FormatError("trailing bytes after zstd frame");
  return Buffer.concat(parts, total);
}
