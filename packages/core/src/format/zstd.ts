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

/** The window size a zstd frame header asks for, in bytes (RFC 8878 §3.1.1.1). */
function frameWindow(frame: Buffer): number {
  const descriptor = frame[4]!;
  const field = (at: number, size: number): number => {
    if (frame.length < at + size) throw new FormatError("truncated zstd frame");
    return size === 8 ? Number(frame.readBigUInt64LE(at)) : frame.readUIntLE(at, size);
  };
  if (!(descriptor & 0x20)) {
    const w = field(5, 1);
    const base = 2 ** (10 + (w >> 3));
    return base + (base / 8) * (w & 7);
  }
  // A single-segment frame has no window field: its window is its content size.
  const size = [1, 2, 4, 8][descriptor >> 6]!;
  return field(5, size) + (size === 2 ? 256 : 0);
}

const OUT_STEP = binding.dStreamOutSize();
const FRAME_MAGIC = 0xfd2fb528;

/**
 * Decompresses exactly one zstd frame (spec §6.1: no skippable frames, no dictionary, nothing
 * after it), failing as soon as output passes `max`, or at once if the frame asks for a window larger than `max` rounded up to a power of two (spec §6.2 step 6), so a small
 * frame can't make us allocate gigabytes.
 */
export function zstdDecompressBounded(frame: Buffer, max: number): Buffer {
  // libzstd would take a skippable frame for an empty payload, and leaves dictionary IDs of 0 be.
  if (frame.length < 5 || frame.readUInt32LE(0) !== FRAME_MAGIC)
    throw new FormatError("not a zstd frame");
  if (frame[4]! & 0x03) throw new FormatError("zstd frame names a dictionary");
  const windowLog = Math.max(10, Math.ceil(Math.log2(max)));
  // libzstd skips its own window limit when the header gives a content size that fits the output.
  if (frameWindow(frame) > 2 ** windowLog) throw new FormatError("zstd window exceeds the limit");
  dctx ??= new binding.DCtx();
  // Clears any state a previous, failed call left behind, then sets this call's limit.
  dctx.reset(binding.ResetDirective.sessionAndParameters);
  dctx.setParameter(binding.DParameter.windowLogMax, windowLog);
  const parts: Buffer[] = [];
  let total = 0;
  let pos = 0;
  const out = Buffer.allocUnsafe(Math.min(OUT_STEP, max + 1));
  try {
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
  } finally {
    // The vault body carries file-request private keys, so leave no copies behind.
    out.fill(0);
    for (const p of parts) p.fill(0);
  }
}
