/**
 * The keyed FastCDC chunker of spec §8.1: chunks of 256 KiB to 8 MiB, about 1 MiB on average, cut
 * where a rolling hash over a keyed gear table has its top 22 bits (before 1 MiB) or 18 bits (after)
 * all zero. Readers don't depend on it, but every device of a vault must use the same one, or
 * identical files won't deduplicate.
 */
import { gearTable } from "../crypto/hash.js";
import type { SecretKey } from "../crypto/secret.js";

/** Smallest chunk, unless the file is smaller (spec §8.1). */
export const MIN_CHUNK = 256 * 1024;
/** Where the mask narrows from 22 to 18 bits. */
export const NORMAL_CHUNK = 1024 * 1024;
/** Largest chunk. */
export const MAX_CHUNK = 8 * 1024 * 1024;

/** h has its top 22 bits zero iff its high 32-bit half is below 2^10; 18 bits: below 2^14. */
const LIMIT_BEFORE_NORMAL = 2 ** 10;
const LIMIT_AFTER_NORMAL = 2 ** 14;

/** The buffer a stream starts with: enough for most files whole. */
const FIRST_BUFFER = 1024 * 1024;

export class Chunker {
  // The 64-bit gear entries as 32-bit halves: plain number arithmetic is far faster than BigInt.
  readonly #hi = new Uint32Array(256);
  readonly #lo = new Uint32Array(256);
  #disposed = false;

  /** From the vault's chunker subkey (spec §5.2). */
  static fromKey(chunkerKey: SecretKey): Chunker {
    const table = gearTable(chunkerKey);
    try {
      return new Chunker(table);
    } finally {
      table.fill(0n);
    }
  }

  constructor(gear: BigUint64Array) {
    if (gear.length !== 256) throw new RangeError("the gear table has 256 entries");
    for (let i = 0; i < 256; i++) {
      this.#hi[i] = Number(gear[i]! >> 32n);
      this.#lo[i] = Number(gear[i]! & 0xffffffffn);
    }
  }

  /** Forgets the gear table, which is as secret as the key: it predicts chunk boundaries. */
  dispose(): void {
    this.#disposed = true;
    this.#hi.fill(0);
    this.#lo.fill(0);
  }

  /**
   * `cut(data)` of spec §8.1: the length of the next chunk of `data[start, end)`, where `end` is
   * the end of the file or at least MAX_CHUNK beyond `start`.
   */
  cut(data: Uint8Array, start = 0, end = data.length): number {
    // A zeroed table would cut every chunk at the minimum: data stays intact, dedup silently breaks.
    if (this.#disposed) throw new Error("the chunker was disposed");
    const n = end - start;
    if (n <= MIN_CHUNK) return n;
    const stop = start + Math.min(n, MAX_CHUNK);
    const ghi = this.#hi;
    const glo = this.#lo;
    let hi = 0;
    let lo = 0;
    // h = 2h + gear[b] mod 2^64, kept as two int32 halves (V8 keeps them in registers). Two loops,
    // one per mask, keep the per-byte work to the hash and one compare.
    let p = start + MIN_CHUNK;
    const normal = Math.min(start + NORMAL_CHUNK, stop);
    for (; p < normal; p++) {
      const b = data[p]!;
      const g = glo[b]!;
      const nl = ((lo << 1) + g) | 0;
      // Carries into the high half: the bit shifted out of lo, and the add if it wrapped.
      hi = ((hi << 1) + ghi[b]! + (lo >>> 31) + (nl >>> 0 < g ? 1 : 0)) | 0;
      lo = nl;
      if (hi >>> 0 < LIMIT_BEFORE_NORMAL) return p + 1 - start;
    }
    for (; p < stop; p++) {
      const b = data[p]!;
      const g = glo[b]!;
      const nl = ((lo << 1) + g) | 0;
      // Carries into the high half: the bit shifted out of lo, and the add if it wrapped.
      hi = ((hi << 1) + ghi[b]! + (lo >>> 31) + (nl >>> 0 < g ? 1 : 0)) | 0;
      lo = nl;
      if (hi >>> 0 < LIMIT_AFTER_NORMAL) return p + 1 - start;
    }
    return stop - start;
  }

  /** The ends of every chunk of `data`, held whole in memory (for tests and small inputs). */
  cutPoints(data: Uint8Array): number[] {
    const cuts: number[] = [];
    for (let at = 0; at < data.length;) {
      at += this.cut(data, at);
      cuts.push(at);
    }
    return cuts;
  }

  /**
   * Splits a stream into chunks, front to back. It holds an internal buffer of at most
   * 2 × MAX_CHUNK (briefly plus 1 MiB as it grows) and the chunk being yielded, whatever the
   * stream's length and however its
   * pieces are sized; a short stream needs only a little of that, so the buffer starts small and
   * grows when a stream needs more. Each chunk yielded is a new Buffer the caller owns. An empty
   * stream yields nothing (spec §8.1: an empty file has zero chunks).
   */
  async *chunks(source: AsyncIterable<Uint8Array> | Iterable<Uint8Array>): AsyncGenerator<Buffer> {
    if (this.#disposed) throw new Error("the chunker was disposed");
    let buf = Buffer.allocUnsafe(FIRST_BUFFER);
    /** The end of the bytes ever written into buf: what's wiped at the end. */
    let used = 0;
    let off = 0; // where the unchunked bytes start in buf
    let len = 0; // how many there are
    let pending: Uint8Array | null = null; // the part of the last piece that didn't fit
    const it =
      Symbol.asyncIterator in source
        ? source[Symbol.asyncIterator]()
        : (source as Iterable<Uint8Array>)[Symbol.iterator]();
    let done = false;
    try {
      for (;;) {
        // cut() needs MAX_CHUNK contiguous bytes: move what's left to the front when the space
        // behind it runs short. That happens about once per MAX_CHUNK, so each byte moves once.
        if (off + MAX_CHUNK > buf.length && off > 0) {
          buf.copyWithin(0, off, off + len);
          off = 0;
        }
        // Fill until a whole maximum chunk is held, or the stream ends.
        while (!done && len < MAX_CHUNK) {
          if (!pending) {
            let r: IteratorResult<Uint8Array>;
            try {
              r = await it.next();
            } catch (e) {
              done = true; // a failed iterator is finished: don't call its return()
              throw e;
            }
            if (r.done) {
              done = true;
              break;
            }
            pending = r.value;
          }
          if (off + len === buf.length && buf.length < 2 * MAX_CHUNK) {
            // A longer stream: move to the full-size buffer, wiping the small one.
            const big = Buffer.allocUnsafe(2 * MAX_CHUNK);
            buf.copy(big, 0, off, off + len);
            buf.fill(0, 0, used);
            buf = big;
            used = len;
            off = 0;
          }
          const room = buf.length - off - len;
          const take = Math.min(pending.length, room);
          buf.set(take === pending.length ? pending : pending.subarray(0, take), off + len);
          len += take;
          used = Math.max(used, off + len);
          pending = take === pending.length ? null : pending.subarray(take);
        }
        if (len === 0) return;
        // Not done means len ≥ MAX_CHUNK, which is all cut() can look at.
        const n = this.cut(buf, off, off + len);
        yield Buffer.from(buf.subarray(off, off + n));
        off += n;
        len -= n;
      }
    } finally {
      buf.fill(0, 0, used);
      if (!done) await (it as AsyncIterator<Uint8Array>).return?.();
    }
  }
}
