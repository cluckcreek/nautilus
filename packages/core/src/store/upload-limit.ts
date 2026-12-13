/**
 * An upload bandwidth cap (M1-21): a token bucket shared by every upload of a store. The rate can
 * change at any time, and takes effect at the next slice an upload sends.
 */

/** How much an upload sends at a time. The cap is kept to within about one slice. */
export const UPLOAD_SLICE = 64 * 1024;

export interface UploadLimitOptions {
  /** Clock and sleep, for tests. */
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

const realSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

export class UploadLimit {
  #rate = 0;
  #tokens = 0;
  #last: number;
  readonly #now: () => number;
  readonly #sleep: (ms: number) => Promise<void>;

  constructor(bytesPerSecond = 0, o: UploadLimitOptions = {}) {
    this.#now = o.now ?? Date.now;
    this.#sleep = o.sleep ?? realSleep;
    this.#last = this.#now();
    this.bytesPerSecond = bytesPerSecond;
  }

  /** Bytes per second; 0 means no limit. */
  get bytesPerSecond(): number {
    return this.#rate;
  }

  set bytesPerSecond(rate: number) {
    if (!Number.isFinite(rate) || rate < 0) throw new RangeError("a rate is 0 or more bytes/s");
    this.#refill();
    this.#rate = rate;
    // No burst at the old rate's allowance: what's saved is cut to the new rate's burst.
    this.#tokens = Math.min(this.#tokens, this.#burst);
  }

  /** Most bytes sent at once after a quiet spell: a second's worth, and at least one slice. */
  get #burst(): number {
    return Math.max(this.#rate, UPLOAD_SLICE);
  }

  #refill(): void {
    const now = this.#now();
    if (this.#rate > 0)
      this.#tokens = Math.min(this.#burst, this.#tokens + ((now - this.#last) * this.#rate) / 1000);
    this.#last = now;
  }

  /** Waits until `n` more bytes (at most one slice) may be sent. */
  async take(n: number, signal?: AbortSignal): Promise<void> {
    for (;;) {
      signal?.throwIfAborted();
      if (this.#rate === 0) return;
      this.#refill();
      if (this.#tokens >= n) {
        this.#tokens -= n;
        return;
      }
      // Wait for the shortfall, but look again at least every second: the rate may change.
      await this.#sleep(Math.min(1000, Math.ceil(((n - this.#tokens) * 1000) / this.#rate)));
    }
  }
}
