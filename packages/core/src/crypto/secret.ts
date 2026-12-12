import sodium from "sodium-native";
import { NautilusError } from "../errors.js";

// In sodium-native 4 but missing from @types/sodium-native. Zeroes, unmaps, and detaches the
// buffer's ArrayBuffer, so a stale reference sees zero bytes rather than freed memory.
const sodiumFree = (sodium as unknown as { sodium_free(buf: Buffer): void }).sodium_free;
const { sodium_mlock: mlock, sodium_munlock: munlock } = sodium as unknown as {
  sodium_mlock(buf: Buffer): void;
  sodium_munlock(buf: Buffer): void;
};

/**
 * Where key material lives:
 * - `sodium`: libsodium secure memory (guard pages, canary, mlock, excluded from core dumps).
 * - `locked-heap`: a zeroed buffer of its own (never pooled), locked into RAM with mlock where
 *   the OS allows. Electron needs this: its V8 memory cage forbids buffers that point outside
 *   the V8 heap, which is what sodium_malloc returns ("failed to create a n-api buffer").
 * Either way, dispose() zeroes the bytes.
 */
export type SecureMemory = "sodium" | "locked-heap";

function detect(): SecureMemory {
  try {
    sodiumFree(sodium.sodium_malloc(1));
    return "sodium";
  } catch {
    return "locked-heap";
  }
}
let mode: SecureMemory = detect();

/** How this process holds keys. */
export const secureMemory = (): SecureMemory => mode;

/** @internal Tests only: run the locked-heap path in plain Node. */
export function setSecureMemoryForTests(m: SecureMemory): void {
  mode = m;
}

/** @internal A buffer for key material; release it with secureFree. */
export function secureAlloc(length: number): Buffer {
  if (mode === "sodium") return sodium.sodium_malloc(length);
  const buf = Buffer.alloc(length);
  try {
    mlock(buf);
  } catch {
    // RLIMIT_MEMLOCK reached: the key still works, it may just be swapped out.
  }
  return buf;
}

/** @internal Zeroes and releases a secureAlloc buffer. */
export function secureFree(buf: Buffer): void {
  sodium.sodium_memzero(buf);
  if (mode === "sodium") {
    try {
      sodiumFree(buf);
      return;
    } catch {
      // Allocated before a test switched modes.
    }
  }
  try {
    munlock(buf);
  } catch {
    // Never locked.
  }
}

/**
 * Key material in secure memory (see SecureMemory: libsodium's guarded pages in Node, a locked
 * heap buffer in Electron). Call `dispose()` when done: it zeroes and frees the memory. Each key holds
 * several pages that garbage collection releases too late, so a process that makes many keys
 * without disposing them runs out of mappings (about 16k keys on Linux defaults). Keys live only in the Node
 * process that runs the engine and must never be sent to a renderer.
 *
 * What this can't cover: JavaScript strings (passphrases, recovery words) are immutable and stay
 * in the heap until garbage collected, and OpenSSL's copies inside hkdfSync are its own to wipe.
 */
export class SecretKey {
  #buf: Buffer | null;

  private constructor(buf: Buffer) {
    this.#buf = buf;
  }

  /** Fresh random key. */
  static random(length = 32): SecretKey {
    const buf = secureAlloc(length);
    sodium.randombytes_buf(buf);
    return new SecretKey(buf);
  }

  /** Copy `bytes` into secure memory. The caller should zero its own copy afterwards. */
  static from(bytes: Uint8Array): SecretKey {
    const buf = secureAlloc(bytes.length);
    buf.set(bytes);
    return new SecretKey(buf);
  }

  /** Copy `bytes` into secure memory, then zero `bytes`. */
  static take(bytes: Buffer): SecretKey {
    const key = SecretKey.from(bytes);
    sodium.sodium_memzero(bytes);
    return key;
  }

  get bytes(): Buffer {
    if (!this.#buf) throw new NautilusError("key used after dispose");
    return this.#buf;
  }

  get length(): number {
    return this.bytes.length;
  }

  get disposed(): boolean {
    return this.#buf === null;
  }

  equals(other: SecretKey): boolean {
    return this.length === other.length && sodium.sodium_memcmp(this.bytes, other.bytes);
  }

  dispose(): void {
    if (this.#buf) {
      secureFree(this.#buf);
      this.#buf = null;
    }
  }
}

export function randomBytes(length: number): Buffer {
  const buf = Buffer.alloc(length);
  sodium.randombytes_buf(buf);
  return buf;
}

export function wipe(buf: Buffer): void {
  sodium.sodium_memzero(buf);
}
