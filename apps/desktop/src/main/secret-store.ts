import { access, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { safeStorage } from "electron";
import type { SecretName, SecretStore } from "@nautilus/core";

/**
 * SecretStore over Electron safeStorage: each secret is a file encrypted with a key the OS
 * keychain holds (Keychain on macOS, DPAPI on Windows, libsecret or KWallet on Linux).
 */
export class SafeStorageSecretStore implements SecretStore {
  constructor(readonly dir: string) {}

  /**
   * Why secrets can't be stored safely on this machine, or null if they can. On Linux without a
   * keyring, Electron falls back to a hard-coded key ("basic_text"), which protects nothing.
   * Call after app "ready".
   */
  static async problem(): Promise<string | null> {
    if (!(await safeStorage.isAsyncEncryptionAvailable()))
      return "This computer's keychain isn't available, so Nautilus can't store your AWS key safely.";
    if (process.platform === "linux") {
      const backend = safeStorage.getSelectedStorageBackend();
      if (backend === "basic_text" || backend === "unknown")
        return (
          "Nautilus needs a system keyring to store your AWS key safely, and none was found. " +
          "Install and unlock GNOME Keyring or KWallet (any Secret Service provider), then " +
          "restart Nautilus."
        );
    }
    return null;
  }

  #path(name: SecretName) {
    return join(this.dir, `${name}.bin`);
  }

  /** Whether the secret is stored, without decrypting it. */
  async has(name: SecretName): Promise<boolean> {
    try {
      await access(this.#path(name));
      return true;
    } catch {
      return false;
    }
  }

  async get(name: SecretName): Promise<Uint8Array | null> {
    let enc: Buffer;
    try {
      enc = await readFile(this.#path(name));
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw e;
    }
    const { result, shouldReEncrypt } = await safeStorage.decryptStringAsync(enc);
    const value = Buffer.from(result, "base64");
    // The keychain rotated its key: store the secret under the new one.
    if (shouldReEncrypt) await this.set(name, value);
    return value;
  }

  async set(name: SecretName, value: Uint8Array): Promise<void> {
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    const enc = await safeStorage.encryptStringAsync(Buffer.from(value).toString("base64"));
    const tmp = `${this.#path(name)}.tmp`;
    await writeFile(tmp, enc, { mode: 0o600 });
    await rename(tmp, this.#path(name));
  }

  async delete(name: SecretName): Promise<void> {
    await rm(this.#path(name), { force: true });
  }
}
