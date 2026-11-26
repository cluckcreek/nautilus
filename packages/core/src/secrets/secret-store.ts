/**
 * Device-local secret storage. @nautilus/core only defines the interface; the desktop app
 * implements it with Electron safeStorage (OS keychain), so core stays Electron-free.
 */
export interface SecretStore {
  get(name: SecretName): Promise<Uint8Array | null>;
  set(name: SecretName, value: Uint8Array): Promise<void>;
  delete(name: SecretName): Promise<void>;
}

export const SecretNames = {
  /** JSON {accessKeyId, secretAccessKey} for this device's IAM user. */
  AwsCredentials: "aws-credentials",
  /** This device's X25519 private key (pairing, LAN sync). */
  DeviceKey: "device-x25519",
  /** The VK, only when the user opts into "Back up without asking". */
  UnattendedVaultKey: "unattended-vk",
} as const;
export type SecretName = (typeof SecretNames)[keyof typeof SecretNames];

/** For tests. */
export class MemorySecretStore implements SecretStore {
  readonly #values = new Map<SecretName, Buffer>();
  async get(name: SecretName) {
    const v = this.#values.get(name);
    return v ? Buffer.from(v) : null;
  }
  async set(name: SecretName, value: Uint8Array) {
    this.#values.set(name, Buffer.from(value));
  }
  async delete(name: SecretName) {
    this.#values.get(name)?.fill(0);
    this.#values.delete(name);
  }
}
