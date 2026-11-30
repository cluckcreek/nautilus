import sodium from "sodium-native";
import { SecretKey } from "./secret.js";

/** This device's X25519 key pair, for LAN pairing and peer authentication (design doc, Sync). */
export interface DeviceKeyPair {
  pub: Buffer;
  priv: SecretKey;
}

export function generateDeviceKeyPair(): DeviceKeyPair {
  const pub = Buffer.alloc(sodium.crypto_box_PUBLICKEYBYTES);
  const priv = SecretKey.random(sodium.crypto_box_SECRETKEYBYTES); // secure memory, overwritten below
  sodium.crypto_box_keypair(pub, priv.bytes);
  return { pub, priv };
}

/** The public half of a stored private key. */
export function devicePublicKey(priv: SecretKey): Buffer {
  const pub = Buffer.alloc(sodium.crypto_box_PUBLICKEYBYTES);
  sodium.crypto_scalarmult_base(pub, priv.bytes);
  return pub;
}
