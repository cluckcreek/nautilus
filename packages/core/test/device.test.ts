import sodium from "sodium-native";
import { describe, expect, it } from "vitest";
import { devicePublicKey, generateDeviceKeyPair } from "../src/index.js";

describe("device key pair", () => {
  it("is an X25519 pair: the public key derives from the private key, and boxes open", () => {
    const a = generateDeviceKeyPair();
    const b = generateDeviceKeyPair();
    expect(a.pub).toHaveLength(32);
    expect(a.priv.bytes).toHaveLength(32);
    expect(devicePublicKey(a.priv).equals(a.pub)).toBe(true);
    expect(a.pub.equals(b.pub)).toBe(false);
    const msg = Buffer.from("hello");
    const nonce = Buffer.alloc(sodium.crypto_box_NONCEBYTES, 7);
    const box = Buffer.alloc(msg.length + sodium.crypto_box_MACBYTES);
    sodium.crypto_box_easy(box, msg, nonce, b.pub, a.priv.bytes);
    const out = Buffer.alloc(msg.length);
    expect(sodium.crypto_box_open_easy(out, box, nonce, a.pub, b.priv.bytes)).toBe(true);
    expect(out.toString()).toBe("hello");
  });
});
