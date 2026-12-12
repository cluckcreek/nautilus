/**
 * Properties of the plaintext parsers: deterministic CBOR (spec §3), the vault body (§7.3),
 * vault.json (§7.1), recovery words (§5.4) and the strict text encodings (§3).
 */
import { wordlist } from "@scure/bip39/wordlists/english";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  cborDecode,
  cborEncode,
  emptyVaultBody,
  encodeVaultBody,
  FormatError,
  fromB64u,
  MAX_VAULT_JSON,
  MAX_VAULT_JSON_DEPTH,
  parseVaultBody,
  recoveryKeyToWords,
  SecretKey,
  toB64u,
  VaultDocument,
  wordsToRecoveryKey,
  type VaultBody,
} from "../../src/index.js";
import { cbor, encoding, recoveryWords, vaultBody, vaultJson } from "../../fuzz/targets.js";
import { vectorText } from "../helpers.js";

// ---- generators ----

const key = fc
  .string({ maxLength: 23 })
  .filter((k) => Buffer.byteLength(k) < 24 && k !== "__proto__");
/** Values the strict CBOR profile allows: safe integers, text, bytes, bool, null, arrays, maps. */
const { value: cborValue } = fc.letrec((tie) => ({
  value: fc.oneof(
    { depthSize: "small", withCrossShrink: true },
    fc.maxSafeInteger(),
    fc.string(),
    fc.uint8Array({ maxLength: 64 }).map((b) => new Uint8Array(b)),
    fc.boolean(),
    fc.constant(null),
    fc.array(tie("value"), { maxLength: 5 }),
    fc.dictionary(key, tie("value"), { maxKeys: 5 }).map((d) => ({ ...d })),
  ),
}));

const bytes = (n: number) =>
  fc.uint8Array({ minLength: n, maxLength: n }).map((b) => new Uint8Array(b));
const time = fc.nat({ max: 2 ** 40 });
const extra = fc.dictionary(
  key.filter(
    (k) =>
      ![
        "id",
        "name",
        "pub",
        "priv",
        "added",
        "revoked",
        "created",
        "expires",
        "folder",
        "v",
        "rev",
        "requires",
        "slots",
        "type",
        "devices",
        "fileRequests",
        "recoveryConfirmed",
      ].includes(k),
  ),
  cborValue,
  { maxKeys: 3 },
);
const device = fc
  .tuple(
    fc.record(
      { id: bytes(16), name: fc.string(), pub: bytes(32), added: time, revoked: time },
      { requiredKeys: ["id", "name", "pub", "added"] },
    ),
    extra,
  )
  .map(([d, x]) => ({ ...x, ...d }));
const fileRequest = fc
  .tuple(
    fc.record({
      id: bytes(16),
      pub: bytes(32),
      priv: bytes(32),
      created: time,
      expires: time,
      folder: fc.string(),
    }),
    extra,
  )
  .map(([r, x]) => ({ ...x, ...r }));
const slotRecord = fc
  .tuple(fc.record({ id: fc.string(), type: fc.string(), created: time }), extra)
  .map(([s, x]) => ({ ...x, ...s }));
const body: fc.Arbitrary<VaultBody> = fc
  .tuple(
    fc.record({
      rev: fc.integer({ min: 1, max: Number.MAX_SAFE_INTEGER }),
      requires: fc.array(fc.string(), { maxLength: 2 }),
      slots: fc.array(slotRecord, { maxLength: 3 }),
    }),
    fc.array(device, { maxLength: 4 }),
    fc.array(fileRequest, { maxLength: 3 }),
    fc.option(fc.string(), { nil: undefined }),
    extra,
  )
  .map(
    ([head, devices, fileRequests, recoveryConfirmed, x]) =>
      ({
        ...x,
        v: 1,
        ...head,
        devices,
        fileRequests,
        ...(recoveryConfirmed === undefined ? {} : { recoveryConfirmed }),
      }) as VaultBody,
  );

const b64u = (n: number) => bytes(n).map(toB64u);
const slotType = fc.constantFrom("passphrase", "recovery", "member-x25519", "future-kind");
const vaultDoc = fc
  .tuple(
    b64u(16),
    fc.string(),
    fc.uniqueArray(
      fc.record(
        { id: b64u(8), type: slotType, wrappedKey: b64u(75), note: fc.jsonValue() },
        { requiredKeys: ["id", "type", "wrappedKey"] },
      ),
      { minLength: 1, maxLength: 4, selector: (s) => s.id },
    ),
    b64u(40),
    fc.dictionary(
      fc
        .string()
        .filter(
          (k) =>
            ![
              "format",
              "version",
              "requires",
              "vaultId",
              "created",
              "keySlots",
              "body",
              "__proto__",
            ].includes(k),
        ),
      fc.jsonValue(),
      { maxKeys: 3 },
    ),
  )
  .map(([vaultId, created, keySlots, b, x]) => ({
    ...x,
    format: "nautilus-vault",
    version: 1,
    requires: [],
    vaultId,
    created,
    keySlots,
    body: b,
  }));

const recoveryKey = bytes(32);

// ---- properties ----

describe("CBOR properties", () => {
  it("decode(encode(x)) = x, and the encoding is the only one accepted", () => {
    fc.assert(
      fc.property(cborValue, (x) => {
        const enc = cborEncode(x);
        expect(cborDecode(enc)).toEqual(x);
        expect(cbor(enc)).toBe(true);
      }),
    );
  });

  it("arbitrary bytes, and single-byte corruptions of valid CBOR, give typed errors only", () => {
    fc.assert(fc.property(fc.uint8Array({ maxLength: 512 }), (b) => void cbor(Buffer.from(b))));
    fc.assert(
      fc.property(cborValue, fc.nat(), fc.integer({ min: 0, max: 255 }), (x, at, byte) => {
        const enc = cborEncode(x);
        if (enc.length === 0) return;
        enc[at % enc.length] = byte;
        cbor(enc);
      }),
    );
  });

  it("the reserved key __proto__ is refused by the writer and rejected by the reader", () => {
    const withProto = (v: unknown) => JSON.parse(`{"v":1,"__proto__":${JSON.stringify(v)}}`);
    for (const v of [1, null, [1], { devices: [] }]) {
      expect(() => cborEncode(withProto(v))).toThrow(/reserved/);
      // Hand-encoded: {"v": 1, "__proto__": v}, keys in deterministic order.
      const bytes = Buffer.concat([
        Buffer.from("a2617601695f5f70726f746f5f5f", "hex"),
        cborEncode(v),
      ]);
      expect(() => cborDecode(bytes)).toThrow(FormatError);
      expect(cbor(bytes)).toBe(false);
    }
  });

  it("deep nesting is rejected with a typed error, not a stack overflow", () => {
    for (const depth of [100, 10_000, 100_000]) {
      const arrays = Buffer.concat([Buffer.alloc(depth, 0x81), Buffer.from([0x00])]);
      const maps = Buffer.concat([Buffer.from("a16161".repeat(depth), "hex"), Buffer.from([0x00])]);
      cbor(arrays);
      cbor(maps);
    }
  });
});

describe("vault body properties", () => {
  it("parse(encode(b)) = b, unknown keys included (spec §7.3)", () => {
    fc.assert(
      fc.property(body, (b) => {
        const enc = encodeVaultBody(b);
        expect(parseVaultBody(enc)).toEqual(b);
        expect(vaultBody(enc)).toBe(true);
      }),
    );
  });

  it("recoveryConfirmed, when present, must be a text string (spec §7.3)", () => {
    for (const bad of [1, true, null, new Uint8Array(8), ["id"]]) {
      const enc = encodeVaultBody({ ...emptyVaultBody(), recoveryConfirmed: bad as never });
      expect(() => parseVaultBody(enc)).toThrow(FormatError);
    }
  });

  it("arbitrary CBOR values give typed errors only", () => {
    fc.assert(fc.property(cborValue, (x) => void vaultBody(cborEncode(x))));
    fc.assert(
      fc.property(body, fc.nat(), cborValue, (b, at, junk) => {
        // Replace one field of one record with an arbitrary value.
        const recs = [...b.devices, ...b.fileRequests, ...b.slots];
        if (!recs.length) return;
        const rec = recs[at % recs.length]!;
        const k = Object.keys(rec)[at % Object.keys(rec).length]!;
        rec[k] = junk;
        vaultBody(encodeVaultBody(b));
      }),
    );
  });
});

describe("vault.json properties", () => {
  it("parse then serialize keeps every field, known or not (spec §7.1)", () => {
    fc.assert(
      fc.property(vaultDoc, (d) => {
        const text = JSON.stringify(d);
        const doc = VaultDocument.parse(text);
        expect(JSON.parse(doc.serialize().toString())).toEqual(JSON.parse(text));
        expect(vaultJson(Buffer.from(text))).toBe(true);
      }),
    );
  });

  it("arbitrary JSON, and mutations of a valid document, give typed errors only", () => {
    fc.assert(
      fc.property(fc.jsonValue(), (j) => void vaultJson(Buffer.from(JSON.stringify(j) ?? ""))),
    );
    const base = JSON.parse(vectorText("vault.json"));
    const paths: (string | number)[][] = [];
    const walk = (v: unknown, p: (string | number)[]) => {
      paths.push(p);
      if (Array.isArray(v)) v.forEach((x, i) => walk(x, [...p, i]));
      else if (v && typeof v === "object")
        for (const [k, x] of Object.entries(v)) walk(x, [...p, k]);
    };
    walk(base, []);
    fc.assert(
      fc.property(
        fc.constantFrom(...paths.slice(1)),
        fc.oneof(fc.jsonValue(), fc.constant(undefined)),
        (path, v) => {
          const doc = structuredClone(base);
          let parent = doc;
          for (const k of path.slice(0, -1)) parent = parent[k];
          const last = path[path.length - 1]!;
          if (v === undefined) {
            if (Array.isArray(parent)) parent.splice(last as number, 1);
            else delete parent[last];
          } else parent[last] = v;
          vaultJson(Buffer.from(JSON.stringify(doc)));
        },
      ),
    );
  });

  it("values whose toString can't be called give typed errors (found by a 10,000-run property)", () => {
    const hostile: unknown[] = [
      { toString: null },
      { toString: 1 },
      { valueOf: null, toString: null },
    ];
    const base = JSON.parse(vectorText("vault.json"));
    const pass = base.keySlots.findIndex((s: { type: string }) => s.type === "passphrase");
    for (const h of hostile) {
      expect(vaultJson(Buffer.from(JSON.stringify({ ...base, version: h })))).toBe(false);
      const doc = structuredClone(base);
      doc.keySlots[pass].kdf.alg = h; // the document parses; reading the slot's kdf must not throw
      expect(() => vaultJson(Buffer.from(JSON.stringify(doc)))).not.toThrow();
      expect(vaultBody(cborEncode({ v: h }))).toBe(false);
    }
  });

  it("rejects a repeated key at any depth, however it is escaped (spec §7)", () => {
    const text = (v: string) => vectorText("vault.json").replace("{", () => `{"x":${v},`);
    for (const ok of [
      '{"a":{"a":1},"b":[{"a":1},{"a":1}]}',
      '["a","a",{"a":"a"}]',
      '{"a\\"":1,"a":"\\\\"}',
      '{"a":"{\\"a\\":1,","b":[]}',
    ])
      expect(() => VaultDocument.parse(text(ok))).not.toThrow();
    for (const bad of [
      '{"a":1,"a":1}',
      '{"a":1,"\\u0061":2}',
      '[[{"b":[],"a":{},"b":0}]]',
      '{"a":"}","a":1}',
      '{"a\\"":1,"b":[{"c":1}],"a\\"":2}',
    ])
      expect(() => VaultDocument.parse(text(bad))).toThrow(/repeats an object key/);
    // Any key, with any value.
    fc.assert(
      fc.property(fc.string(), fc.jsonValue(), (k, v) => {
        const key = JSON.stringify(k);
        const val = JSON.stringify(v);
        expect(() => VaultDocument.parse(text(`{${key}:${val}}`))).not.toThrow(/repeats/);
        expect(() => VaultDocument.parse(text(`{${key}:${val},${key}:0}`))).toThrow(/repeats/);
      }),
    );
  });

  it("arbitrary bytes give typed errors only", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 512 }), (b) => void vaultJson(Buffer.from(b))),
    );
  });

  it("enforces the size, depth and UTF-8 limits (spec §7)", () => {
    const base = JSON.parse(vectorText("vault.json"));
    const nested = (levels: number) =>
      Buffer.from(
        JSON.stringify({ ...base, deep: null }).replace(
          '"deep":null',
          `"deep":${"[".repeat(levels)}${"]".repeat(levels)}`,
        ),
      );
    // The top-level object is level 1, so `deep` may hold 31 levels of arrays.
    expect(vaultJson(nested(MAX_VAULT_JSON_DEPTH - 1))).toBe(true);
    for (const levels of [MAX_VAULT_JSON_DEPTH, 1_000, 100_000]) {
      expect(vaultJson(nested(levels))).toBe(false);
      expect(() => VaultDocument.parse(nested(levels))).toThrow(/deeper than 32/);
    }
    const big = Buffer.from(JSON.stringify({ ...base, pad: "x".repeat(MAX_VAULT_JSON) }));
    expect(() => VaultDocument.parse(big)).toThrow(FormatError);
    const badUtf8 = Buffer.concat([
      Buffer.from(vectorText("vault.json")).subarray(0, 1),
      Buffer.from([0xc3, 0x28]),
    ]);
    expect(() => VaultDocument.parse(badUtf8)).toThrow(/UTF-8/);
    const raw = Buffer.from(JSON.stringify({ ...base, note: "@@MARK@@" }));
    raw[raw.indexOf("@@MARK@@")] = 0xff;
    expect(() => VaultDocument.parse(raw)).toThrow(/UTF-8/);
  });
});

describe("recovery word properties", () => {
  it("any key round-trips through words, prefixes, case and spacing (spec §5.4)", () => {
    fc.assert(
      fc.property(
        recoveryKey,
        fc.boolean(),
        fc.boolean(),
        fc.constantFrom(" ", "  ", "\n", "\t "),
        (k, prefix, upper, sep) => {
          const key = SecretKey.from(k);
          try {
            let words = recoveryKeyToWords(key).split(" ");
            if (prefix) words = words.map((w) => w.slice(0, 4));
            let text = words.join(sep);
            if (upper) text = text.toUpperCase();
            const back = wordsToRecoveryKey(text);
            try {
              expect(back.equals(key)).toBe(true);
            } finally {
              back.dispose();
            }
            expect(recoveryWords(Buffer.from(text))).toBe(true);
          } finally {
            key.dispose();
          }
        },
      ),
    );
  });

  it("changing one word is caught or gives a different key, never the same one", () => {
    fc.assert(
      fc.property(recoveryKey, fc.nat({ max: 23 }), fc.nat({ max: 2047 }), (k, at, replacement) => {
        const key = SecretKey.from(k);
        try {
          const words = recoveryKeyToWords(key).split(" ");
          const alt = wordlist[replacement]!;
          if (alt === words[at]) return;
          words[at] = alt;
          let other: SecretKey;
          try {
            other = wordsToRecoveryKey(words.join(" "));
          } catch (e) {
            expect(e).toBeInstanceOf(FormatError);
            return;
          }
          try {
            expect(other.equals(key)).toBe(false);
          } finally {
            other.dispose();
          }
        } finally {
          key.dispose();
        }
      }),
    );
  });

  it("arbitrary text gives typed errors only", () => {
    fc.assert(
      fc.property(
        fc.string({ unit: "grapheme", maxLength: 300 }),
        (s) => void recoveryWords(Buffer.from(s)),
      ),
    );
  });
});

describe("encoding properties", () => {
  it("base64url round-trips and accepts only the canonical form (spec §3)", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 100 }), (b) => {
        expect(fromB64u(toB64u(b)).equals(Buffer.from(b))).toBe(true);
        expect(encoding(Buffer.from(toB64u(b)))).toBe(true);
      }),
    );
    fc.assert(fc.property(fc.string({ maxLength: 100 }), (s) => void encoding(Buffer.from(s))));
  });
});
