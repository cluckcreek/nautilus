# Format v1 review record

M0 is complete only when this record shows a signed-off review of `v1.md` at a frozen tag, and
nightly fuzzing has passed 7 runs in a row.

| Field                      | Value                                                                                                                                         |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| Spec revision under review | _not yet frozen_ (tag `format-v1-rc1`). Review 1 read `v1.md` and the code at commit `467f491`.                                               |
| Reviewer(s)                | Review 1: Claude Opus 5.5 (AI model). This is not the independent sign-off the M0 gate asks for.                                              |
| Review dates               | Review 1: 2026-12-11                                                                                                                          |
| Outcome                    | Review 1: **changes requested**. All 13 findings have since been addressed (2026-12-12), but nobody has reviewed the changes. Not signed off. |

## Scope given to reviewers

1. Key hierarchy and KDF choices (§5), including the Argon2id bounds and the HKDF info strings.
2. Envelope construction and AAD binding (§6), including the check order in §6.2.
3. vault.json key slots and the passphrase-change and recovery flows (§7).
4. Chunk naming and the "no known-file confirmation" claim (§8.1, §2).
5. Whether §12 lists everything the bucket reveals.
6. Whether §14's evolution rules let shared vaults be added without a version change.

Review 1 also covered `@nautilus/core` (`src/crypto`, `src/format`, `src/vault`, `src/store`) and
the generator and verifier in `tools/format-vectors`.

## Findings

Severity: **High** breaks a guarantee §2 states. **Medium** is a real weakness, or a gap that is
cheap to fix now and expensive once the format is frozen. **Low** is a hardening or
specification gap. **Info** needs no change, but the authors should be aware of it.

| #   | Section                     | Finding                                                                                                                    | Severity | Resolution                                                                                |
| --- | --------------------------- | -------------------------------------------------------------------------------------------------------------------------- | -------- | ----------------------------------------------------------------------------------------- |
| 1   | §2, §8.1, §8.2, §12         | Pack record boundaries and chunk lengths are visible, so known-file confirmation and per-file sizes leak                   | High     | Fixed, with a stated residue: pack sizes (§2, §6.1, §8.1, §8.2, §12)                      |
| 2   | §7.1, §14                   | `requires` is not authenticated: an adversary can strip a feature name and downgrade older readers                         | Medium   | Fixed (§7.1, §7.3, §14)                                                                   |
| 3   | §2, §7.3, §7.4              | vault.json rollback can't be detected the way §2 says (ETag), and it reverses revocations and key changes                  | Medium   | Fixed (§2, §7.3, §7.5)                                                                    |
| 4   | §7.2, §7.4; `vault.ts`      | Two devices replacing the recovery key at once: one user's confirmed words silently stop working                           | Medium   | Fixed (§7.2)                                                                              |
| 5   | `verify.ts`                 | The verifier accepts truncated, non-zstd and oversized-window frames, and trailing bytes (its zstd errors arrive too late) | Medium   | Fixed                                                                                     |
| 6   | §5.3; `strength.ts`         | The app's passphrase minimum (zxcvbn score 3, from ~10⁸ guesses) is weak against the §2 adversary, who keeps vault.json    | Medium   | Fixed (§5.3)                                                                              |
| 7   | §7.2, §14                   | Rules for future slot types: slot fields are not bound, there is no key commitment, and members can't be removed           | Medium   | Fixed (§6.3, §7.4, §14.1). Removing members is now a requirement on shared vaults (§14.2) |
| 8   | §12                         | §12 leaves out what vault.json's plaintext reveals, and what compression and padding reveal                                | Low      | Fixed (§12); slot `created` moved into the body                                           |
| 9   | §5.3, §7; `vault.ts`        | The Argon2id bounds don't stop the DoS they're meant to stop: 4 GiB per slot, no limit on slot count                       | Low      | Fixed (§5.3, §7, §7.2)                                                                    |
| 10  | §3, §6.1, §7                | Underspecified parsing (JSON duplicates, integer range, zstd framing, bad slots) lets readers disagree                     | Low      | Fixed (§3, §6.1, §7, §7.2)                                                                |
| 11  | §15; `tools/format-vectors` | Vector coverage gaps, and a dead cycle check in the verifier                                                               | Low      | Fixed (§15)                                                                               |
| 12  | §15                         | The verifier is independent code but uses the same libraries as core. An independent cross-check passed (below)            | Info     | Fixed: `tools/format-vectors/crosscheck`, run in CI                                       |
| 13  | `core` memory hygiene       | Minor key- and secret-handling nits                                                                                        | Info     | Fixed, or documented where inherent                                                       |

The sections after "Resolutions" are Review 1 as written, and describe the spec and code before
these changes.

### Resolutions (2026-12-12)

Changed by Claude Opus 5.5, the same AI model that did Review 1, so a later reviewer should check
these as new work. v1 was not frozen and is changed in place: vaults made by earlier development
builds no longer open.

1. Packs store records without their two header bytes. Everything but key slots is padded by
   Padmé with a 1 KiB floor. A `nautilus/v1/chunker` subkey seeds the gear table. Three things
   to look at:
   - A pack's total size still shows, so a run that uploads one small file gives away its size to
     within 1 KiB or about 6%. §2 and §12 now say so. Padding whole packs would hide more.
   - Range requests show record positions to whoever sees requests, such as AWS (§12).
   - The chunker itself arrives in M1. Only its key and gear table exist and have vectors. How
     its design stands against ePrint 2025/558 should be reviewed when it is written.
2. The body repeats `requires`. Readers refuse unknown names in it, and lists that differ.
3. The body has `rev`, and lists the slots. Every write reseals it. Devices keep an anchor of
   vault ID, `rev` and body hash. The desktop app stores it and refuses an older or different
   document until the user accepts it. A first-time device can't detect a rollback.
4. Replacing a slot fails with `SlotReplacedError` if another device replaced it first. The crash
   harness has a scenario for it, which fails if the check is removed.
5. The verifier walks the zstd frame itself and decompresses synchronously with Node's zstd, not
   core's binding. Each row of the table below is now a vector. While adding them: core took a
   lone skippable frame for an empty payload. It now rejects it.
6. The app requires zxcvbn score 4 and suggests six random words (66 bits).
7. Slot binding names include the type. §14.1 sets rules for new slot types: bind every field and
   commit to the key. The project decided that a removed member must not be able to read new
   backups. §14.2 makes that a requirement: members never get the VK, and each removal starts a
   new key epoch. v1 itself gained one rule for it: devices re-read `vault.json` before and during
   every run (§7.4). Core has no backup runs until M1, so nothing implements that rule yet. Please
   check that §14.2 can really be added through `requires`, since that can't be fixed after the
   freeze.
8. §12 lists all of it. Writers may skip compression. The app has no setting for that yet.
9. The maximum is 1 GiB and `opslimit` 10, with at most 8 slots each of type passphrase and
   recovery. Core refuses to use over half the device's memory, and checks the size of
   `vault.json` before downloading it.
10. The spec settles each point, with vectors.
11. New files `cbor.json`, `vault-variants.json` and `trees.json`, and malformed packs in
    `pack.json`. The verifier checks for cycles. Core has no pack or tree reader until M1, so
    only the verifier and the cross-check run those cases today.
12. `pnpm vectors:crosscheck` is a third reader, in Python. Only zstd is shared (libzstd).
13. All five points: three code fixes, decompression buffers wiped, and a comment on what can't be.

### 1. Pack record boundaries and chunk lengths are visible (High)

§2 promises **no known-file confirmation**, and §12 says the adversary does not learn "the number
of files, per-file sizes". §8.2 says "the pack's bytes reveal nothing about chunk boundaries". This
does not hold:

- **Record starts are marked in cleartext.** Every record is a full envelope, so it begins with
  the plaintext bytes `01 10` or `01 11` (`envelope.ts:108-109`). In random ciphertext a given
  2-byte pair turns up about once per 32 KiB. I built a pack of five incompressible chunks
  (2.3 MB). It held 68 candidate `01 1x` positions, and all five true record starts were among
  them. An adversary who predicts a sequence of record lengths can check each predicted offset.
  A false match there has probability about 2⁻¹⁵, so a few chunks confirm a file with
  overwhelming confidence.
- **Record lengths give away payload lengths.** Chunks are padded to 64 bytes (§6.1), and real
  data is mostly incompressible, so record length = payload length rounded up to 64, plus 42.
- **The chunker is unkeyed.** §8.1 makes FastCDC non-normative, and neither it nor the design
  keys the gear table. Boundaries are therefore a public function of the file's content. An
  adversary holding a candidate file computes its chunk lengths exactly, which gives them its
  record lengths, and checks the pack.
- **Small files are a single chunk.** A file under 256 KiB is one record, so its size leaks to
  within 64 bytes. With the boundaries visible, the record count per pack also approximates how
  many new files the run backed up.

Keying the chunker is necessary but not sufficient. _Breaking and Fixing Content-Defined
Chunking_ (Truong, Merz, Scarlata, Günther, Paterson; IACR ePrint 2025/558, RWC 2025) recovers
the chunking key of Borg, Restic, Tarsnap, Bupstash and Duplicacy from observed chunk lengths,
then performs file-confirmation attacks.

**Recommendation** (the pack layout is part of the format, so decide this before freezing):

1. Store records in packs without the 2-byte header. The trailer already authenticates each
   record's type, so the reader can rebuild the header for the AAD. A pack body then looks
   uniformly random. Alternatively, encrypt the whole record region as one stream.
2. Make a keyed chunker normative-in-spirit: a subkey `nautilus/v1/chunker` that seeds the gear
   table. Pick a construction that addresses ePrint 2025/558. That paper's fixes include
   padding chunks, or randomising boundaries after chunking, rather than relying on the key
   alone.
3. Pad chunk envelopes with a length-hiding scheme (for example Padmé, or power-of-two buckets
   below 1 MiB), at least for single-chunk files.
4. Then rewrite §2 item 2 and §12 to say exactly what remains: pack sizes, upload volumes, and,
   if residual boundary leakage is accepted, that too.

### 2. `requires` is not authenticated (Medium)

`requires` is plaintext JSON outside every AEAD. §7.1 and §14 rely on it so that later revisions
can "add things old readers can't safely ignore". An adversary who can write the bucket can
delete a feature name. An old reader then opens a vault that uses semantics it doesn't know, and
writes to it. That is a downgrade, not just denial of service: a future feature could change how
keys or objects must be handled. Unknown top-level fields have the same weakness: §7.1 preserves
them, but nothing authenticates them.

**Recommendation:** Put `requires` inside the vault body as well, for example
`"requires": [* tstr]` in `vault-body`. Readers MUST refuse when the two lists differ, or when
the body's list contains an unknown name. Add a rule to §14 that security-relevant additions go in
the body or another authenticated place, never in the plaintext JSON alone. This has to be in v1
before any reader ships. Readers that don't check it can never be made to check it later.

### 3. vault.json rollback can't be detected as §2 says (Medium)

§2 says readers detect rollback using "local state (last-seen snapshots and `vault.json` ETag)".
For `vault.json` that can't work. A rolled-back copy gets a fresh ETag (or its old one), and both
look the same as a legitimate update from another device. Nothing in the body is monotonic.
Rolling back `vault.json`, or splicing an old `body` into the current document (the body is not
bound to the slot list), quietly:

- removes a device's `revoked` mark,
- restores an old passphrase slot, which matters after a user changes a passphrase they believe
  leaked,
- restores an old recovery slot, which undoes "replace recovery key",
- restores expired or deleted file requests.

The core keeps no local state: `openVault` and the desktop app accept whatever `vault.json` they
find, including one for a different `vaultId`.

**Recommendation:** Add `"rev": uint` to `vault-body`. Every update increments it. Each device
stores `(vaultId, highest rev seen)` and refuses or warns when `rev` goes down or `vaultId`
changes. Bind the slot list to the body, for example a body field listing the `(id, type)` of
every slot. Readers then also detect a body spliced into a different slot list, and slots
removed or replaced outside Nautilus. Correct §2 to describe the mechanism that is actually used.

### 4. Concurrent recovery-key replacement discards confirmed words (Medium)

`newRecoveryKey().confirm` (`vault.ts:398-417`) calls `withSlotsReplaced("recovery", slot)`. When
the write loses a race, the retry re-applies that change to the newer document. This is
idempotent, as §7.4 requires, but not safe: it overwrites a recovery slot that another device
wrote in the meantime. I reproduced it with `MemoryStore`:

```
B confirms its new words               -> B: recoveryConfirmed = true
A confirms its new words (412, retry)  -> A's slot replaces B's
B's confirmed words                    -> AuthError
B after re-unlock                      -> recoveryConfirmed = true (A's slot)
```

B's user wrote down and confirmed words that no longer open the vault, and no device will ever
tell them. `changePassphrase` (`vault.ts:434-447`) has the same race. That is less harmful, since
the same person usually knows both passphrases.

**Recommendation:** Make replacements compare-and-swap on the slot being replaced. Record the
recovery slot id(s) when `newRecoveryKey` is called. In `apply`, throw if the document no longer
holds exactly those slots, and show the user "the recovery key was changed on another device".
Do the same for the passphrase slot. In §7.2/§7.4, state that a replacement is conditional on
the replaced slot still being present.

### 5. The verifier accepts malformed zstd frames (Medium)

`decompressBounded` in `verify.ts:169-190` uses a `DecompressStream` and assumes its errors arrive
synchronously, inside `write()`/`end()`. Most don't: they are emitted after the function has
returned. Tested results:

| Body (flag bit 0 set)                      | core         | verifier                 |
| ------------------------------------------ | ------------ | ------------------------ |
| valid frame                                | 10 000 bytes | 10 000 bytes             |
| truncated frame                            | FormatError  | **returns 0 bytes**      |
| not a zstd frame                           | FormatError  | **returns 0 bytes**      |
| valid frame + trailing bytes               | FormatError  | **returns 10 000 bytes** |
| 100-byte frame asking for a 128 MiB window | FormatError  | **returns 0 bytes**      |

The "lock bomb" vector passes only because its output limit is checked inside the `data` handler.
§15's claim that the vectors are checked by a "separately written verifier" is therefore weaker
than it looks. The verifier would accept a core that mis-handles any of these cases, so the
verifier is no evidence that core handles them correctly.

**Recommendation:** Decompress synchronously in the verifier, as core does with
`binding.DCtx`, or use a different zstd implementation. Add negative vectors for each row above
(see finding 10 for the trailing-bytes rule).

### 6. The app's passphrase minimum is weak against the §2 adversary (Medium)

The passphrase slot can be attacked offline by anyone who ever read the bucket. §2 also says a
passphrase change does not revoke that adversary's copy. Passphrase entropy is therefore the
confidentiality bound of every vault that isn't attacked through the recovery key. The desktop
app accepts zxcvbn score 3 (`apps/desktop/src/renderer/strength.ts:12`). zxcvbn gives score 3 to
estimates from 10⁸ up to 10¹⁰ guesses. At the writer default (256 MiB, about 1 s on the user's
machine), a single modern GPU manages, by rough order of magnitude, a few hundred guesses per
second. 10⁸ guesses then take days, and a small cluster does better. Devices under 4 GiB of RAM
use 128 MiB, which halves the cost.

**Recommendation:** Require score 4 (10¹⁰ guesses or more), or better, offer a generated
diceware-style passphrase of at least 5–6 words as the default. State the attack model briefly in
§5.3 (non-normative), so independent clients choose a similar minimum.

### 7. Rules future slot types will need, before shared vaults use §14 (Medium)

§14 lets new slot types and envelope types be added without a version change. Three properties of
v1 constrain what those additions can safely do. The rules belong in the frozen text, because
readers can't be retrofitted.

- **Slot fields aren't bound.** A `0x01` envelope's AAD binds only `keyslot/<id>`. Passphrase
  slots are safe by accident, because a changed `kdf` gives a different KEK and the unwrap fails.
  A `member-x25519` slot's `recipient`, and any other new field, is unauthenticated unless its
  design binds it. §14 should say: a new slot type MUST bind every field that affects how the
  slot is used into its KEK derivation or its AAD. A slot with nothing to bind should at least
  bind its type, for example `keyslot/<type>/<id>`, which is cheap to adopt now.
- **No key commitment.** XChaCha20-Poly1305 is not key-committing. With a ciphertext the
  attacker controls, they can make it decrypt under several keys (partitioning-oracle and
  "invisible salamanders" attacks). That is harmless in v1. Each object has exactly one
  legitimate key, the chunk-ID check commits chunks, and an offline attack on the passphrase
  slot is already possible. It stops being harmless once one ciphertext is opened by several
  parties, as with member slots or share-bucket objects. Those designs should add a commitment,
  for example storing `HASH(key = KEK, "nautilus/v1/commit")` in the slot or using a committing
  AEAD transform.
- **Members can't be removed.** A member slot gives that person the VK, and so every subkey, for
  good. v1 has no VK rotation (§2). "Remove a member from a shared vault" therefore can't be
  enforced cryptographically. Confirm that the shared-vault design accepts this, or reserve the
  mechanism now: an epoch number in the envelope or AAD, or per-epoch VKs listed in the body.
  Otherwise "added without a version change" (scope item 6) may hold for adding members but not
  for removing them.

### 8. §12 is incomplete (Low)

Beyond what §12 lists, an adversary learns:

- **From vault.json's plaintext:** the vault creation time; the number and types of slots; each
  slot's `created` time, which dates the last passphrase change and recovery-key replacement; the
  KDF parameters, where 128 MiB means a device with under 4 GiB of RAM created that slot (§5.3
  calibration); and the body's size in 1 KiB steps, which roughly gives the number of devices
  and file requests.
- **Compressibility.** Chunks and metadata are compressed before encryption, so an object's size
  reveals how compressible its contents are. If an adversary can get content into a backed-up
  file next to a secret (a downloaded file, a synced document), the classic CRIME-style
  compression oracle applies across backup runs.
- **Tree page sizes,** at 64-byte granularity, approximate how many entries a directory has and
  how long their names are.
- Finding 1's chunk lengths and record counts, unless that finding is fixed.

**Recommendation:** List these in §12. Consider dropping slot `created`, or moving it into the
body. Consider allowing writers to skip compression for chunks from folders the user marks
sensitive.

### 9. The Argon2id bounds don't stop the DoS they're meant to stop (Low)

§5.3 says the bounds stop "a tampered `vault.json` from making a device hang or exhaust memory".
The maximum (4 GiB, `opslimit` 16) will exhaust memory on many laptops. Nothing limits how many
passphrase slots a reader tries: a 2 MiB `vault.json` holds thousands, and `#unlock`
(`vault.ts:284-328`) runs Argon2id for every one. Separately, `S3Store.get` reads a whole object
into memory before any size check, so the 2 MiB limit is enforced only after the download
(`s3-store.ts:79-88`).

**Recommendation:** Lower the maximum to what writers can actually produce. Calibration never
exceeds 256 MiB, so a 1 GiB cap with `opslimit` ≤ 10 leaves room. Let readers also refuse a
`memlimit` above about half the device's RAM. Bound the number of slots of one type that a reader
tries (say 8). Check `ContentLength` (or use a `Range` request) before downloading `vault.json`.

### 10. Underspecified parsing lets readers disagree (Low)

None of these gives an attacker a forgery, because everything that matters is authenticated.
They do mean two conforming readers can see different documents, which the spec should rule out
before freezing:

- **JSON duplicate keys.** §7 is silent. `JSON.parse` takes the last value, and other parsers take
  the first or reject. An adversary could give two clients different `body` values. Require
  readers to reject duplicate keys.
- **CBOR integer range.** The spec allows any `uint` up to 2⁶⁴−1. Core rejects anything above
  2⁵³−1 (`allowBigInt: false` and the safe-integer check in `cbor.ts`), while the verifier
  accepts it. Either restrict the format to 2⁵³−1, which is plenty for every field, or require
  readers to accept the full range.
- **zstd framing.** §6.1 says "a ZSTD frame". Core also rejects trailing bytes and concatenated
  frames. Say exactly one frame, with no skippable frames, no dictionary ID, and nothing after it.
- **A bad slot among several.** When one slot of the requested type is malformed (out-of-bounds
  KDF), core skips it and tries the next. The verifier throws, because `passphraseKek` runs
  outside its `try` (`verify.ts:303-306`). Say which behaviour is required. Skipping fits §7.2
  better.
- **`__proto__`.** §3 says readers MUST reject this key. Core does; the verifier doesn't.

### 11. Vector coverage gaps, and a dead check in the verifier (Low)

§15 says an implementation is correct only if it "passes all of them, including the negative
cases", and that the vectors cover "every construction". The negative set covers the envelope
only. It is missing:

- **vault.json:** out-of-bounds KDF (this check is hard-coded in `verify.ts`, not in the
  vectors), unknown `requires`, a `vaultId` changed in the JSON, a duplicate slot id, a
  non-canonical b64u, BOM, over 2 MiB, depth over 32, a key-slot payload that isn't 32 bytes.
- **CBOR strictness:** non-shortest integers, unsorted or duplicate keys, floats, tags,
  indefinite lengths, `__proto__`, `"v": 2`.
- **AAD binding of the header:** an envelope whose type byte was changed to another type the
  reader expects. It must fail with AuthError, which proves the type byte is authenticated.
- **zstd:** see finding 5.
- **Trees and packs:** out-of-order or duplicate names, `.`/`..`/`/`/NUL, a self-referencing
  tree, overlapping records, a record running into the trailer.

In the verifier, `readTree` checks `seen` but never adds to it, and doesn't descend into `dir`
entries (`verify.ts:324-367`). The "refers to itself" rule of §9 is therefore not checked at all.

### 12. The verifier shares libraries with core (Info)

`generate.ts`, `verify.ts` and core all use sodium-native, cborg, zstd-napi, @scure/bip39 and Node's
`hkdfSync`. The canonical-CBOR check is the same in all three: decode with cborg, re-encode with
cborg's RFC 8949 options, compare. A library bug, or a mismatch between the spec and a library's
parameter conventions, would go unnoticed.

As part of this review I checked every vector using code from other libraries:

- Python `hashlib` for BLAKE2b, SHA-256 and the BIP-39 words and checksum;
- pyca/cryptography for HKDF and ChaCha20-Poly1305, with a pure-Python HChaCha20 for XChaCha;
- a small hand-written strict CBOR reader in Python;
- OpenSSL's Argon2id through Node 26's `crypto.argon2Sync`.

All checks passed: subkeys, recovery KEK, BIP-39, chunk IDs, NFKC, the Argon2id KEKs, both key
slots, the body, every pack record, the trailer, the index and the snapshot. The bodies are also
canonical CBOR. This confirms the libsodium parameter mapping (`memlimit / 1024` KiB, `p = 1`)
and the AAD layout as written in §4–§6.

**Recommendation:** Commit a cross-check like this one to `tools/format-vectors` and run it in
CI, so the "independent" claim is also true at the library level.

### 13. Memory hygiene nits (Info)

- `wordsToRecoveryKey` puts the word it rejected in the error message (`recovery.ts:26`). That
  message crosses IPC to the renderer and may end up in logs.
- `PendingRecoveryKey.matches` compares keys with `Buffer.equals`, which is not constant-time
  (`vault.ts:177`). It only compares local data, so the risk is negligible. Use
  `sodium_memcmp`, as `SecretKey.equals` does.
- When an unwrapped key is not 32 bytes, `#unlock` throws without wiping `vkBytes`
  (`vault.ts:309`).
- Payloads decompressed in `zstdDecompressBounded` leave copies in `out` and `parts` that are not
  wiped. This doesn't matter for key slots today, because writers never compress them.
- JS strings (passphrases, recovery words) and OpenSSL's internal copies in `hkdfSync` can't be
  wiped. This is inherent; the class comment in `secret.ts` could say so.

## Checked and found sound

- **AEAD and nonces.** XChaCha20-Poly1305 with fresh 192-bit random nonces: no nonce-reuse risk
  at any realistic volume.
- **AAD.** It is unambiguous (fixed-length fields, then a u16-length-prefixed name) and binds the
  version, type, vault ID and binding name. Swapping objects, moving them between names, or
  moving them between vaults fails with AuthError.
- **§6.2 check order.** Nothing is decompressed or parsed before the AEAD check. Padding is
  checked after it, so there is no padding oracle. Core enforces the zstd window limit before
  allocating; a 100-byte frame asking for 128 MiB was rejected.
- **Keys.** HKDF-SHA256 with distinct `info` strings over a uniformly random VK. KEKs are used
  only for type `0x01`, and data and meta keys are separate. The recovery KEK uses its own
  label.
- **Chunk IDs.** Keyed BLAKE2b over `type ‖ payload`, and the hash is checked after decryption,
  which also commits chunk ciphertexts to their key. Finding 1 is about lengths, not IDs.
- **Recovery key.** 256 bits, BIP-39 checksum verified. Every English word is unique in its
  first 4 letters (checked). Prefix expansion and normalisation behave the same in core and the
  verifier.
- **Argon2id.** Argon2id v1.3 with NFKC normalisation, a fresh salt for every slot write, bounds
  checked before deriving, and parameters bound to the slot implicitly through the KEK.
- **Encodings.** Strict b64u. Strict, round-trip-checked deterministic CBOR, with `__proto__`
  rejected in core.
- **Conditional writes.** Lost-response handling compares the whole document byte for byte, and
  every write contains fresh randomness, so that comparison is sound. `#update` refuses to write
  key material into a document whose body doesn't open under its own meta key, or whose
  `vaultId` has changed.
- **Immutable objects.** They are accepted on 412 only when the SHA-256 matches.
- **Key memory.** Keys live in sodium secure memory or in mlock'd buffers and are zeroed on
  dispose. The desktop app keeps the VK in the core utility process and refuses to store
  secrets with Linux's `basic_text` backend.
