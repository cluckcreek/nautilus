# Format v1 review record

M0 is complete only when this record shows a signed-off review of `v1.md` at a frozen tag, and
nightly fuzzing has passed 7 runs in a row.

| Field                      | Value                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Spec revision under review | _not yet frozen_ (tag `format-v1-rc1`). Review 1 read `v1.md` and the code at commit `467f491`. Review 2 read commit `e226ec0`, Review 3 commit `7b5d90e`, Review 4 commit `a637b04`, Review 5 commit `9f35385`.                                                                                                                                                                                                                                                                                                                             |
| Reviewer(s)                | Reviews 1–5: Claude Opus 5.5 (AI model), which also wrote the fixes. None is the independent sign-off the M0 gate asks for.                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Review dates               | Review 1: 2026-12-11. Reviews 2–5: 2026-12-12                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Outcome                    | Review 1: **changes requested**; all 13 findings were addressed on 2026-12-12. Review 2: **changes requested**; all 14 new findings (14–27) were addressed the same day. Review 3: **changes requested**; all 9 new findings (28–36) were addressed the same day. Review 4: **changes requested**; both new findings (37, 38) were addressed the same day. Review 5: **no new findings**. M1 follow-ups (2026-12-13): findings 39 and 40, fixed in the spec without a breaking change. Not signed off: v1 still needs an independent review. |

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

The sections after "Resolutions (2026-12-12)", up to "Review 2", are Review 1 as written, and describe the spec
and code before these changes. "Review 2" checks the changes and adds findings 14 to 27, "Review 3" adds 28 to 36, and "Review 4" adds 37 and 38. "Review 5" at the end found nothing new.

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

## Review 2 (2026-12-12)

Second pass, by Claude Opus 5.5: the same AI model that did Review 1 and wrote the fixes. It is not
an independent review, and not the sign-off the M0 gate asks for. It read `v1.md`, `@nautilus/core`
(`src/crypto`, `src/format`, `src/vault`, `src/store`), `tools/format-vectors` (generator, verifier,
Python cross-check) and the parts of the desktop app that use the anchor and the recovery key, all
at commit `e226ec0`.

**Outcome: changes requested. Don't freeze v1 yet.** The fixes do what their resolutions say, and no
v1 key, nonce or AEAD misuse was found. But findings 14 to 17, 21 and 23 to 25 change the format or
what readers must reject, and old readers can't pick that up later. Finding 14 answers the question
in resolution 7: removing members **can't** be added through `requires` as v1 stands.

"Reproduced" below means a script run against this commit showed the result. The scripts were
temporary and are not in the repository.

### Status of the Review 1 findings

| #   | Status       | Remaining                                                                             |
| --- | ------------ | ------------------------------------------------------------------------------------- |
| 1   | Mostly fixed | Pack sizes still give the exact record count (15). The chunker is underspecified (22) |
| 2   | Fixed for v1 | Not against someone who holds the meta key, as a future member would (14)             |
| 3   | Partly fixed | `rev` catches a plain rollback, but not a fork (16). Slot contents are unchecked (17) |
| 4   | Fixed        | A related case, a write whose outcome is unknown, is open (18)                        |
| 5   | Fixed        | –                                                                                     |
| 6   | Fixed        | –                                                                                     |
| 7   | Partly fixed | §14.1 is sound. §14.2 can't be met (14)                                               |
| 8   | Mostly fixed | Exact record count (15) and deduplication (19) are missing from §12                   |
| 9   | Fixed        | –                                                                                     |
| 10  | Mostly fixed | zstd windows in core (20), CBOR limits (24), JSON numbers (25)                        |
| 11  | Mostly fixed | Pack gaps (23) and tree fields (26)                                                   |
| 12  | Fixed        | –                                                                                     |
| 13  | Fixed        | A few new nits (27)                                                                   |

### New findings

Severities are as defined above. "Format" says whether the fix changes what is stored or what
readers must accept, and so has to land before the freeze.

| #   | Section                       | Finding                                                                                      | Severity | Format | Resolution                 |
| --- | ----------------------------- | -------------------------------------------------------------------------------------------- | -------- | ------ | -------------------------- |
| 14  | §5.2, §7.3, §14.2             | Anyone with the meta key can forge `vault.json`, so a removed member can undo their removal  | Medium   | Yes    | Fixed (§5.2, §7.3, §14.2)  |
| 15  | §6.1, §8.2, §12               | A pack's size gives away exactly how many records it holds                                   | Medium   | Yes    | Fixed (§6.1)               |
| 16  | §7.5; `vault.ts`              | A rollback goes unnoticed once another device has written on top of it                       | Medium   | Yes    | Fixed (§7.5)               |
| 17  | §7.3; `vault.ts`              | The body doesn't cover slot contents: a ruined recovery slot still shows as confirmed        | Medium   | Yes    | Fixed (§7.3)               |
| 18  | §7.4; `vault.ts`, desktop app | A slot replacement that landed but reported an error leaves the user trusting dead words     | Medium   | No     | Fixed (§7.4)               |
| 19  | §2, §12                       | Deduplication lets an adversary who can plant a file test whether the vault already holds it | Low      | No     | Documented (§2, §8.1, §12) |
| 20  | §6.2; `zstd.ts`               | Core skips the zstd window limit when a frame declares its content size                      | Low      | No     | Fixed (§6.2)               |
| 21  | §6.3, §9                      | A file's chunk list must fit in one tree page, which limits files to about 120 GiB           | Medium   | Yes    | Fixed (§6.3, §9.1, §11.1)  |
| 22  | §8.1                          | The chunker isn't specified well enough for two writers to cut the same chunks               | Low      | No     | Fixed (§8.1)               |
| 23  | §2, §8.2; verifier            | Bytes inserted between a pack's last record and its trailer are accepted                     | Low      | Yes    | Fixed (§2, §8.2)           |
| 24  | §3; `cbor.ts`                 | CBOR has no nesting limit, and core fails on valid arrays of more than about 125 000 items   | Low      | Yes    | Fixed (§3)                 |
| 25  | §7.1; `vault-document.ts`     | Core changes numbers in unknown `vault.json` fields when it rewrites the file                | Low      | Yes    | Fixed (§7)                 |
| 26  | §9, §15; verifier             | The verifier and the cross-check accept malformed tree entries                               | Low      | No     | Fixed (§9)                 |
| 27  | Several                       | Smaller points                                                                               | Info     | No     | Fixed                      |

### Resolutions of Review 2 (2026-12-12)

Again changed by Claude Opus 5.5, so again new work for a later reviewer to check. v1 is changed in
place once more, and vaults made by earlier development builds no longer open.

14. Type `0x02` has its own subkey, `nautilus/v1/body`. §14.2 says members never get it, and that a
    device may use old keys for up to 5 minutes, or longer if it is shown an old file.
15. The 40 bytes of nonce and tag count towards the padded length, so every record is a multiple of
    1024 bytes. The verifier checks that for the vector pack.
16. `history` holds the hashes of the last 64 bodies. A device refuses a document whose history
    doesn't contain the body it last saw, and asks the user when the history doesn't reach back far
    enough.
17. `slot-ref` has a hash of the whole slot, as deterministic CBOR. A damaged slot doesn't stop the
    vault from opening, but is never counted as confirmed. The app says which secret is affected and
    offers a new recovery key. It can't change the passphrase yet, so for that it only warns.
18. After any failure that doesn't prove a refusal, core re-reads `vault.json` and sends the same
    bytes again. If it still can't tell, it throws `OutcomeUnknownError`. Cancelling a new recovery
    key first finds out which words work, or lands a write that the lost one can't follow. The app
    tells the user to keep both sets until then. `history` also shows when a lost write had landed
    and another device has written since, so changes are no longer applied twice. The crash harness
    has a scenario for giving up, and a new fault: a request that arrives late.
19. §12 lists it, and §8.1 lets writers store content again instead of deduplicating. The app has no
    setting for that yet.
20. Core reads the window from the frame header. There are vectors with and without a content size.
21. Files of more than 4096 chunks use `chunkLists`, which name chunks of the new type `0x12`.
22. §8.1 gives the chunker as pseudocode, with vectors of cut points that three implementations
    agree on. Core still has no chunker until M1. Its design against ePrint 2025/558 remains to be
    reviewed then.
23. Records must fill the pack up to its trailer, and a pack needs at least one.
24. At most 32 levels. Core checks values before it encodes them, too, so it can't write what readers
    must reject.
25. Only plain integers. Because slots are hashed as CBOR, §7 also rules out long object keys,
    `__proto__` and unpaired surrogates in `vault.json`.
26. Both readers check every field, with 28 new rejected trees and 23 new rejected bodies.
27. All seven points. Updates of one `UnlockedVault` now run one at a time, and the core process sends
    its newest anchor with every reply, failed ones included.

### 14. A removed member can forge vault.json (Medium)

This doesn't affect v1 as it is used today, where everyone with the meta key also has the VK. It
breaks the plan for shared vaults, and can't be repaired after the freeze.

§14.2 gives members the epoch-0 subkeys, because they need the meta key to read existing snapshots
and indexes. But v1 readers authenticate the vault body, and through it `requires`, `slots`, `rev`
and device revocations, with that same meta key. A removed member who can still write to the bucket
can therefore:

1. open the last epoch-0 body and drop the new name from `requires`, there and in the JSON;
2. set `rev` above the current one, and seal the result with the epoch-0 meta key.

Every v1 device accepts it. The anchor doesn't help, since `rev` went up. The device goes on writing
with epoch-0 keys, which the removed member has, so they can read the new backups. That is what
§14.2 says must not happen, in the case it says epochs are for (AWS access not yet revoked). The
"Old keys can still forge" rule leaves this to the later design, but the devices that are fooled are
v1 readers, which no later design can change.

Reproduced with core, using only `keys.meta` to write:

```
v1 device, after the removal       -> UnsupportedError (requires "epochs")
v1 device, after the forged file   -> unlocks, with its anchor; updateBody succeeds
```

**Recommendation:** Give type `0x02` its own subkey, for example `nautilus/v1/vault`, used for
nothing else, and say in §14.2 that members never get it. If members need something from the body,
the owner publishes a copy in another object. Also say in §14.2 that a device may use the old keys
for up to 5 minutes after a removal (§7.4), and that a device which hasn't yet seen the removal can
still be shown the older, genuine file.

### 15. A pack's size reveals its exact record count (Medium)

§12 says the number of chunks shows only "to within about 20 in a small pack, and about 6% in a
large one", and that the adversary doesn't learn "the exact number" of files. The count is in fact
exact.

Every chunk's padded plaintext is a multiple of 1024 bytes, since `g` is a power of two and at least 1024. Each record adds a 24-byte nonce and a 16-byte tag, and `trailerLen` is in the clear. So

```
(pack size − 4 − trailerLen) mod 1024 = 40 · n mod 1024
```

which gives `n` modulo 128, and the trailer's length settles the rest. With packs built by core, of
1 to 1500 records, this recovered `n` in 300 of 300. The pack in `pack.json` leaves 120 = 40 · 3,
and it has 3 records.

By the letter of §2 item 1 ("learns only what §12 lists") this breaks a guarantee. It is rated
Medium because it sharpens a count that §12 already gives roughly. It does help an adversary
checking a candidate file against a small run: they learn the number of chunks as well as the total
size.

**Recommendation:** Count the 40 bytes of overhead in the padded length, so that a whole record is a
multiple of `g`: round `L + 40` up, then subtract 40. Every record is then a multiple of 1024 bytes
and the remainder is always 0, at no extra cost. The trailer's length still gives the rough count
§12 describes. Add a vector that checks the record lengths.

### 16. A rollback becomes invisible once another device writes on it (Medium)

`rev` is a counter, not a history. It shows that a document is older, but not that it descends from
the one a device saw. An adversary can restore the file from before a change, and wait for a device
that never saw the change to write on top of it. When `rev` passes the first device's anchor, that
device accepts the fork without a word. Reproduced:

```
A changes the passphrase (rev 2); the adversary restores rev 1
A reopens                          -> RollbackError
B, which last saw rev 1, writes twice (rev 3)
A reopens with the OLD passphrase  -> unlocks, no error
A reopens with the new passphrase  -> AuthError
```

So the attack of finding 3 still works on vaults with two or more devices: it brings back an old
passphrase, an old recovery key or a revoked device. An open session on A accepts the fork too. The
existing test "refuses a different document with the same rev, and accepts later ones" asserts this
behaviour, while the comment on `RollbackError` (`errors.ts:30-33`) claims to catch any document
that is "not the successor".

**Recommendation:** Put the recent history in the body, for example `"history": [* bstr .size 32]`:
HASH of the body envelopes of the last 64 revisions, newest first. That costs about 2 KiB. A reader
whose anchor has a lower `rev` then checks that the history holds its hash at that position, and
treats a mismatch as a rollback. If the anchor is older than the history, the reader can't tell, and
should say so. This needs finding 14's fix too, or whoever has the meta key can write any history.

### 17. Slot contents aren't covered by the body (Medium)

§7.3 says check 3 catches slots "replaced by someone without the VK". It compares only `id` and
`type`. Anyone who can write the bucket can change a slot's `wrappedKey` or `kdf` and keep its `id`,
and no check notices unless that slot is used. Nor does the anchor, which hashes only the body.

Reproduced: flip one bit in the recovery slot of a vault whose key is confirmed, then unlock with
the passphrase and the saved anchor. It unlocks, `recoveryConfirmed` is `true`, and later writes
keep the broken slot. The words give **AuthError**. The user finds out on the day they need them. An
adversary could also delete the whole bucket, but that is noticed, and other copies can be made in
time. This is silent, and the app states the opposite. Accidental damage would look the same.

**Recommendation:** Add to `slot-ref` a hash of the slot, for example HASH of the deterministic CBOR
encoding of its JSON object (which needs finding 25's rule on numbers). This also covers slot types
a reader doesn't know. On a mismatch, a reader should still open the vault, but tell the user, not
count the slot as confirmed, and offer to replace it.

### 18. A replacement that landed but reported an error (Medium)

`#update` re-reads `vault.json` only after a `ConflictError` (`vault.ts:632-639`). A timeout, a
dropped connection or a 5xx surfaces as an error even though the PUT may have landed. Core copes if
the caller retries in the same session, and has a test for that. It doesn't cope if the user gives
up:

```
confirm(new words)     -> "socket hang up" (the write had landed)
user presses Cancel    -> discard(), whose comment says "the old recovery key stays in place"
old words              -> AuthError; only the new words work
```

The user has just been told that the replacement failed, so they may well throw the new words away
and keep the old sheet. `App.tsx:49-52` does exactly this sequence. `changePassphrase` has the same
gap. The AWS SDK's own retries make it rare: they turn most lost responses into a 412, which is
handled.

**Recommendation:** In §7.4, extend the re-read rule from "after any 412" to any failure that
doesn't prove the write was refused. In core, re-read before reporting the error. If that fails too,
throw a distinct error saying the outcome is unknown, and have the app tell the user to keep both
sets of words until it has checked. Add a crash-harness scenario for giving up.

### 19. Deduplication is a confirmation channel (Low)

Identical chunks are stored once per vault (§8.1). An adversary who can get a file into a backed-up
folder (a mail attachment, a shared folder) and can watch upload volumes learns whether the vault
already held that content: a large file that adds almost nothing to the next run was already there.
Keyed chunk IDs and hidden boundaries don't prevent this, because the user's own device does the
comparison. §2 item 2 and §12 don't mention it, though §12 does list the compression attack, which
needs the same adversary.

**Recommendation:** List it in §12, and qualify §2 item 2. Folders the user marks as sensitive
(§6.1) could also be left out of deduplication, for example with a per-folder chunk-ID key. Decide
on that together with the setting for compression.

### 20. Core skips the zstd window limit for some frames (Low)

libzstd doesn't apply `windowLogMax` when a frame declares its content size and all of it fits in
the output buffer: it then decompresses in a single pass, without allocating a window. So core
accepts frames that §6.2 step 6 says readers MUST reject, and that the verifier does reject. This
body holds one byte and asks for a 128 MiB window, where a snapshot allows 1 MiB:

```
28b52ffd 80 88 01000000 090000 41     core: accepted    verifier: FormatError
```

Nothing large is allocated, so this is a disagreement between readers, not a denial of service. The
vectors miss it because their frames declare no content size.

**Recommendation:** Read the window from the frame header in `zstdDecompressBounded`, next to the
existing dictionary check, and reject it there. Add the frame above as a vector.

### 21. The largest file v1 can store is about 120 GiB (Medium)

This isn't a cryptographic problem, but it is cheap to fix now and needs a format change later. A
file's `chunks` list sits inside its tree entry, an entry can't be split across pages, and a page's
payload is at most 4 MiB (§6.3, §9). At 34 bytes per ID, that is about 123 000 chunks, or about 120
GiB at the 1 MiB average. Disk images and video archives exceed that. Raising the average for large
files would help, up to 8 MiB a chunk, but costs deduplication. Adding another field later would
need a `requires` name, since v1 readers must reject a file entry without `chunks`.

**Recommendation:** Add a second form for long lists, for example `"chunkPages": [+ bstr .size 32]`,
naming chunks that each hold a list of chunk IDs, with exactly one of the two fields required. Do
the same for journal ops (§11.1), or say what limits them.

### 22. The chunker is underspecified (Low)

§8.1 says every device should use the same chunker, or identical files won't deduplicate, and then
gives the sizes and the gear table only. FastCDC also needs the rolling update (shift left or
right), the two masks, the normalization level, the point where the mask changes, and whether the
bytes skipped before the minimum enter the hash. Two implementations that follow §8.1 will cut
different chunks. Readers don't depend on it, so this doesn't block the freeze.

**Recommendation:** When the chunker lands in M1, specify it as pseudocode and add vectors of cut
points. Review it against ePrint 2025/558 then, as resolution 1 says. A later change of parameters
should also say how devices agree on them.

### 23. Bytes can be inserted into a pack (Low)

§2 item 3 promises that any modification of an object is detected when it is read. §8.2 lets records
have gaps between them. Anyone can insert bytes between the last record and the trailer: every
offset stays right, and the trailer is found from the end. Reproduced: the verifier reads all 3
chunks of the vector pack with 5000 random bytes inserted there. No content is affected. The weekly
checksum comparison (§13) would notice, but a reader rebuilding the index wouldn't.

**Recommendation:** Require the first record to start at offset 0, each next one where the last
ended, and the last one to end where the trailer starts. Add vectors for a gap in each place. Say in
§2 that a range read checks only the record it fetched.

### 24. CBOR nesting and long arrays (Low)

- **No nesting limit.** §7 limits JSON nesting to 32 levels, but §3 sets no limit for CBOR. Readers
  stop wherever their stack ends. Core throws an untyped `RangeError` instead of **FormatError** for
  some depths (seen at 4000), because `checkValues` and the re-encoding recurse outside the `try`
  (`cbor.ts:47-50`). Only someone with the vault's keys can produce such input.
- **Valid long arrays fail.** `checkNoReservedKeys` uses `stack.push(...x)` (`cbor.ts:18`), which
  passes every item as an argument. An array of 130 000 items, a 4.2 MiB body, throws `RangeError`;
  125 000 works. The limits of §6.3 allow such arrays in journal entries, pack trailers and index
  files. The file would be written by another implementation, or not at all, since encoding fails
  the same way.

**Recommendation:** Set a CBOR nesting limit in §3 (32 is plenty), with vectors on both sides of it.
Replace the spread with a loop, and turn any error from the checks into **FormatError**.

### 25. Unknown JSON numbers don't survive a rewrite (Low)

§7.1 says writers MUST keep unknown fields unchanged. Core rewrites through `JSON.parse` and
`JSON.stringify`, which round numbers to doubles. Reproduced: after one update,
`12345678901234567890` became `12345678901234567000`, `1e999` became `null` and `1.0` became `1`. v1
has no such fields, but a later slot type could, and an old device would then damage it.

**Recommendation:** Require every number in `vault.json` to be an integer between −(2⁵³−1) and
2⁵³−1, written without a fraction or exponent, as §3 does for CBOR. Readers reject others. Larger
values go in strings.

### 26. The verifier accepts malformed tree entries (Low)

`readTree` accepts a file entry with no `mode` or `mtime`, a `mode` over 0o7777, 2 × 10⁹
nanoseconds, a `size` of −5, and chunk IDs that are 3 bytes long or integers. All break §3 or §9.
The Python reader checks even less: it ignores `id`, `mode` and `mtime`. Neither reader checks the
fields of `devices` and `fileRequests` in the vault body, though core does. There are no vectors for
any of these, so a core tree reader written in M1 could get them wrong and still pass everything.

**Recommendation:** Add rejected cases to `trees.json` and `vault-variants.json`, and the checks to
both readers. Do it before the M1 tree reader is written.

### 27. Smaller points (Info)

- **§6.1, wrong threshold.** Steps stay at 1 KiB up to 32 KiB, not 16 KiB: for `L` from 16384 to
  32767, `E = 14` and `S = 4`, so `g = 1024`. The formula, the code and the vectors agree; the
  sentence and the comment at `envelope.ts:59` don't.
- **`confirmRecovery` doesn't compare keys.** `recoverySlotFor` checks that the words open a slot,
  but not that it holds this vault's VK. A slot holding 32 other bytes was confirmed. Only someone
  who knows the recovery key can make one. Compare with the VK, in constant time.
- **`lock()` keeps the decrypted body,** including the private keys of file requests. After
  `lock()`, `vault.body` still returns them. `sealEnvelope` also wipes its plaintext only for key
  slots, and the output of `encodeVaultBody` is never wiped.
- **The anchor can go backwards.** If two updates overlap on one `UnlockedVault` and the first one's
  response arrives last, `commit` puts the older document back in memory. In a test, `anchor.rev`
  went from 3 to 2. The next update repairs it, but the app may have saved the lower value. Queue
  updates, or never commit a lower `rev`.
- **The desktop app can miss an anchor.** If unlocking succeeds but registering the device fails,
  `unlocked()` throws (`apps/desktop/src/core/index.ts:86-91`), so `remember()` never runs. The core
  process meanwhile keeps the vault open.
- **Accepting a change accepts any change.** `acceptVaultChange` deletes the anchor, so the next
  unlock takes whatever is there, even a different vault. It should accept only the document the
  user was asked about, by its vault ID, `rev` and hash.
- **Revoking a device isn't cryptographic.** A revoked device still has the VK, and stops only
  because §7.4 tells it to. §2 says this about changing the passphrase, and should say it about
  devices too.

### Checked in Review 2 and found sound

- **Pack records.** Leaving out the two header bytes loses nothing. The reader rebuilds them, both
  are in the AAD, and a wrong `type` fails with AuthError.
- **Padding.** The formula never produces padding that the reader's limit rejects: it is at most `g`
  bytes, and `g` is at most 1024 or 1/16 of the padded length. All three implementations agree.
- **Gear table and chunker key.** Separate subkey and label; the vectors match in all three readers.
- **Slot replacement.** Comparing and swapping on the slot IDs holds up under races, retries in the
  same session, and a stale open session.
- **`requires` and `slots`.** Without the meta key, neither can be changed without a reader noticing.
  Every write reseals both. An old body with the same slots can still be spliced in; only the anchor
  catches that.
- **Argon2id limits.** Checked before any derivation, along with the slot count. `vault.json`'s size
  is checked before its body is downloaded.
- **Suggested passphrase.** Drawn uniformly from a CSPRNG: 6 × 11 = 66 bits.
- **The verifier is independent.** It has its own JSON reader and zstd frame parser, and shares no
  code with core or the generator. The Python reader matches the spec's construction too.

**Runs.** `vectors:verify` 202/202, `vectors:crosscheck` 213/213, and the `core` and
`format-vectors` tests 258 passed, 1 skipped. I also compared core and the verifier on randomly
mutated input: 300 000 zstd frames, 600 000 CBOR items and 400 000 `vault.json` documents. The only
disagreement was finding 20. Not run: the desktop tests, the crash harness, the fuzzers, and
anything against real S3.

## Review 3 (2026-12-12)

Third pass, by Claude Opus 5.5, which did Reviews 1 and 2 and wrote their fixes. It is not an
independent review, and not the sign-off the M0 gate asks for. It read `v1.md`, `@nautilus/core`,
`tools/format-vectors`, the crash harness and the desktop app at commit `7b5d90e`. This time it also
read the sections nobody has implemented yet (§8.3, §9–§11) as a writer of M1 and M2 would.

**Outcome: changes requested. Don't freeze v1 yet.** The fixes for 14–27 hold up, and again no key,
nonce or AEAD misuse was found. But two core functions don't keep the promises Review 2 added (28,
29), and several rules that a backup and restore client will depend on are missing (30, 31, 33).
Findings 30, 31, 32 and 35 change what readers or writers must do, so they belong in v1.

"Reproduced" means a script run against this commit showed the result. The scripts were temporary.

### Status of the Review 2 findings

All fourteen are fixed as their resolutions say. Two of the new mechanisms have a gap: cancelling a
new recovery key (18; see 28) and rewriting `vault.json` (25; see 29).

### New findings

| #   | Section                 | Finding                                                                                              | Severity | Format | Resolution           |
| --- | ----------------------- | ---------------------------------------------------------------------------------------------------- | -------- | ------ | -------------------- |
| 28  | §7.4; `vault.ts`        | Cancelling while a confirm is still running says the old words work, when the new ones replaced them | Medium   | No     | Fixed                |
| 29  | §7; `vault-document.ts` | Core can write a `vault.json` larger than 2 MiB, which no reader will open                           | Medium   | No     | Fixed                |
| 30  | §8.3                    | Index files that a crashed prune left behind come back into use once their superseder is gone        | Medium   | Yes    | Fixed (§8.3)         |
| 31  | §9, §10, §11.1          | Nothing says how to restore names and paths safely: `..\`, case collisions and symlinks              | Medium   | Yes    | Fixed (§9.2, §11.1)  |
| 32  | §6.2, §7.2; `vault.ts`  | A key slot's `wrappedKey` may be of any length, so one slot can be made to open under many keys      | Low      | Yes    | Fixed (§7.2)         |
| 33  | §10, §11.4              | A run that sleeps past its lock's expiry can commit a snapshot whose packs prune has deleted         | Low      | Yes    | Fixed (§10, §11.4)   |
| 34  | §7.5; desktop app       | The app can save an older anchor over a newer one                                                    | Low      | No     | Fixed                |
| 35  | §11.1, §11.2, §11.3     | Device IDs and sequence numbers appear twice, and nothing says they must agree                       | Low      | Yes    | Fixed (§11.1, §11.2) |
| 36  | Several                 | Smaller points                                                                                       | Info     | No     | Fixed (§7.2)         |

### Resolutions of Review 3 (2026-12-12)

Changed by Claude Opus 5.5 again, so new work for a later reviewer to check.

28. A confirm counts as unsettled from before it sends anything, so a `cancel` meanwhile queues
    behind it and reports what happened. A test runs the two together, and fails without the fix.
29. `serialize` writes compact JSON when indenting would pass 2 MiB, and refuses with FormatError,
    having sent nothing, if even that is too large.
30. §8.3 makes `supersedes` carry over names that still exist, and has a run check that a pack
    exists before it relies on an index entry for it. Nothing reads index files yet (M1).
31. New §9.2 on restoring and syncing safely. §11.1 applies the rules for names to each part of an
    op's path. Nothing restores yet (M1).
32. Readers skip a slot whose `wrappedKey` isn't 106 bytes, before running its KDF. A new vector holds
    a genuine wrap padded to 170 bytes, and all three readers reject it.
33. §11.4 has the check before committing and before deleting, and §10's commit rule refers to it.
34. Main saves anchors one at a time, only for the bucket they came from, and never to a lower
    revision unless the user accepted that document. The core process locks a vault that finishes
    unlocking after the bucket was changed.
35. Readers reject a payload whose `device` or `seq` differs from its key, and §11.2 says what the
    audit chain can't show.
36. `confirmRecovery` throws the new SlotDamagedError, and the app suggests a new recovery key. A
    cancel refused because of a rollback tells the user to keep both sets of words and lock the
    vault.

### 28. Cancelling during a confirm gives the wrong answer (Medium)

`PendingRecoveryKey.cancel()` assumes nothing is in flight unless an earlier `confirm` has _failed_.
A `confirm` that is still waiting for S3 hasn't marked itself unsettled yet. So a `cancel` that runs
meanwhile skips the check, returns `{ replaced: false }` and wipes the new key, and then the confirm
lands. **Reproduced:** calling `confirm(words)` and `cancel()` together gave
`{ replaced: false }`, after which the old words gave AuthError and only the new ones opened the
vault. The user is told to keep words that no longer work, and the words that do are gone.

The desktop app disables Cancel while a confirm runs, so it can't hit this today. But the API exists
to tell the truth here, and a CLI or a later screen would hit it. Fix: mark the write unsettled
_before_ sending it. Updates of one vault already run one at a time, so `cancel`'s settling write
then queues behind the confirm and sees its result.

### 29. A rewrite can produce a vault.json nobody can open (Medium)

Readers reject a `vault.json` over 2 MiB, and §7 says writers MUST NOT produce one. Core doesn't
check. It also pretty-prints, so a document that was under the limit can grow past it when
rewritten. **Reproduced:** a 1.4 MB document with an unknown field holding 700 000 zeros was
rewritten by an ordinary `updateBody` as 4.9 MB, and from then on every `openVault` failed with
FormatError. Someone who can write the bucket can already delete the file. But here an honest device
breaks the vault while reporting success, and the anchors then point at a document no device can
open. Fix: check the serialized size, and the body's payload limit, before sending, and refuse with
FormatError having written nothing.

### 30. Superseded index files can come back (Medium)

§8.3 counts an index file only if no _present_ file names it in `supersedes`. Suppose prune writes
N, which supersedes O1 and O2, and crashes after deleting only O1. N keeps O2 hidden. A later prune
compacts N into M and lists N in M's `supersedes`, but not O2, so once N is deleted O2 counts again.
Its entries can point at packs that prune has since removed. A backup then deduplicates against
chunks that don't exist, and commits a snapshot that can't be restored. That breaks §10's promise
that a snapshot that exists is complete, and nobody notices until a restore. Someone who can write
the bucket can do the same on purpose by putting back an old index file. That is more than deleting
data, because it makes new backups incomplete without any sign.

Fix: a file that compacts others MUST also list in `supersedes` every name those files list that
still exists. And before a run relies on an index entry to skip uploading a chunk, it MUST know that
the pack exists, for example from one listing of `packs/` per run.

### 31. Restoring names and paths isn't specified (Medium)

§9 forbids `/`, NUL, `.` and `..` in a name, which is enough on Linux. It doesn't say what a restore
does on systems with other rules. A file named `..\..\x`, legal on Linux and easy to plant (say, in
an archive the user unpacks), becomes a path traversal when restored on Windows. `CON`, `a:b` and
names ending in a dot or space have other effects there. On case-insensitive or Unicode-normalizing
systems (macOS, Windows), the entries `A` (a symlink to `/etc`) and `a/passwd` (a file) end up
writing through the symlink, which is how CVE-2021-21300 attacked Git. Sync ops (§11.1) carry whole
`/`-separated paths with no rule on their parts, and `root.path` (§10) is absolute. The format is
what tells every future restore and sync client what it may trust, so the rule belongs here, even
though nothing restores yet.

Fix: add a section on restoring. Each part of an op path follows the rules for a name. A restore MUST
NOT create anything outside the folder it restores into, MUST NOT follow a symlink while creating or
writing a file, and MUST refuse or rename names the target system can't hold as one component, or
that collide with another name there. It restores to a folder the user picks, and uses `root.path`
only as a suggestion.

### 32. Key slots of any length (Low)

A passphrase slot's `wrappedKey` must hold a 32-byte VK, so a genuine one is always 106 bytes. Core
decrypts any length, up to the 2 MiB of the document. **Reproduced:** a slot with 100 000 extra
bytes was decrypted and failed only at authentication. XChaCha20-Poly1305 doesn't commit to its key,
and a long enough ciphertext can be built that authenticates under many chosen keys (Len, Grubbs and
Ristenpart, _Partitioning Oracle Attacks_, USENIX Security 2021). §14.1 sets this aside for v1
because each slot has one legitimate key. But the bucket writer chooses the ciphertext. Whether an
unlock then fails at the slot or at the body gives a signal, both in the error the user sees and in
what the device does next, that the attacker can use to test many passphrases at once. With the KDF
parameters also theirs to choose, that is cheaper than guessing offline. The reader doesn't need to
accept anything but 106 bytes. Fix: a slot whose `wrappedKey` isn't exactly 106 bytes is malformed
(§7.2), skipped before any KDF runs. Add a vector.

### 33. A sleeping run can outlive its lock (Low)

A backup holds a shared lock that it refreshes every 5 minutes. If the laptop sleeps for more than 40
minutes during a run, the lock counts as expired, prune can take its exclusive lock and delete the
run's packs, which nothing references yet, and the backup then wakes and commits a snapshot that
refers to them. §10's commit rule doesn't help, since the packs did exist when they were written.
The same goes for prune. Fix: before committing a snapshot, and before each batch of deletions, a
process MUST check that its lock object still exists and hasn't expired by its own clock. Otherwise
it gives up the run, or checks again that everything it depends on exists.

### 34. The app can save an older anchor (Low)

Main saves the anchor from each core reply. Replies are handled concurrently, and each save reads
the config file, changes it and writes it back. A lock that arrives during an update gets a reply
with the older `rev`, and its save can finish last. §7.5 says that overlapping updates MUST NOT move
the anchor back. Core keeps to that, but the app doesn't. The core process also handles calls
concurrently, so an unlock of one bucket that finishes after the user has switched to another can
open the first bucket's vault and save its anchor under the second. Fix: save anchors one at a time,
never to a lower `rev` of the same vault, and only for the bucket the call was made against.

### 35. Fields repeated in the S3 key (Low)

Journal entries carry `device` and `seq` both in the payload and in their S3 key, audit segments do
the same, and search manifests carry `device`. The binding name authenticates the key, so the copy
in the payload only matters to a buggy or hostile key holder, but two readers can still disagree on
which to believe. Fix: readers MUST reject a payload whose `device` or `seq` differs from its key,
and an audit segment whose first entry's `seq` isn't the one in its key. Also say that the audit
chain can't show that newer segments were deleted. Only the device that wrote them can tell, from
its own records.

### 36. Smaller points (Info)

- `confirmRecovery` succeeds with words that open a damaged slot, but `recoveryConfirmed` then stays
  false. The user is told nothing. It should say that the slot is damaged and offer a new key.
- If a confirm's outcome is unknown and `vault.json` is then refused as rolled back, `cancel` throws
  RollbackError every time, and the app keeps showing the words screen. Locking ends that (and says
  "unknown"). The words screen should explain it.

### Checked in Review 3 and found sound

- **History and anchors.** `descendsFrom` matches §7.5 at every distance from 0 to 65, and the
  accepted document is matched by vault ID and body hash. Accepting doesn't skip the vault ID check
  for any other document.
- **Retries.** A resend uses the same bytes and condition. A settling write in `cancel` can't follow
  the lost write, since both use the same ETag. The crash harness's cancel scenario, with requests
  that arrive late, found no violation in 150 seeds and caught a deliberately broken `cancel`.
- **Slot hashes.** CBOR of a slot is well defined for every document §7 lets through, and writers
  copy recorded hashes.
- **Padding and packs.** Every record is a multiple of 1024 bytes, checked for all three chunk types
  from 0 to 300 000 bytes.
- **Body key.** Separate from the meta key in core, the generator, the verifier and the Python
  reader.

**Runs at `7b5d90e`.** `pnpm test` 409 passed, 18 skipped (the S3 tests ran against SeaweedFS),
desktop e2e 24 passed, crash harness 9 scenarios × 150 seeds without violations, all 7 fuzz targets
40 s each without findings, `vectors:verify` 308/308, `vectors:crosscheck` 320/320.

## Review 4 (2026-12-12)

Fourth pass, by Claude Opus 5.5, which did Reviews 1–3 and wrote their fixes. It is not an
independent review, and not the sign-off the M0 gate asks for. It read the changes since Review 3
(commit `a637b04`), and went through the modules earlier passes had only skimmed: `crypto/kdf.ts`,
`crypto/recovery.ts`, `crypto/hkdf.ts` and the S3 store's error mapping.

**Outcome: changes requested.** No cryptographic problem was found. The fixes for 28–36 hold up,
except that one of them made the desktop app mishandle a vault that disappears (37). The other
finding is wording.

### New findings

| #   | Section           | Finding                                                                               | Severity | Format | Resolution   |
| --- | ----------------- | ------------------------------------------------------------------------------------- | -------- | ------ | ------------ |
| 37  | §7.5; desktop app | A new vault made where a known one disappeared is never trusted, and nobody is warned | Low      | No     | Fixed        |
| 38  | §8.3              | The rule on checking packs names the wrong moment for the listing                     | Low      | No     | Fixed (§8.3) |

### Resolutions of Review 4 (2026-12-12)

37. The create screen warns when this computer remembers a vault in the bucket. Creating one anyway
    lets the new vault's anchor replace the old one, but never the old vault's, whose replies may
    still be arriving. The end-to-end test above now passes.
38. §8.3 says the listing is made after the run takes its lock.

### 37. A vault that disappears (Low)

If `vault.json` is deleted, the app offers to create a vault, without mentioning that this computer
had opened one in this bucket. That is worth saying: an adversary who deletes it gets the user to
make a new vault, while the old backups are still in the bucket. Since finding 34's fix, the app
also never saves the new vault's anchor, because it belongs to a different vault than the one it
remembers. **Reproduced** with an end-to-end test: create a vault, delete `vault.json`, create
another, lock, and unlocking it fails as "a different vault". Fix: warn on the create screen when
this computer remembers a vault in the bucket, and once the user creates one anyway, let its anchor
replace the old one.

### 38. When to list the packs (Low)

§8.3 asks for a listing of `packs/` "made during the run and before its prune lock check". What makes
the listing safe is that the run holds its lock: prune can't delete anything after it, until the
lock is lost, which §11.4 now checks for. Fix: say that the listing is made after the run takes its
lock.

### Checked in Review 4 and found sound

- **Passphrases and recovery words.** NFKC before Argon2id, and NFKD with case folding before the
  BIP-39 lookup, as §5.3 and §5.4 say. Argon2id bounds are checked before any derivation, also in
  `argon2id` itself. Buffers holding the passphrase or the entropy are wiped.
- **Subkeys.** Six distinct `info` strings, HKDF with an empty salt, and the recovery KEK under its
  own label.
- **S3 errors.** Only a 4xx answer to a single attempt counts as refused. 408, 409 and 429 don't.
  The size limit is checked against `Content-Length` before the body is read.
- **Fixes 28–36.** Each test fails with its fix taken out (checked for 28), and the vectors pass in
  all three readers.

## Review 5 (2026-12-12)

Fifth pass, by Claude Opus 5.5, which did Reviews 1–4 and wrote their fixes. It is not an
independent review, and not the sign-off the M0 gate asks for. It read the changes since Review 4
(commit `9f35385`) and the parts of the desktop app no pass had looked at closely: the secret store
and the preload bridge.

**Outcome: no new findings.** Every finding from 1 to 38 is resolved. That is as far as a reviewer
that wrote the fixes can take this record. **v1 still needs the independent review the M0 gate asks
for** before it is frozen, and all the resolutions above are part of what that review should check.

### Checked in Review 5 and found sound

- **Anchors in the app.** Saved one at a time and only for their own bucket. They never move to a
  lower revision, except to the document the user accepted, and a new vault replaces the anchor of
  one that disappeared only once the user has been warned. The old vault's replies can't overwrite
  it.
- **Secret store and preload.** Secrets are encrypted by the OS keychain and written with mode
  `0600` through a temporary file. Linux's hard-coded `basic_text` key is refused. The page reaches
  only `window.nautilus`, whose arguments main validates.
- **Readers agree.** On randomly mutated input, core and the independent verifier gave the same
  verdict for all 100 000 `vault.json` documents (26 450 accepted) and all 300 000 CBOR items. The
  mutations aimed at the rules changed in this round: plain integers, key length, `__proto__`,
  unpaired surrogates, nesting at 30–33 levels and repeated keys.

**Runs at `9f35385`.** `pnpm test` 414 passed, 19 skipped (S3 tests against SeaweedFS), desktop e2e
25 passed, crash harness 9 scenarios × 100 seeds without violations, fuzzers 7 × 20 s without
findings, `vectors:verify` 309/309, `vectors:crosscheck` 321/321.

## M1 follow-ups (2026-12-13)

Not a review pass. Writing the M1 backup engine, restore and the independent CLI
(`packages/restore-cli`) found two places where `v1.md` is less precise than the code. Both were
fixed in the spec by Claude Opus 5.5 without a breaking change: core and the CLI's reader already
behaved as the fixed text says, and no writer could produce what it now rejects. The Python
cross-check (`tools/format-vectors/crosscheck`) needed one change, under 40. New vectors pin both
down, and all three readers pass them. The independent review should cover these changes too.

| #   | Section    | Finding                                                         | Severity | Format | Resolution          |
| --- | ---------- | --------------------------------------------------------------- | -------- | ------ | ------------------- |
| 39  | §3, §10    | A negative `time-ms` is allowed by the text, refused by readers | Low      | No     | Fixed (§3), vectors |
| 40  | §8.2, §8.3 | Nothing says a `chunk-loc` must be long enough to be a record   | Low      | No     | Fixed, vectors      |

### 39. Negative times (Low)

§3 said CBOR times are "integers", which allows a negative `time-ms`. Every reader already rejected
one, as each codec checks these fields as `uint` (snapshots, the vault body, locks). A reader written
from the text alone could accept a snapshot dated before 1970 that the others refuse, so readers
would list different snapshots for the same bucket. Fix: `time-ms = uint`, and readers MUST reject a
negative one (**FormatError**). File timestamps (`timespec`) keep signed seconds. New vectors:
`pack.json` → `malformedSnapshots`, which also cover §10's other rules (missing fields, empty
`roots` and `tree`, wrong ID lengths, a tag that isn't text, negative stats), each breaking one rule
of an otherwise valid snapshot.

### 40. Records too short to be envelopes (Low)

§8.2 and §8.3 didn't say what a reader does with a `chunk-loc` whose length is under 41 bytes (the
shortest envelope, 43 bytes, less the two bytes a record leaves off). §6.2 step 1 rejects such an
envelope once the record is opened, but a reader that only reads a trailer or an index file, to
rebuild or merge the index, would accept it. Core and the CLI already rejected it while parsing.
The cross-check opened each record as it went through the trailer, so with a damaged first record
and a short third one it reported AuthError instead. Fix: readers MUST reject a trailer or index
file listing such a `chunk-loc` before opening any record (§8.2), and §8.3 says index files follow
§8.2's rules. The cross-check now checks every `chunk-loc` first, and parses index files. Vectors:
`pack.json` → `malformed` → "record too short to be one" (already there) and the new
`malformedIndexes`.
