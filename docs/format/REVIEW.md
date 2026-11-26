# Format v1 review record

M0 is complete only when this record shows a signed-off review of `v1.md` at a frozen tag, and
nightly fuzzing has passed 7 runs in a row.

| Field                      | Value                                  |
| -------------------------- | -------------------------------------- |
| Spec revision under review | _not yet frozen_ (tag `format-v1-rc1`) |
| Reviewer(s)                |                                        |
| Review dates               |                                        |
| Outcome                    |                                        |

## Scope given to reviewers

1. Key hierarchy and KDF choices (§5), including the Argon2id bounds and the HKDF info strings.
2. Envelope construction and AAD binding (§6), including the check order in §6.2.
3. vault.json key slots and the passphrase-change and recovery flows (§7).
4. Chunk naming and the "no known-file confirmation" claim (§8.1, §2).
5. Whether §12 lists everything the bucket reveals.
6. Whether §14's evolution rules let shared vaults be added without a version change.

## Findings

| #   | Section | Finding | Severity | Resolution |
| --- | ------- | ------- | -------- | ---------- |
