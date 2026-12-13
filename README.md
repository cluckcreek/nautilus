# Nautilus

A free, open-source desktop app that backs up, syncs, shares and searches your files. Everything
is encrypted on your device before it reaches your own AWS account. The project runs no servers
and sees none of your data.

> [!WARNING]
> **This is a vibecoding experiment.** The design, code, tests and docs are being written by an
> AI coding assistant (Claude Code), directed and reviewed by one person. It is a test of how far
> that approach can go on software where mistakes are costly, not a product. The cryptography
> has not been reviewed by anyone qualified to review it. Do not trust it with data you care
> about.

**Status:** milestone M0 (foundations). Nothing here is usable yet.

## Goals

- **Backup:** automatic, versioned, encrypted backups of chosen folders to your own S3 bucket,
  with point-in-time restore. Backups ship first; everything else builds on the same encrypted
  storage engine.
- **Sync** between your devices, over the local network when possible and through S3 otherwise.
- **Zero-knowledge sharing:** share links and file requests where AWS only ever stores
  ciphertext.
- **Search** across document contents, full-text and semantic, done locally.
- **Transparency:** a local audit log, integrity checks, and a cost dashboard showing what your
  data costs and where it is.

## Principles

- **You own everything.** Every resource lives on your devices or in your AWS account. Setup
  deploys a CloudFormation template that creates your bucket and a least-privilege IAM policy;
  you pay AWS directly, and the design keeps request counts and storage low.
- **Nothing leaves your device unencrypted.** A random vault key encrypts everything; your
  passphrase and a recovery key only unlock it. The passphrase is never stored, and AWS
  credentials stay in the OS keychain.
- **Auditable.** The storage format is a documented, versioned spec
  ([`docs/format/v1.md`](docs/format/v1.md)) with test vectors, so anyone can write an
  independent decrypter.
- **Honest about loss.** Without your passphrase or recovery key your data cannot be recovered,
  and the app says so plainly.

**Not goals:** accounts, servers, telemetry or relays run by the project; server-side search or
cross-user deduplication; real-time collaborative editing (sync is file-level).

## Milestones

M0, now in progress, lays the foundations: the format spec, crypto and key hierarchy, fuzz and
crash-injection testing, the CloudFormation template, the desktop app shell, and CI. It ends
with the format spec frozen for an external review. Backup and restore come next.

## Repository layout

| Path                        | What it is                                                             |
| --------------------------- | ---------------------------------------------------------------------- |
| `docs/format/v1.md`         | The normative vault format spec. Start here.                           |
| `docs/format/test-vectors/` | Machine-readable vectors for every construction in the spec            |
| `packages/core`             | `@nautilus/core`, the storage engine (plain Node, no Electron)         |
| `packages/testkit`          | Fault-injecting store and crash-injection harness                      |
| `packages/restore-cli`      | `nautilus-restore`: restores a vault without the app, from the spec    |
| `apps/desktop`              | The Electron app (see its README)                                      |
| `tools/format-vectors`      | Generates the test vectors and verifies them, using libsodium directly |
| `infra/cloudformation`      | The CloudFormation template users deploy, and its tests                |
| `.github/`                  | CI, nightly and deploy-test workflows (see `.github/README.md`)        |
| `tools/ci`                  | Scripts CI uses that also run locally, such as the S3 emulator         |

## Development

Requires Node 22.15 or newer (built-in SQLite for the state database, built-in zstd for the independent reader) and pnpm 9 (`corepack enable`, or `corepack pnpm …`).

```sh
pnpm install
pnpm test          # unit tests and test-vector verification
pnpm typecheck
pnpm lint
pnpm vectors       # regenerate docs/format/test-vectors (output is deterministic)
pnpm vectors:verify
pnpm vectors:crosscheck  # the same vectors again in Python, with other libraries
pnpm cfn:lint      # cfn-lint and checkov on the CloudFormation template
```

### Fuzzing

Every parser that reads stored bytes has a fuzz target in `packages/core/fuzz/targets.ts`. The
same targets run three ways:

- **Property tests** (fast-check) run in `pnpm test`. Set `NAUTILUS_FC_RUNS` to run more cases;
  on failure, fast-check prints a seed you can replay with `NAUTILUS_FC_SEED`.
- **Corpus replay**: `pnpm test` also runs every input in `packages/core/fuzz/corpus/`.
- **Coverage-guided fuzzing** (Jazzer.js): `pnpm fuzz [target …] [--time <seconds>]`. Crashing
  inputs go to `packages/core/fuzz/.work/crashers/`. Once the bug is fixed, copy the input into
  `fuzz/corpus/<target>/` as `crash-<name>` so it stays a regression test.

Jazzer needs glibc 2.38 or newer. On older Linux, such as Ubuntu 22.04, run it in a container:

```sh
pnpm build
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:$PWD" -w "$PWD/packages/core" \
  node:22-trixie-slim node fuzz/dist/run.js --time 60
```

`pnpm fuzz:seeds` (in `packages/core`) regenerates the seed corpus after a format change.

### Crash testing

`packages/testkit` injects faults into the object store and checks that `vault.json` survives
them: it must stay either the old or the new state, unlock with every secret that should
unlock it, and never lose an update or apply one twice. Faults include crashes before and
after a write lands, network errors, conflicts reported for writes that landed (what an SDK
retry looks like after a lost response), truncated reads, and delays.

```sh
pnpm crash --seeds 1000 --from 1      # every scenario, clients as concurrent tasks
pnpm crash --seeds 50 --mode process  # each client its own process, killed with SIGKILL
pnpm crash --seed 42 --scenario concurrent-writers   # replay one failing seed
```

Without `--from`, seeds start at a random value, which is printed. `pnpm test` runs a fixed
set of seeds (`NAUTILUS_CRASH_SEEDS`, `NAUTILUS_CRASH_PROCESS_SEEDS`).

### Restoring without the app

`packages/restore-cli` is an independent reader written from the spec alone; it shares no code
with core. It only reads (GET and LIST), checks every chunk, and never writes outside the folder
it restores into. Credentials come from the usual AWS chain (environment, profile, SSO); the
passphrase is asked for without echo, or `--recovery` asks for the recovery words.

```sh
pnpm restore snapshots --bucket my-vault --region eu-west-1
pnpm restore ls latest /home/me/Documents --bucket my-vault --region eu-west-1
pnpm restore restore latest --to ./restored --bucket my-vault --region eu-west-1
```

Restore into a folder only you can write to: the checks against symlinks swapped in during a
restore can't be complete in Node. Ctrl-C removes the file being written; what was restored
stays.

It exits 0 when everything was restored and verified, 1 when some files weren't (they're
listed), and 2 for a usage error or a vault it can't open.

### If the app is gone

Everything needed to get your files back is in the bucket, your head and this repository. You
don't need the computer that made the backups, or the Nautilus app.

**What you need**

- The bucket's name and region: the `BucketName` and `Region` outputs of the CloudFormation stack
  (AWS console → CloudFormation → your Nautilus stack → Outputs). The bucket outlives the stack:
  if the stack is gone, look in the S3 console for a bucket named `nautilus-` and a code.
- Your passphrase, or the 24 recovery words you wrote down when you made the vault. Either one
  opens it. Without either, nobody can read the backups, including you.
- AWS credentials that can list the bucket and read its objects. The device users' keys work, but
  they live on the computers that are gone, so make new ones (below).
- A computer with git and [Node.js](https://nodejs.org/) 22 or 24 (the LTS releases; 22.15 at
  least). Node 25 and later no longer include corepack: there, run `npm install -g corepack` first.

**Credentials.** Sign in to the AWS console with the account that owns the stack. In IAM, create a
user for the restore (no console access), and give it this inline policy, which can only read,
with `BUCKET` replaced by the bucket's name:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::BUCKET" },
    { "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::BUCKET/*" }
  ]
}
```

Create an access key for it (Security credentials → Create access key → "Command Line Interface"),
and hand it to the CLI through the environment:

```sh
export AWS_ACCESS_KEY_ID=AKIA...
export AWS_SECRET_ACCESS_KEY=...
```

Anything else the AWS SDK understands works as well, such as `AWS_PROFILE` with an SSO profile.
Delete the restore user when you are done.

**Restore.**

```sh
git clone https://github.com/cluckcreek/nautilus.git && cd nautilus
corepack pnpm install --frozen-lockfile    # also fetches Electron for the app: slow, but harmless
corepack pnpm restore snapshots --bucket BUCKET --region REGION          # newest last
corepack pnpm restore ls latest --bucket BUCKET --region REGION          # what's in the newest
corepack pnpm restore restore latest --to ~/restored --bucket BUCKET --region REGION
```

Add `--recovery` to any of them to type the recovery words instead of the passphrase. Give a
snapshot name (or the start of one) from the `snapshots` list instead of `latest` to restore an
older one, and a path inside it to restore just that folder or file. Each folder that was backed up
comes back as a folder of the same name under `--to` (numbered if two share a name, `root-<n>` if
it has none, like `/`).

Check the exit code (`echo $?`): 0 means every file was restored and its contents checked against
the backup. Files listed as not restored had no readable copy left in the bucket: the CLI already
tried every copy of each chunk it holds. A network error can cause it too; then restore just those
paths again (`restore latest <path> --to <a new folder>`). Running the whole restore again into the
same folder keeps what is there and writes a second copy of each file beside it, as
`name (restored).ext`.

Once you have your files, install Nautilus again on the new computer. It needs an access key that
can write: in IAM, add a new user to the stack's `DevicesGroup` (the stack's outputs name it) and
create its key. If the stack is gone, give the user a policy like the template's `DevicePolicy`
(`infra/cloudformation/nautilus.yaml`). Connect the app to the same bucket with it, and unlock with your passphrase or
recovery words: the new computer joins the vault and backs up as before. If the passphrase is what
you lost, unlock with the recovery words each time: the app can't set a new passphrase yet.

The lost computers' access keys can still write to the bucket. In IAM, deactivate them, or remove
those users from `DevicesGroup`.

## License

MIT. See [LICENSE](LICENSE).
