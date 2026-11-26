# Nautilus

A free, open-source desktop app that backs up, syncs, shares and searches your files. Everything
is encrypted on your device before it reaches your own AWS account. The project runs no servers
and sees none of your data.

**Status:** milestone M0 (foundations). Nothing here is usable yet.

## Repository layout

| Path                        | What it is                                                             |
| --------------------------- | ---------------------------------------------------------------------- |
| `docs/format/v1.md`         | The normative vault format spec. Start here.                           |
| `docs/format/test-vectors/` | Machine-readable vectors for every construction in the spec            |
| `packages/core`             | `@nautilus/core`, the storage engine (plain Node, no Electron)         |
| `packages/testkit`          | Fault-injecting store and crash-injection harness                      |
| `tools/format-vectors`      | Generates the test vectors and verifies them, using libsodium directly |

## Development

Requires Node 22 and pnpm 9 (`corepack enable`, or `corepack pnpm …`).

```sh
pnpm install
pnpm test          # unit tests and test-vector verification
pnpm typecheck
pnpm lint
pnpm vectors       # regenerate docs/format/test-vectors (output is deterministic)
pnpm vectors:verify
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

## License

MIT. See [LICENSE](LICENSE).
