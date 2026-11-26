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

## License

MIT. See [LICENSE](LICENSE).
