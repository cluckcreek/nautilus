# Nautilus desktop app

Electron shell for `@nautilus/core`. M0 covers connecting an AWS account, creating a vault,
confirming or replacing the recovery key, and unlocking. Backups arrive in M1.

## Processes

| Process        | Runs                   | Holds                                                                          |
| -------------- | ---------------------- | ------------------------------------------------------------------------------ |
| Main           | `src/main`             | Windows, settings, the OS keychain (AWS key, device key), the IPC router       |
| Core (utility) | `src/core`             | `@nautilus/core`: the vault key and subkeys, Argon2, S3. Nothing else has them |
| Renderer       | `src/renderer` (React) | The screens. No Node, no keys                                                  |
| Preload        | `src/preload`          | `window.nautilus`: one function per method in `src/shared/api.ts`              |

Every bridge call is validated in main with the zod schemas in `src/shared/api.ts`, and only
accepted from the app's own page. Errors cross as name and message only.

Hardening: `contextIsolation`, `sandbox` on every renderer, no `nodeIntegration`; pages served
from a custom `app://bundle` protocol with a strict Content-Security-Policy; navigation, new
windows, webviews and all permission requests refused; the only external link is the
CloudFormation console page. Packaged builds set Electron fuses (no `ELECTRON_RUN_AS_NODE`,
`NODE_OPTIONS` or inspect flags; asar integrity checked; app loads only from the asar).

Secrets are stored with Electron `safeStorage`. On Linux the app refuses to store anything if
the only backend is `basic_text` (no keyring), and says so.

Passphrases: creating a vault suggests six random words and refuses anything zxcvbn scores below 4.

Rollback: after each unlock and update, main saves the vault ID, revision and body hash in
`config.json` (spec §7.5). If the bucket later holds an older or different `vault.json`, unlocking
is refused until the user says they restored it themselves.

Key memory: Electron's V8 memory cage forbids libsodium's guarded allocations, so in the core
process `SecretKey` uses a locked heap buffer instead (`secureMemory()` reports
`"locked-heap"`); keys are still zeroed on dispose.

## Commands

```sh
pnpm --filter @nautilus/desktop dev           # electron-vite dev server (needs a display)
pnpm --filter @nautilus/desktop build         # out/
pnpm --filter @nautilus/desktop dist          # unsigned installers for this OS, in release/
pnpm --filter @nautilus/desktop dist:dir      # unpacked build only
pnpm --filter @nautilus/desktop test:e2e      # end-to-end tests in a container (below)
pnpm --filter @nautilus/desktop test:packaged # smoke test of release/linux-unpacked
```

The end-to-end tests run the built app under Xvfb with GNOME Keyring in a container
(`test/e2e/Dockerfile`), against the S3 emulator at `NAUTILUS_TEST_S3_ENDPOINT` (default
SeaweedFS at `http://localhost:18333`). Set `NAUTILUS_E2E_SHOTS=<dir>` to save a screenshot of
each screen.

Dev and test builds read `NAUTILUS_USER_DATA`, `NAUTILUS_TEST_S3_ENDPOINT` and
`NAUTILUS_TEST_FAST_KDF=1`. Packaged builds ignore them.
