#!/bin/sh
# Builds the app and runs the end-to-end tests in a container (Xvfb + GNOME Keyring), against
# the S3 emulator at NAUTILUS_TEST_S3_ENDPOINT (default http://localhost:18333, SeaweedFS).
set -eu
cd "$(dirname "$0")/.."
root="$(cd ../.. && pwd)"
docker build -q -t nautilus-e2e test/e2e >/dev/null
pnpm build >/dev/null
shots=""
if [ -n "${NAUTILUS_E2E_SHOTS:-}" ]; then
  mkdir -p "$NAUTILUS_E2E_SHOTS"
  shots="-v $NAUTILUS_E2E_SHOTS:$NAUTILUS_E2E_SHOTS"
fi
# shellcheck disable=SC2086
docker run --rm $shots --network host --init --shm-size=1g -u "$(id -u):$(id -g)" -e HOME=/tmp/home \
  -e NAUTILUS_TEST_S3_ENDPOINT="${NAUTILUS_TEST_S3_ENDPOINT:-http://localhost:18333}" \
  -e GITHUB_ACTIONS -e NAUTILUS_E2E=1 -e NAUTILUS_E2E_SHOTS="${NAUTILUS_E2E_SHOTS:-}" \
  -v "$root:$root" -w "$PWD" nautilus-e2e "$root/node_modules/.bin/vitest" run "$@"
