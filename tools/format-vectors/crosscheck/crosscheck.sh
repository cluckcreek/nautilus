#!/bin/sh
# Checks docs/format/test-vectors with crosscheck.py. Uses local installs if present, else a container.
set -eu
root="$(cd "$(dirname "$0")/../../.." && pwd)"
if python3 -c 'import mnemonic, zstandard
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id' 2>/dev/null; then
  python3 "$root/tools/format-vectors/crosscheck/crosscheck.py"
else
  docker run --rm -v "$root:/r:ro" -w /r python:3.12-slim sh -c '
    pip install -q --root-user-action=ignore --disable-pip-version-check \
      -r tools/format-vectors/crosscheck/requirements.txt &&
    python3 tools/format-vectors/crosscheck/crosscheck.py'
fi
