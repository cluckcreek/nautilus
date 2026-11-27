#!/bin/sh
# Lints the template with cfn-lint and checkov. Uses local installs if present, else a container.
set -eu
cd "$(dirname "$0")"
if command -v cfn-lint >/dev/null && command -v checkov >/dev/null; then
  cfn-lint nautilus.yaml
  checkov --quiet --compact --framework cloudformation -f nautilus.yaml
else
  docker run --rm -v "$PWD:/t:ro" -w /t python:3.12-slim sh -c '
    pip install -q --root-user-action=ignore --disable-pip-version-check cfn-lint checkov &&
    cfn-lint nautilus.yaml &&
    checkov --quiet --compact --framework cloudformation -f nautilus.yaml'
fi
