#!/usr/bin/env bash
# Runs a command and, if it fails, repeats the telling part of its output as an error annotation.
#
#   tools/ci/annotate-failure.sh <title> <command> [args...]
#
# Downloading a job's log needs admin rights on the repository, even a public one, but anyone can
# read annotations (GET /repos/<owner>/<repo>/check-runs/<job id>/annotations). Without this a
# failed nightly shows only "Process completed with exit code 1" to anyone without a token.
set -uo pipefail
title=$1
shift
log=$(mktemp)
"$@" 2>&1 | tee "$log"
status=${PIPESTATUS[0]}
if [ "$status" -ne 0 ]; then
  plain() { sed -e 's/\x1b\[[0-9;]*[A-Za-z]//g' | cut -c1-400; }
  msg=$(
    {
      echo "exit $status; lines that look like failures:"
      grep -E 'FAIL|Error|violation|✗|×|seed' "$log" | grep -v ExperimentalWarning | plain | head -40
      echo "last lines:"
      tail -40 "$log" | plain
    } | head -c 16000
  )
  # Workflow-command escaping: % first, then line breaks.
  msg=${msg//'%'/'%25'}
  msg=${msg//$'\r'/'%0D'}
  msg=${msg//$'\n'/'%0A'}
  echo "::error title=${title}::${msg}"
fi
rm -f "$log"
exit "$status"
