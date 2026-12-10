#!/usr/bin/env bash
# mandatory.sh LOG "TEST..." -- COMMAND...: run a mandatory step. Exit 0 if it
# passed and every named test ran; 1 if it failed; 2 (INCOMPLETE) if it could
# not run. The code is also reported to the workflow.
set -uo pipefail
log=$1
tests=$2
shift 3
rc=0
mkdir -p "$(dirname "$log")"
"$@" 2>&1 | tee "$log" || rc=$?
if [ "$rc" -eq 0 ] && [ -n "$tests" ]; then
  # shellcheck disable=SC2086 # a list of test names
  bash "$(dirname "${BASH_SOURCE[0]}")/require-pass.sh" "$log" $tests || rc=$?
elif [ "$rc" -eq 3 ] || [ "$rc" -eq 4 ] || [ "$rc" -eq 5 ]; then
  rc=2 # BLOCKED, REFUSED or INCOMPLETE from the fixture, test or release scripts
elif [ "$rc" -ne 2 ]; then
  [ "$rc" -eq 0 ] || rc=1
fi
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "code=$rc" >>"$GITHUB_OUTPUT"
fi
exit "$rc"
