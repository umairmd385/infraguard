#!/usr/bin/env bash
# require-pass.sh LOG TEST...: LOG is "go test -v" output. Exit 1 on a failure;
# 2 (INCOMPLETE) if a named test did not pass or anything but a subprocess
# helper was skipped.
set -uo pipefail
log=$1
shift
if [ ! -r "$log" ]; then
  echo "INCOMPLETE: no log $log" >&2
  exit 2
fi
if grep -qE -- '^ *--- FAIL:|^FAIL' "$log"; then
  echo "FAIL: see $log" >&2
  exit 1
fi
rc=0
skipped="$(grep -E -- '^ *--- SKIP:' "$log" | grep -vE -- '--- SKIP: (TestCrashHelper|TestCrossProcessHelper|TestEncryptedCrashHelper|TestEncryptedWriterHelper) ')"
if [ -n "$skipped" ]; then
  echo "INCOMPLETE: skipped:" >&2
  echo "$skipped" >&2
  rc=2
fi
for name in "$@"; do
  if ! grep -qE -- "^--- PASS: $name " "$log"; then
    echo "INCOMPLETE: $name did not run" >&2
    rc=2
  fi
done
exit "$rc"
