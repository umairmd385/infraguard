#!/usr/bin/env bash
# Supplementary inspection of one built binary for fixture leakage (M2-0 P2).
# This is evidence in addition to the structural source and dependency checks
# (tools/boundarycheck), never a substitute: inlining can remove symbols.
# Every inspection step must itself succeed; "could not look" is never "clean".
# Usage: inspect-binary.sh BINARY      exit 0 clean, 1 fixture code found, 2 cannot inspect
set -euo pipefail
bin="${1:?usage: inspect-binary.sh BINARY}"
cannot() { echo "cannot inspect: $*" >&2; exit 2; }
[ -f "$bin" ] && [ -r "$bin" ] || cannot "$bin is not a readable file"
info="$(go version -m "$bin")" || cannot "go version -m failed"
grep -q 'build' <<<"$info" || cannot "no build information in $bin"
symbols="$(go tool nm "$bin")" || cannot "go tool nm failed (a stripped binary cannot be inspected)"
[ -n "$symbols" ] || cannot "the symbol table is empty"
# found PATTERN-FLAGS PATTERN FILE: 0 found, 1 absent; any other grep status stops the inspection
found() {
  local rc=0
  grep -q "$1" -- "$2" "$3" || rc=$?
  [ "$rc" -le 1 ] || cannot "grep failed ($rc) on $3"
  return "$rc"
}
tmp="$(mktemp)" || cannot "no temporary file"
trap 'rm -f -- "${tmp:?}"' EXIT
bad=0
printf '%s\n' "$info" >"$tmp"
if found -E '(-tags|tags)[= ].*infraguard_' "$tmp"; then
  echo "LEAK: build settings carry a fixture build tag: $(grep -E 'tags' "$tmp" | head -n 1 | tr -s '[:space:]' ' ')"; bad=1
fi
printf '%s\n' "$symbols" >"$tmp"
if found -Ei 'testCheck|checks_testhook|infraguard_testchecks|testing\.tRunner' "$tmp"; then
  echo "LEAK: the symbol table names fixture or testing code"; bad=1
fi
for switch in INFRAGUARD_TEST_CHECK INFRAGUARD_FIXTURE; do
  if found -aF "$switch" "$bin"; then
    echo "LEAK: the binary contains the fixture switch $switch"; bad=1
  fi
done
[ "$bad" -eq 0 ] && echo "CLEAN: no fixture code found in $(basename "$bin") (sha256 $(sha256sum "$bin" | cut -d' ' -f1))"
exit "$bad"
