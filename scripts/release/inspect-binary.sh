#!/usr/bin/env bash
# Supplementary inspection of one built binary for fixture leakage (M2-0 P2).
# This is evidence in addition to the structural source and dependency checks
# (tools/boundarycheck), never a substitute: inlining can remove symbols.
# Usage: inspect-binary.sh BINARY      exit 0 clean, 1 fixture code found, 2 cannot inspect
set -euo pipefail
bin="${1:?usage: inspect-binary.sh BINARY}"
[ -f "$bin" ] || { echo "cannot inspect: $bin is not a file" >&2; exit 2; }
bad=0
info="$(go version -m "$bin")" || { echo "cannot inspect: go version -m failed" >&2; exit 2; }
if grep -Eq '(-tags|tags)[= ].*infraguard_' <<<"$info"; then
  echo "LEAK: build settings carry a fixture build tag: $(grep -E 'tags' <<<"$info" | head -n 1 | tr -s '[:space:]' ' ')"; bad=1
fi
if go tool nm "$bin" 2>/dev/null | grep -Eqi 'testCheck|checks_testhook|infraguard_testchecks'; then
  echo "LEAK: the symbol table names fixture code"; bad=1
fi
if grep -aq 'INFRAGUARD_TEST_CHECK' "$bin"; then
  echo "LEAK: the binary contains the fixture switch INFRAGUARD_TEST_CHECK"; bad=1
fi
if grep -aqE 'net/http/httptest|"testing"|testing\.tRunner' "$bin"; then
  echo "LEAK: the binary links the testing packages"; bad=1
fi
[ "$bad" -eq 0 ] && echo "CLEAN: no fixture code found in $(basename "$bin") (sha256 $(sha256sum "$bin" | cut -d' ' -f1))"
exit "$bad"
