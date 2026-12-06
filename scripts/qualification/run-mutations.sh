#!/usr/bin/env bash
# Reproducible mutation qualification.
#
# Reads mutations/manifest.json. For each entry: in a disposable git
# worktree (never the caller's working tree, and never the live working
# tree's uncommitted changes either -- the worktree is checked out from
# the committed candidate SHA, so a detecting test that is not yet
# committed cannot be exercised; that failure mode is exactly what
# TEST_NOT_RUN below exists to catch instead of silently misreporting),
# verifies the exact original source snippet is present exactly once,
# confirms the unmodified baseline already passes the detecting test
# (BASELINE_FAILED if not -- a mutation cannot be meaningfully qualified
# against a test that was already broken), applies the mutation, confirms
# the mutated source still builds, runs the one detecting test, confirms
# the named test actually executed (not just that `go test` exited 0 --
# "no tests to run" / "no test files" also exit 0), and records the
# result. Restores the worktree's file from HEAD between mutations so
# they never compound.
#
# Status vocabulary (only CAUGHT counts as qualified):
#   CAUGHT               detecting test failed with the mutation applied (pass)
#   SURVIVED              detecting test still passed (fail: coverage gap)
#   COMPILE_ERROR          mutated source did not build (not qualified)
#   TEST_NOT_RUN           the named test did not actually execute (not qualified)
#   UNSUPPORTED_PLATFORM   file is platform-gated for a platform not available here (pending)
#   TIMEOUT                build or test exceeded its time limit (not qualified)
#   SOURCE_MISMATCH        original snippet absent or not unique (not qualified)
#   BASELINE_FAILED        detecting test already failed before any mutation (not qualified)
#   INFRA_ERROR            go test exited nonzero but not via the named test reporting FAIL (not qualified)
#
# Mandatory for M1-E-R1 qualification: every mutation must be CAUGHT.
# Every other status counts as a qualification failure; none is silently
# treated as a pass. Exits nonzero if any mutation is not CAUGHT.
#
# Requires: git, go, jq, python3.
set -euo pipefail

BUILD_TIMEOUT="${INFRAGUARD_MUTATION_BUILD_TIMEOUT:-120}"
TEST_TIMEOUT="${INFRAGUARD_MUTATION_TEST_TIMEOUT:-120}"

# True if the given go-test log shows the named test actually ran (not just
# that `go test` exited 0 -- "ok ... [no test files]" and "testing: warning:
# no tests to run" both exit 0 without running anything).
test_actually_ran() {
  local log="$1" name="$2"
  if grep -qE '(no tests to run|\[no test files\])' "$log"; then
    return 1
  fi
  grep -qF "=== RUN   $name" "$log"
}

# True if the given go-test log shows the named test itself failing (a real
# assertion failure), as opposed to the process exiting nonzero for an
# unrelated reason (the test binary panicking outside the test, a crashed
# go test harness, an OOM kill, etc.) -- a nonzero exit alone does not prove
# the intended regression is what caused it.
test_failed_as_expected() {
  local log="$1" name="$2"
  grep -qF -- "--- FAIL: $name" "$log"
}

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
manifest="$repo_root/scripts/qualification/mutations/manifest.json"
candidate="$(git -C "$repo_root" rev-parse HEAD)"

evidence_dir="$repo_root/evidence/qualification/mutations/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$evidence_dir"
results_file="$evidence_dir/results.json"
echo "[]" >"$results_file"

worktree_dir="$(mktemp -d "${TMPDIR:-/tmp}/infraguard-mutation.XXXXXX")"
cleanup() { git -C "$repo_root" worktree remove --force "$worktree_dir" >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "candidate: $candidate"
echo "worktree:  $worktree_dir"
git -C "$repo_root" worktree add --detach "$worktree_dir" "$candidate" >/dev/null

count="$(jq '.mutations | length' "$manifest")"
failures=0

for i in $(seq 0 $((count - 1))); do
  id="$(jq -r ".mutations[$i].id" "$manifest")"
  file="$(jq -r ".mutations[$i].file" "$manifest")"
  original="$(jq -r ".mutations[$i].original" "$manifest")"
  mutated="$(jq -r ".mutations[$i].mutated" "$manifest")"
  test_name="$(jq -r ".mutations[$i].detecting_test" "$manifest")"
  pkg="$(jq -r ".mutations[$i].detecting_package" "$manifest")"
  target="$worktree_dir/$file"

  echo "--- $id ---"

  occurrences="$(python3 - "$target" "$original" <<'PYEOF'
import sys
path, needle = sys.argv[1], sys.argv[2]
with open(path, "r") as f:
    data = f.read()
print(data.count(needle))
PYEOF
)"

  status=""
  if [[ "$file" == *_linux.go ]] && [ "$(go env GOOS)" != "linux" ]; then
    echo "UNSUPPORTED_PLATFORM: $file is linux-only (go env GOOS=$(go env GOOS)); cannot be meaningfully mutated or tested here"
    status="UNSUPPORTED_PLATFORM"
  elif [ "$occurrences" != "1" ]; then
    echo "SOURCE_MISMATCH: expected original snippet exactly once in $file, found $occurrences"
    status="SOURCE_MISMATCH"
  elif ! (cd "$worktree_dir" && timeout "$TEST_TIMEOUT" go test -run "^${test_name}\$" "$pkg" -v >"$evidence_dir/$id.baseline.log" 2>&1); then
    echo "BASELINE_FAILED: detecting test $test_name fails against the unmodified candidate (see $evidence_dir/$id.baseline.log)"
    status="BASELINE_FAILED"
  elif ! test_actually_ran "$evidence_dir/$id.baseline.log" "$test_name"; then
    echo "TEST_NOT_RUN: $test_name did not actually execute against the unmodified candidate (see $evidence_dir/$id.baseline.log) -- likely uncommitted or misnamed"
    status="TEST_NOT_RUN"
  else
    python3 - "$target" "$original" "$mutated" <<'PYEOF'
import sys
path, original, mutated = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, "r") as f:
    data = f.read()
if data.count(original) != 1:
    sys.exit(1)
with open(path, "w") as f:
    f.write(data.replace(original, mutated, 1))
PYEOF

    build_rc=0
    timeout "$BUILD_TIMEOUT" bash -c "cd '$worktree_dir' && go build ./..." >"$evidence_dir/$id.build.log" 2>&1 || build_rc=$?

    if [ "$build_rc" -eq 124 ]; then
      echo "TIMEOUT: build exceeded ${BUILD_TIMEOUT}s"
      status="TIMEOUT"
    elif [ "$build_rc" -ne 0 ]; then
      echo "COMPILE_ERROR: mutation does not compile (see $evidence_dir/$id.build.log)"
      status="COMPILE_ERROR"
    else
      test_rc=0
      timeout "$TEST_TIMEOUT" bash -c "cd '$worktree_dir' && go test -run '^${test_name}\$' '$pkg' -v" >"$evidence_dir/$id.test.log" 2>&1 || test_rc=$?

      if [ "$test_rc" -eq 124 ]; then
        echo "TIMEOUT: detecting test exceeded ${TEST_TIMEOUT}s"
        status="TIMEOUT"
      elif ! test_actually_ran "$evidence_dir/$id.test.log" "$test_name"; then
        echo "TEST_NOT_RUN: $test_name did not actually execute with the mutation applied (see $evidence_dir/$id.test.log)"
        status="TEST_NOT_RUN"
      elif [ "$test_rc" -eq 0 ]; then
        echo "SURVIVED: detecting test $test_name still passed with the mutation applied"
        status="SURVIVED"
      elif ! test_failed_as_expected "$evidence_dir/$id.test.log" "$test_name"; then
        echo "INFRA_ERROR: go test exited nonzero but $test_name itself did not report FAIL (see $evidence_dir/$id.test.log) -- likely an unrelated crash, not the intended regression"
        status="INFRA_ERROR"
      else
        echo "CAUGHT: detecting test $test_name failed as expected"
        status="CAUGHT"
      fi
    fi

    git -C "$worktree_dir" checkout -- "$file"
  fi

  if [ "$status" != "CAUGHT" ]; then
    failures=$((failures + 1))
  fi

  jq --arg id "$id" --arg status "$status" --arg file "$file" --arg test "$test_name" \
    '. += [{"id": $id, "status": $status, "file": $file, "detecting_test": $test}]' \
    "$results_file" >"$results_file.tmp"
  mv "$results_file.tmp" "$results_file"
done

echo "=== results: $results_file ==="
jq . "$results_file"

if [ "$failures" -gt 0 ]; then
  echo "QUALIFICATION FAILED: $failures of $count mutation(s) did not end CAUGHT"
  exit 1
fi
echo "QUALIFICATION PASSED: all $count mutation(s) CAUGHT"
