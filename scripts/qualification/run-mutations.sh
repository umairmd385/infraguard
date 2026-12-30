#!/usr/bin/env bash
# Reproducible mutation qualification.
#
# Reads mutations/manifest.json. For each entry: in a disposable git worktree
# checked out from the committed candidate SHA, verifies the exact original source
# snippet is present exactly once, runs the detecting test on the unmodified code
# (it must EXECUTE and PASS), applies the mutation, confirms it builds, runs the
# detecting test again and records the result.
#
# Test results are read from `go test -json -count=1` events by classify_gotest.py
# (IG-Q-01): a test that prints "=== RUN" and then skips, or a parent that passes
# while a subtest skips, has proved nothing and is never SURVIVED or CAUGHT.
#
# Status vocabulary (only CAUGHT counts as qualified):
#   CAUGHT               the detecting test executed and passed on the baseline, and failed on the mutant
#   SURVIVED             the detecting test executed and passed on baseline and mutant (a coverage gap)
#   TEST_SKIPPED         the detecting test or a subtest skipped (for example no qualified filesystem)
#   TEST_NOT_RUN         the named test is absent from the output (misnamed or uncommitted)
#   COMPILE_ERROR        the mutated source did not build
#   TIMEOUT              build or test exceeded its time limit
#   INFRA_ERROR          crash, incomplete or inconsistent evidence, or a harness failure
#   BASELINE_FAILED      the detecting test already fails on the unmodified candidate
#   SOURCE_MISMATCH      original snippet absent or not unique
#   UNSUPPORTED_PLATFORM file is platform-gated for a platform not available here
#
# Usage: run-mutations.sh [--id ID]... [--milestone M]...
# With no selector the WHOLE manifest runs (the default and the full qualification
# workflow). Selectors narrow a targeted run; an unknown selector is an error.
# Exits nonzero if any selected mutation is not CAUGHT.
#
# For the integration tests the report directory must be on a qualified filesystem
# (ext4 under a path only the owner can write): set TMPDIR accordingly. A test that
# skips for that reason is TEST_SKIPPED, never a pass. Requires: git, go, jq, python3.
set -euo pipefail

BUILD_TIMEOUT="${INFRAGUARD_MUTATION_BUILD_TIMEOUT:-120}"
TEST_TIMEOUT="${INFRAGUARD_MUTATION_TEST_TIMEOUT:-120}"

ids=() milestones=()
while [ $# -gt 0 ]; do
  case "$1" in
  --id) [ $# -ge 2 ] || { echo "--id needs a value" >&2; exit 2; }; ids+=("$2"); shift 2 ;;
  --milestone) [ $# -ge 2 ] || { echo "--milestone needs a value" >&2; exit 2; }; milestones+=("$2"); shift 2 ;;
  *) echo "usage: $0 [--id ID]... [--milestone M]..." >&2; exit 2 ;;
  esac
done

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
classify="$repo_root/scripts/qualification/classify_gotest.py"
manifest="$repo_root/scripts/qualification/mutations/manifest.json"
# The disposable worktree below is built from HEAD. Refuse a dirty source tree
# so qualification cannot silently test an older committed candidate.
if [ -n "$(git -C "$repo_root" status --porcelain --untracked-files=all -- . ':(exclude)evidence/qualification/mutations')" ]; then
  echo "mutation qualification requires a clean, committed candidate" >&2
  exit 2
fi
candidate="$(git -C "$repo_root" rev-parse HEAD)"

# Selected indices, in manifest order. No selector selects everything.
selected=()
count_all="$(jq '.mutations | length' "$manifest")"
for sel in "${ids[@]+"${ids[@]}"}"; do
  jq -e --arg id "$sel" '.mutations | any(.id == $id)' "$manifest" >/dev/null || { echo "unknown mutation id: $sel" >&2; exit 2; }
done
for sel in "${milestones[@]+"${milestones[@]}"}"; do
  jq -e --arg m "$sel" '.mutations | any(.milestone == $m)' "$manifest" >/dev/null || { echo "unknown milestone: $sel" >&2; exit 2; }
done
for i in $(seq 0 $((count_all - 1))); do
  mid="$(jq -r ".mutations[$i].id" "$manifest")"
  mms="$(jq -r ".mutations[$i].milestone" "$manifest")"
  if [ ${#ids[@]} -eq 0 ] && [ ${#milestones[@]} -eq 0 ]; then
    selected+=("$i")
  elif printf '%s\n' "${ids[@]+"${ids[@]}"}" | grep -qxF -- "$mid" || printf '%s\n' "${milestones[@]+"${milestones[@]}"}" | grep -qxF -- "$mms"; then
    selected+=("$i")
  fi
done

evidence_dir="$repo_root/evidence/qualification/mutations/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$evidence_dir"
results_file="$evidence_dir/results.json"
echo "[]" >"$results_file"

worktree_dir="$(mktemp -d "${TMPDIR:-/tmp}/infraguard-mutation.XXXXXX")"
cleanup() { git -C "$repo_root" worktree remove --force "$worktree_dir" >/dev/null 2>&1 || true; }
trap cleanup EXIT

{
  echo "candidate: $candidate"
  echo "date: $(date -u +%FT%TZ)"
  echo "os: $(uname -srm)"
  echo "go: $(go version)"
  echo "user: $(id -un)"
  echo "TMPDIR: ${TMPDIR:-<unset, /tmp>}"
  echo "worktree: $worktree_dir"
  echo "worktree filesystem: $(df -T "$worktree_dir" | awk 'NR==2{print $2}')"
  echo "selected: ${#selected[@]} of $count_all (ids: ${ids[*]-none}; milestones: ${milestones[*]-none})"
  env | grep -E '^INFRAGUARD_' | sed 's/^/env: /' || true
} | tee "$evidence_dir/environment.txt"
git -C "$repo_root" worktree add --detach "$worktree_dir" "$candidate" >/dev/null

# run_test OUTFILE NAME PKG -> sets test_rc (the test process's own status). The
# stream is go test -json (or the same events from pyunit_json.py), never cached.
run_test() {
  test_rc=0
  case "$3" in
  python:*)
    timeout "$TEST_TIMEOUT" python3 -I -B "$worktree_dir/scripts/qualification/pyunit_json.py" "$worktree_dir/${3#python:}" "$2" >"$1" 2>"$1.stderr" || test_rc=$?
    ;;
  ./internal/netguard | ./internal/netguard/...)
    # Its fixtures replace the destination policy and run only in the verified
    # no-egress namespace (M2-0 P2); the harness writes the same JSON events.
    fx="$(mktemp -d "${TMPDIR:-/tmp}/ig-mutfx.XXXXXX")"
    harness=0
    timeout "$TEST_TIMEOUT" bash -c 'cd "$1" && FIXTURE_EVIDENCE_DIR="$2" bash scripts/fixture/run-fixture-tests.sh --run "^$3\$" --timeout "${4}s" ./internal/netguard' _ "$worktree_dir" "$fx" "$2" "$TEST_TIMEOUT" >"$1.harness" 2>&1 || harness=$?
    cat "$fx"/*.json >"$1" 2>/dev/null || : >"$1"
    if [ "$harness" -eq 124 ]; then
      test_rc=124
    elif [ -r "$fx/__internal_netguard.exit" ] && [ -s "$1" ]; then
      test_rc="$(cat "$fx/__internal_netguard.exit")"
    else
      test_rc=125 # the harness did not produce a result
    fi
    rm -rf -- "${fx:?}"
    ;;
  *)
    timeout "$TEST_TIMEOUT" bash -c 'cd "$1" && go test -json -count=1 -run "^$2\$" "$3"' _ "$worktree_dir" "$2" "$3" >"$1" 2>&1 || test_rc=$?
    ;;
  esac
}
# packages_of PKG -> the exact import paths the pattern names, comma separated
packages_of() {
  case "$1" in
  python:*) printf 'py:%s' "$worktree_dir/${1#python:}" ;;
  *) (cd "$worktree_dir" && go list "$1") | paste -sd, - ;;
  esac
}
# classify OUTFILE NAME PACKAGES EXIT -> sets verdict and detail
classify() {
  local errfile="" out rc=0 err=""
  errfile="$(mktemp "${TMPDIR:-/tmp}/ig-classify-err.XXXXXX" 2>/dev/null || true)"
  if [ -n "$errfile" ]; then
    out="$(python3 -I "$classify" "$1" "$2" "$3" "$4" 2>"$errfile")" || rc=$?
    err="$(tr '\n' ' ' <"$errfile")"
    if [ "$rc" -ne 0 ] && [ -s "$errfile" ]; then
      cat "$errfile" >&2
    fi
    rm -f -- "$errfile"
  else
    out="$(python3 -I "$classify" "$1" "$2" "$3" "$4")" || rc=$?
  fi
  if [ "$rc" -ne 0 ]; then
    local msg="${err:-$(printf '%s' "$out" | tr '\n' ' ')}"
    verdict="INFRA"
    detail="classifier failed (exit $rc)${msg:+: $msg}"
    return 0
  fi
  IFS= read -r verdict <<<"$out"
  detail="${out#*$'\n'}"
  if [ -z "$verdict" ]; then
    verdict="INFRA"
    detail="classifier produced empty output"
  fi
}

failures=0
for i in "${selected[@]+"${selected[@]}"}"; do
  id="$(jq -r ".mutations[$i].id" "$manifest")"
  file="$(jq -r ".mutations[$i].file" "$manifest")"
  original="$(jq -r ".mutations[$i].original" "$manifest")"
  mutated="$(jq -r ".mutations[$i].mutated" "$manifest")"
  test_name="$(jq -r ".mutations[$i].detecting_test" "$manifest")"
  pkg="$(jq -r ".mutations[$i].detecting_package" "$manifest")"
  target="$worktree_dir/$file"

  echo "--- $id ---"
  occurrences="$(python3 -I - "$target" "$original" <<'PYEOF'
import sys
with open(sys.argv[1], "r") as f:
    print(f.read().count(sys.argv[2]))
PYEOF
)"

  status=""
  if [[ "$file" == *_linux.go ]] && [ "$(go env GOOS)" != "linux" ]; then
    echo "UNSUPPORTED_PLATFORM: $file is linux-only"
    status="UNSUPPORTED_PLATFORM"
  elif [ "$occurrences" != "1" ]; then
    echo "SOURCE_MISMATCH: expected original snippet exactly once in $file, found $occurrences"
    status="SOURCE_MISMATCH"
  elif ! packages="$(packages_of "$pkg")" || [ -z "$packages" ]; then
    echo "INFRA_ERROR: cannot resolve the detecting package $pkg"; status="INFRA_ERROR"
  else
    run_test "$evidence_dir/$id.baseline.log" "$test_name" "$pkg"
    classify "$evidence_dir/$id.baseline.log" "$test_name" "$packages" "$test_rc"
    if [ "$test_rc" -eq 124 ]; then
      echo "TIMEOUT: the baseline run exceeded ${TEST_TIMEOUT}s"; status="TIMEOUT"
    elif [ "$verdict" = FAILED ]; then
      echo "BASELINE_FAILED: $test_name fails on the unmodified candidate ($detail)"; status="BASELINE_FAILED"
    elif [ "$verdict" = SKIPPED ]; then
      echo "TEST_SKIPPED: $test_name skipped on the unmodified candidate ($detail); no qualified evidence"; status="TEST_SKIPPED"
    elif [ "$verdict" = NOT_RUN ]; then
      echo "TEST_NOT_RUN: $test_name did not execute on the unmodified candidate ($detail)"; status="TEST_NOT_RUN"
    elif [ "$verdict" != PASSED ] || [ "$test_rc" -ne 0 ]; then
      echo "INFRA_ERROR: baseline $verdict, exit $test_rc ($detail)"; status="INFRA_ERROR"
    else
      python3 -I - "$target" "$original" "$mutated" <<'PYEOF'
import sys
path, original, mutated = sys.argv[1:4]
with open(path, "r") as f:
    data = f.read()
if data.count(original) != 1:
    sys.exit(1)
with open(path, "w") as f:
    f.write(data.replace(original, mutated, 1))
PYEOF
      build_rc=0
      case "$file" in
      *.py) timeout "$BUILD_TIMEOUT" python3 -I -c 'import sys; compile(open(sys.argv[1]).read(), sys.argv[1], "exec")' "$target" >"$evidence_dir/$id.build.log" 2>&1 || build_rc=$? ;;
      *) timeout "$BUILD_TIMEOUT" bash -c 'cd "$1" && go build ./...' _ "$worktree_dir" >"$evidence_dir/$id.build.log" 2>&1 || build_rc=$? ;;
      esac
      if [ "$build_rc" -eq 124 ]; then
        echo "TIMEOUT: build exceeded ${BUILD_TIMEOUT}s"; status="TIMEOUT"
      elif [ "$build_rc" -ne 0 ]; then
        echo "COMPILE_ERROR: the mutation does not compile (see $evidence_dir/$id.build.log)"; status="COMPILE_ERROR"
      else
        run_test "$evidence_dir/$id.test.log" "$test_name" "$pkg"
        classify "$evidence_dir/$id.test.log" "$test_name" "$packages" "$test_rc"
        if [ "$test_rc" -eq 124 ]; then
          echo "TIMEOUT: $test_name exceeded ${TEST_TIMEOUT}s with the mutation applied"; status="TIMEOUT"
        elif [ "$verdict" = BUILD_FAILED ]; then
          echo "COMPILE_ERROR: the mutated package's tests do not build"; status="COMPILE_ERROR"
        elif [ "$verdict" = NOT_RUN ]; then
          echo "TEST_NOT_RUN: $test_name did not execute with the mutation applied ($detail)"; status="TEST_NOT_RUN"
        elif [ "$verdict" = SKIPPED ]; then
          echo "TEST_SKIPPED: $test_name skipped with the mutation applied ($detail)"; status="TEST_SKIPPED"
        elif [ "$verdict" = FAILED ] && [ "$test_rc" -ne 0 ]; then
          echo "CAUGHT: $test_name executed on the baseline and failed on the mutant ($detail)"; status="CAUGHT"
        elif [ "$verdict" = PASSED ] && [ "$test_rc" -eq 0 ]; then
          echo "SURVIVED: $test_name executed and still passed with the mutation applied"; status="SURVIVED"
        else
          echo "INFRA_ERROR: mutant $verdict, exit $test_rc ($detail)"; status="INFRA_ERROR"
        fi
      fi
      git -C "$worktree_dir" checkout -- "$file"
    fi
  fi

  [ "$status" = CAUGHT ] || failures=$((failures + 1))
  jq --arg id "$id" --arg status "$status" --arg file "$file" --arg test "$test_name" \
    '. += [{"id": $id, "status": $status, "file": $file, "detecting_test": $test}]' \
    "$results_file" >"$results_file.tmp"
  mv "$results_file.tmp" "$results_file"
done

echo "=== results: $results_file ==="
jq -c '.[]' "$results_file"
if [ "$failures" -gt 0 ]; then
  echo "QUALIFICATION FAILED: $failures of ${#selected[@]} selected mutation(s) did not end CAUGHT"
  exit 1
fi
echo "QUALIFICATION PASSED: all ${#selected[@]} selected mutation(s) CAUGHT"
