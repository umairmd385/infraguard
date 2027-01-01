#!/usr/bin/env bash
# Tests of the qualification gating scripts (IG-M1C-IR-05, IR-06). No network.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
failed=0
expect() { # name, wanted exit code, command...
  local name=$1 want=$2 got=0
  shift 2
  "$@" >"$tmp/out" 2>&1 || got=$?
  if [ "$got" -ne "$want" ]; then
    echo "FAIL $name: exit $got, want $want"
    failed=1
  fi
}

# Fuzz duration: only the approved values, never evaluated. "go" is a stand-in.
mkdir "$tmp/bin"
printf '#!/bin/sh\necho "$@" >> "%s"\n' "$tmp/go.log" >"$tmp/bin/go"
chmod +x "$tmp/bin/go"
fuzz() { PATH="$tmp/bin:$PATH" FUZZTIME="$1" bash ./fuzz.sh; }
for good in 3m 5m 10m; do expect "fuzz $good" 0 fuzz "$good"; done
targets="$(python3 -I -c 'from pathlib import Path; s = Path("fuzz.sh").read_text(); print(len(s.split("<<\x27TARGETS\x27\n")[1].split("\nTARGETS")[0].splitlines()))')"
[ "$(grep -c -- '-fuzz ' "$tmp/go.log")" -eq "$((targets * 3))" ] || { echo "FAIL fuzz: target count mismatch"; failed=1; }
rm -f "$tmp/go.log"
for bad in '' 1h '3m;touch x' '$(touch '"$tmp"'/pwned)' '3m"; touch '"$tmp"'/pwned; "'; do
  expect "fuzz [$bad]" 1 fuzz "$bad"
done
[ ! -e "$tmp/pwned" ] && [ ! -e "$tmp/go.log" ] || { echo "FAIL fuzz: a bad value was executed or used"; failed=1; }

# Mandatory tests: a skip or an absence is INCOMPLETE (2), a failure is 1.
printf -- '--- PASS: TestA (0s)\n    --- PASS: TestA/x (0s)\n--- SKIP: TestCrashHelper (0s)\nPASS\nok  p 1s\n' >"$tmp/good"
printf -- '--- PASS: TestA (0s)\n--- SKIP: TestB (0s)\nok  p 1s\n' >"$tmp/skip"
printf -- '--- PASS: TestA (0s)\n    --- SKIP: TestA/x (0s)\nok  p 1s\n' >"$tmp/subskip"
printf -- '--- FAIL: TestA (0s)\nFAIL\n' >"$tmp/fail"
expect "all passed" 0 bash ./require-pass.sh "$tmp/good" TestA
expect "skipped" 2 bash ./require-pass.sh "$tmp/skip" TestA
expect "skipped subtest" 2 bash ./require-pass.sh "$tmp/subskip" TestA
expect "absent" 2 bash ./require-pass.sh "$tmp/good" TestA TestMissing
expect "prefix is not the test" 2 bash ./require-pass.sh "$tmp/good" Test
expect "failed" 1 bash ./require-pass.sh "$tmp/fail" TestA
expect "no log" 2 bash ./require-pass.sh "$tmp/none" TestA

# Overall status: only every step succeeding is PASS.
status() { QUALIFICATION_STATUS_FILE="$tmp/status" bash ./status.sh "$@"; }
word() { head -1 "$tmp/status" 2>/dev/null; }
check() { # wanted word, wanted exit, pairs...
  local want=$1 code=$2
  shift 2
  rm -f "$tmp/status"
  expect "status $*" "$code" status "$@"
  [ "$(word)" = "$want" ] || { echo "FAIL status $*: $(word), want $want"; failed=1; }
}
check PASS 0 a:success: b:success:0
check FAIL 1 a:failure: b:success:0
check INCOMPLETE 2 a:success: b:failure:2
check INCOMPLETE 2 a:skipped: b:success:0
check INCOMPLETE 2 a:cancelled:
check INCOMPLETE 2 a::
check FAIL 1 a:failure:1 b:failure:2
check INCOMPLETE 2

# A mandatory command: its failure is 1, being unable to run it is 2, and the
# code is reported to the workflow.
mandatory() {
  rm -f "$tmp/output"
  GITHUB_OUTPUT="$tmp/output" bash ./mandatory.sh "$tmp/log" "$@"
}
code() { sed -n 's/^code=//p' "$tmp/output" 2>/dev/null; }
step() { # wanted code, required tests, command...
  local want=$1
  shift
  expect "mandatory $*" "$want" mandatory "$@"
  [ "$(code)" = "$want" ] || { echo "FAIL mandatory $*: reported $(code), want $want"; failed=1; }
}
step 0 TestA -- cat "$tmp/good"
step 2 TestA -- cat "$tmp/skip"
step 2 TestMissing -- cat "$tmp/good"
step 1 TestA -- cat "$tmp/fail"
step 1 TestA -- sh -c 'cat "$0"; exit 1' "$tmp/good"
step 2 TestA -- sh -c 'echo "NOT RUN"; exit 2'
step 2 "" -- sh -c 'exit 3'
step 2 "" -- sh -c 'exit 4'
step 2 "" -- sh -c 'exit 5'
step 1 "" -- sh -c 'exit 1'
step 0 "" -- true

# Every step of the workflow, prerequisites included, counts toward the status,
# and each exit code a step reports is passed on.
workflow=../../.github/workflows/qualify.yml
for id in $(sed -n 's/^        id: //p' "$workflow"); do
  grep -q "steps\.$id\.outcome" "$workflow" || { echo "FAIL workflow: $id is not counted"; failed=1; }
done
for id in environment ext4 namespaces race collection sarif repeat_netguard ledger store cancellation packet release notraffic shutdown; do
  grep -q "steps\.$id\.outputs\.code" "$workflow" || { echo "FAIL workflow: no exit code from $id"; failed=1; }
done

# One architecture's failure must not cancel the other, and a capture that
# cannot run must say why where it can be read without the logs.
grep -q '^      fail-fast: false$' "$workflow" || { echo "FAIL workflow: one architecture can cancel the other"; failed=1; }
grep -q 'kernel.apparmor_restrict_unprivileged_userns=0' "$workflow" || { echo "FAIL workflow: namespaces are not enabled for the capture"; failed=1; }
grep -qF 'NOT RUN on this runner ($reason)' "$workflow" || { echo "FAIL workflow: the reason for NOT RUN is not reported"; failed=1; }

# Test entrypoints (IG-M2-P2-M02): no workflow runs netguard or the whole module
# with plain go test, the shared entrypoint is used, and prerequisites come first.
for f in "$workflow" ../../.github/workflows/ci.yml; do
  if grep -E 'go test [^#]*(\./internal/netguard|[ ]\./\.\.\.)' "$f"; then echo "FAIL workflow: $f runs unrestricted tests"; failed=1; fi
  grep -q 'scripts/test.sh' "$f" || { echo "FAIL workflow: $f does not use the test entrypoint"; failed=1; }
  grep -q 'scripts/release/verify-boundary.sh' "$f" || { echo "FAIL workflow: $f does not verify the release boundary"; failed=1; }
  first_ns="$(grep -n 'apparmor_restrict_unprivileged_userns=0' "$f" | head -n 1 | cut -d: -f1)"
  first_use="$(grep -nE 'scripts/(test\.sh|fixture/|release/|qualification/packet)' "$f" | head -n 1 | cut -d: -f1)"
  [ -n "$first_ns" ] && [ "$first_ns" -lt "$first_use" ] || { echo "FAIL workflow: $f uses namespaces before enabling them"; failed=1; }
  for s in $(grep -oE 'scripts/[A-Za-z0-9_./-]+\.sh' "$f"); do [ -f "../../$s" ] || { echo "FAIL workflow: $f names a missing script $s"; failed=1; }; done
done
grep -q 'bash scripts/test.sh' ../../Makefile || { echo "FAIL Makefile does not use the test entrypoint"; failed=1; }

[ "$failed" -eq 0 ] && echo "gating tests passed"
exit "$failed"
