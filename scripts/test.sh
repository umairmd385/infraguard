#!/usr/bin/env bash
# The one test entrypoint: `make test`, ci.yml and qualify.yml all run this.
#
#   1. every package except internal/netguard with -race;
#   2. internal/netguard, whose fixtures replace the destination policy, with
#      -race inside the verified no-egress namespace;
#   3. the tests of the Python qualification and isolation tools.
#
# Prerequisites: TMPDIR on ext4 under a path only you (or root) can write, and
# unprivileged user namespaces. A skipped test is INCOMPLETE unless it is one of
# the exact gated tests named below. Exit 0 passed, 1 failed, 3 BLOCKED,
# 5 INCOMPLETE. Run it in a clean checkout: Go files under an ignored evidence/
# directory make package discovery fail, and that failure is not bypassed.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
fstype="$(findmnt -T "${TMPDIR:-/tmp}" -n -o FSTYPE)" || { echo "BLOCKED: cannot inspect TMPDIR" >&2; exit 3; }
if [ "$fstype" != ext4 ]; then
  echo "BLOCKED: TMPDIR (${TMPDIR:-/tmp}) is on $fstype, not ext4; the report-store tests would skip. See docs/DEVELOPING.md" >&2
  exit 3
fi

# gated qualification tests (each has its own step) and subprocess helpers
allowed="TestQualifyShutdownLatency TestQualifyFullReportLifecycle TestQualifyResourceLimits TestCrashHelper TestCrossProcessHelper TestConcurrentOSProcessesDoNotCorruptEachOthersRun"
[ "$(go env GOARCH)" = amd64 ] || allowed="$allowed TestUnsupportedArchitectureBinaryRefuses"

pkgs="$(go list ./...)" # a failing list stops here; it must not shrink the test set
rest="$(printf '%s\n' "$pkgs" | grep -v '/internal/netguard$')"
log="$(mktemp)"
trap 'rm -f -- "${log:?}"' EXIT
rc=0
# shellcheck disable=SC2086 # a list of import paths
go test -race -count=1 -timeout 40m -json $rest >"$log" || rc=$?
srs=0
python3 -I - "$log" "$allowed" <<'PY' || srs=$?
import json, sys
events = []
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    if line.startswith("{"):
        events.append(json.loads(line))
allowed = set(sys.argv[2].split())
ran = [e for e in events if e.get("Test") and "/" not in e["Test"] and e["Action"] in ("pass", "fail", "skip")]
count = {a: sum(1 for e in ran if e["Action"] == a) for a in ("pass", "fail", "skip")}
failed = {(e.get("Package"), e["Test"].split("/")[0]) for e in events if e.get("Test") and e["Action"] == "fail"}
for e in events:
    if e["Action"] == "output" and (not e.get("Test") or (e.get("Package"), e["Test"].split("/")[0]) in failed):
        if e.get("Test") or any(w in e["Output"] for w in ("ok ", "FAIL", "panic", "?")):
            print(e["Output"], end="")
    if e["Action"] == "build-output":
        print(e["Output"], end="")
unexpected = sorted({e["Test"] for e in events if e.get("Test") and e["Action"] == "skip" and e["Test"].split("/")[0] not in allowed})
print(f"executions outside netguard: {count['pass']} passed, {count['fail']} failed, {count['skip']} skipped (top level)")
for t in unexpected:
    print("UNEXPECTED SKIP:", t)
sys.exit(5 if unexpected or not ran else 0)
PY
[ "$rc" -eq 0 ] || { echo "TESTS FAILED (go test exit $rc)"; exit 1; }

bash scripts/fixture/run-fixture-tests.sh --race --timeout 40m ./internal/netguard
python3 -I -m unittest discover -s scripts/qualification -p 'test_*.py'
python3 -I -m unittest discover -s scripts/fixture -p 'test_*.py'

[ "$srs" -eq 0 ] || { echo "INCOMPLETE: see the unexpected skips above"; exit 5; }
echo "ALL TESTS PASSED"
