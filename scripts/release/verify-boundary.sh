#!/usr/bin/env bash
# Release-boundary verification (M2-0 P2, IG-M2P-07). Everything is local and
# offline except the zero-packet run, which sends nothing outside a private
# namespace. Writes evidence to OUT (default evidence/p2/release).
#   1. structural: production source and dependencies (tools/boundarycheck)
#   2. an ordinary release build, inspected (supplementary)
#   3. positive control: the same inspection must FAIL on a fixture-tag build
#   4. that exact release binary, in a no-egress namespace, sends no packet, with
#      and without fixture switches in its environment
#   5. TestShippedAuditSendsNoPacket EXECUTES and passes (a skip is not a pass)
# Exits 0 only if every step ran and held; 3 = BLOCKED (a prerequisite is missing).
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="${1:-$repo/evidence/p2/release}"
mkdir -p "$out"
cd "$repo"
step() { echo; echo "=== $* ==="; }

step "1. structural boundary (source and dependencies)"
go run ./tools/boundarycheck -root . | tee "$out/boundarycheck.txt"
# dependencies: the shipped command must not link the testing packages
CGO_ENABLED=0 go list -deps -f '{{.ImportPath}}' ./cmd/infraguard >"$out/deps.txt"
if grep -xE 'testing|net/http/httptest|testing/(iotest|fstest|quick)' "$out/deps.txt"; then
  echo "VIOLATION: the shipped command links a testing package" >&2; exit 1
fi
echo "dependencies: $(wc -l <"$out/deps.txt") packages linked, no testing package"

step "2. ordinary release build"
CGO_ENABLED=0 go build -trimpath -o "$out/infraguard" ./cmd/infraguard
go version -m "$out/infraguard" >"$out/buildinfo.txt"
bash scripts/release/inspect-binary.sh "$out/infraguard" | tee "$out/inspect-release.txt"

step "3. positive control: a fixture-tag build must be detected"
CGO_ENABLED=0 go build -trimpath -tags infraguard_testchecks -o "$out/infraguard-fixture" ./cmd/infraguard
rc=0
bash scripts/release/inspect-binary.sh "$out/infraguard-fixture" >"$out/inspect-fixture-build.txt" 2>&1 || rc=$?
cat "$out/inspect-fixture-build.txt"
if [ "$rc" -ne 1 ]; then
  echo "FAIL: the inspection did not detect a fixture build (exit $rc)" >&2
  exit 1
fi
echo "positive control held: the fixture build is detected"
rm -f "$out/infraguard-fixture"

step "4. zero-packet verification of the release binary"
rc=0
bash scripts/qualification/binary-no-traffic.sh "$out/infraguard" >"$out/zero-packet.txt" 2>&1 || rc=$?
tail -n 3 "$out/zero-packet.txt"
if [ "$rc" -eq 2 ]; then echo "BLOCKED: $(grep -h 'NOT RUN' "$out/zero-packet.txt" | head -n 1)"; exit 3; fi
[ "$rc" -eq 0 ] || { echo "FAIL: zero-packet verification (exit $rc)"; exit 1; }

step "5. TestShippedAuditSendsNoPacket executes and passes"
go test -json -count=1 -run '^TestShippedAuditSendsNoPacket$' ./cmd/infraguard >"$out/shipped-test.json" 2>&1 || true
{ read -r verdict; read -r detail; } < <(python3 -I scripts/qualification/classify_gotest.py "$out/shipped-test.json" TestShippedAuditSendsNoPacket cmd/infraguard)
echo "$verdict: $detail" | tee "$out/shipped-test.verdict"
[ "$verdict" = PASSED ] || { echo "FAIL: the shipped-command test did not pass (a skip does not count)"; exit 1; }
echo; echo "RELEASE BOUNDARY VERIFIED"
