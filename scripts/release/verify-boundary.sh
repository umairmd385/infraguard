#!/usr/bin/env bash
# Release-boundary verification (M2-0 P2, IG-M2P-07). Everything is local and
# offline except the zero-packet run, which sends nothing outside a private
# namespace. Writes evidence to OUT (default evidence/release-boundary).
#   1. structural: production source for every supported target, and the
#      dependencies of the shipped command for each of them
#   2. an ordinary release build, inspected (supplementary)
#   3. positive control: the same inspection must FAIL on a fixture-tag build
#   4. that exact release binary, in a no-egress namespace, sends no packet, with
#      and without fixture switches in its environment
#   5. TestShippedAuditSendsNoPacket executes completely and passes
# Exits 0 only if every step ran and held; 3 = BLOCKED (a prerequisite is missing).
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="${1:-$repo/evidence/release-boundary}"
mkdir -p "$out"
cd "$repo"
step() { echo; echo "=== $* ==="; }

step "1. structural boundary (source and dependencies)"
go run ./tools/boundarycheck -root . | tee "$out/boundarycheck.txt"
for target in linux/amd64 linux/arm64 darwin/arm64 windows/amd64; do
  for cgo in 0 1; do
    deps="$out/deps-${target%/*}-${target#*/}-cgo$cgo.txt"
    CGO_ENABLED=$cgo GOOS="${target%/*}" GOARCH="${target#*/}" go list -deps -f '{{.ImportPath}}' ./cmd/infraguard >"$deps"
    rc=0
    grep -xE 'testing|net/http/httptest|testing/(iotest|fstest|quick)' "$deps" || rc=$?
    [ "$rc" -eq 1 ] || { echo "VIOLATION: the shipped command links a testing package on $target (grep $rc)" >&2; exit 1; }
    echo "dependencies $target cgo=$cgo: $(wc -l <"$deps") packages, no testing package"
  done
done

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
rm -f -- "$out/infraguard-fixture"

step "4. zero-packet verification of the release binary"
rc=0
bash scripts/qualification/binary-no-traffic.sh "$out/infraguard" >"$out/zero-packet.txt" 2>&1 || rc=$?
tail -n 3 "$out/zero-packet.txt"
if [ "$rc" -eq 2 ]; then echo "BLOCKED: the zero-packet run could not be made"; exit 3; fi
[ "$rc" -eq 0 ] || { echo "FAIL: zero-packet verification (exit $rc)"; exit 1; }

step "5. TestShippedAuditSendsNoPacket executes and passes"
rc=0
go test -json -count=1 -run '^TestShippedAuditSendsNoPacket$' ./cmd/infraguard >"$out/shipped-test.json" 2>&1 || rc=$?
package="$(go list ./cmd/infraguard)"
python3 -I scripts/qualification/classify_gotest.py "$out/shipped-test.json" TestShippedAuditSendsNoPacket "$package" "$rc" >"$out/shipped-test.verdict"
{ read -r verdict; read -r detail; } <"$out/shipped-test.verdict"
echo "$verdict: $detail (go test exit $rc)"
[ "$verdict" = PASSED ] && [ "$rc" -eq 0 ] || { echo "FAIL: the shipped-command test did not pass completely"; exit 1; }
echo; echo "RELEASE BOUNDARY VERIFIED"
