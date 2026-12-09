#!/usr/bin/env bash
# Run Go test packages whose fixtures replace the destination policy inside a
# verified no-egress namespace (M2-0 P2, P2-I02, P2-I03, P2-I06).
# Usage: run-fixture-tests.sh [-race] PACKAGE...   (e.g. ./internal/netguard)
# FIXTURE_TEST_ARGS replaces the default "-test.count=1 -test.timeout=600s" (for example
# "-test.count=20 -test.timeout=40m"); INFRAGUARD_QUALIFY is passed through.
# Test binaries are built OUTSIDE (the namespace has no module cache or network);
# they run on a tmpfs root with only the report directory (a qualified ext4
# directory, TMPDIR or ~/.cache) and the system certificates bound in. The
# namespace is verified before anything runs; if it cannot be, nothing runs.
# Exit: 0 all passed and nothing unexpected skipped; 1 a test failed; 3 BLOCKED
# (prerequisite missing); 4 REFUSED (the namespace has a way out); 5 INCOMPLETE
# (a test skipped that is not on the allowed list, e.g. no qualified filesystem).
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
race=""; [ "${1:-}" = "-race" ] && { race="-race"; shift; }
[ $# -gt 0 ] || { echo "usage: run-fixture-tests.sh [-race] PACKAGE..." >&2; exit 2; }
# Skips that are intentional (gated qualification tests, child-process helpers).
allowed_skips="${FIXTURE_ALLOWED_SKIPS:-^(TestQualify|TestCrashHelper|TestCrossProcessHelper|TestConcurrentOSProcessesDoNotCorruptEachOthersRun)}"
out="${FIXTURE_EVIDENCE_DIR:-$repo/evidence/p2/fixture-tests}"
mkdir -p "$out"

if ! unshare -Urnm --pid --fork true 2>/dev/null; then
  echo "BLOCKED: user, network and mount namespaces are unavailable; no fixture test was run" >&2; exit 3
fi
for need in ip findmnt go python3; do command -v "$need" >/dev/null || { echo "BLOCKED: $need is not installed" >&2; exit 3; }; done
state="${TMPDIR:-$HOME/.cache}"
mkdir -p -m 700 "$state"
reports="$(mktemp -d "$state/ig-fixture.XXXXXX")"
work="$(mktemp -d)"
trap 'rm -rf "$work" "$reports"' EXIT
fstype="$(findmnt -T "$reports" -n -o FSTYPE)"
if [ "$fstype" != "ext4" ]; then
  echo "BLOCKED: the report directory is on $fstype, not ext4 (set TMPDIR to a directory on ext4 that only you can write); no fixture test was run" >&2; exit 3
fi

status=0
for pkg in "$@"; do
  name="$(echo "$pkg" | tr '/.' '__')"
  dir="${pkg#./}"  # relative to the repository root
  import="$(cd "$repo" && go list "$pkg")" || { echo "BLOCKED: cannot resolve $pkg" >&2; exit 3; }
  (cd "$repo" && CGO_ENABLED=${CGO_ENABLED:-1} go test -c $race -o "$work/$name.test" "$pkg") || { echo "BLOCKED: $pkg did not build" >&2; exit 3; }
  [ -x "$work/$name.test" ] || { echo "BLOCKED: $pkg has no tests" >&2; exit 3; }
  # the package's own directory inside a copy of the source tree (some tests read ../..)
  rm -rf "$work/src"; mkdir -p "$work/src"
  (cd "$repo" && find . \( -path ./.git -o -path ./evidence -o -path ./bin -o -path '*/.claude-flow' -o -path '*/.swarm' \) -prune -o -type f \( -name '*.go' -o -name go.mod -o -path '*/testdata/*' \) -print0 | tar --null -T - -cf -) | tar -C "$work/src" -xf -
  echo "=== $pkg in a verified no-egress namespace (binary sha256 $(sha256sum "$work/$name.test" | cut -c1-16)...) ==="
  unshare -Urnm --pid --fork bash -c '
    here=$1 work=$2 name=$3 dir=$4 reports=$5 race=$6 targs=$7
    ip link set lo up || { echo "BLOCKED: cannot bring loopback up" >&2; exit 3; }
    if ! bash "$here/verify-no-egress.sh" >&2; then echo "REFUSED: the namespace has a path out; no test was run" >&2; exit 4; fi
    root=$work/root; mkdir -p "$root"
    mount -t tmpfs -o mode=755 none "$root"
    mkdir -p "$root/proc" "$root/tmp" "$root/etc/ssl" "$root/usr" "$root/dev"
    mount -t proc proc "$root/proc" || { echo "BLOCKED: cannot mount /proc in a new pid namespace" >&2; exit 3; }
    mount --bind "$reports" "$root/tmp"; chmod 700 "$root/tmp"
    mount --bind /etc/ssl "$root/etc/ssl"
    mount --bind /usr "$root/usr"   # loader, libc (a -race binary is dynamically linked) and ca-certificates
    for d in lib lib64 bin sbin; do [ -L "/$d" ] && ln -s "$(readlink "/$d")" "$root/$d"; done
    cp /etc/resolv.conf /etc/hosts "$root/etc/" 2>/dev/null
    : >"$root/dev/null"; mount --bind /dev/null "$root/dev/null"
    cp -r "$work/src" "$root/repo"; cp "$work/$name.test" "$root/repo/$dir/t.test"
    # a probe from inside the finished root: the verifier ran before; run it again over /proc as the test will see it
    pkgdir=/repo/$dir
    exec unshare --root="$root" --wd="$pkgdir" "$(command -v env)" -i PATH=/ TMPDIR=/tmp HOME=/tmp ${INFRAGUARD_QUALIFY:+INFRAGUARD_QUALIFY=$INFRAGUARD_QUALIFY} "$pkgdir/t.test" -test.v=test2json $targs
  ' _ "$here" "$work" "$name" "$dir" "$reports" "$race" "${FIXTURE_TEST_ARGS:--test.count=1 -test.timeout=600s}" 2>"$out/$name.stderr" | (cd "$repo" && go tool test2json -t -p "$import") >"$out/$name.json"
  rc=${PIPESTATUS[0]}
  cat "$out/$name.stderr" >&2
  if [ "$rc" -eq 3 ] || [ "$rc" -eq 4 ]; then echo "exit $rc: the fixture tests did not run" >&2; exit "$rc"; fi
  # what the stream proves: failures, and skips that are not on the allowed list
  python3 -I - "$out/$name.json" "$allowed_skips" <<'PYEOF'
import json, re, sys
ev = [json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")]
allowed = re.compile(sys.argv[2])
top = lambda e: e.get("Test") and "/" not in e["Test"]
res = {}
for e in ev:
    if e.get("Test") and e["Action"] in ("pass", "fail", "skip"):
        res[e["Test"]] = e["Action"]
n = {a: sum(1 for t, r in res.items() if r == a and "/" not in t) for a in ("pass", "fail", "skip")}
bad_skips = sorted(t for t, r in res.items() if r == "skip" and not allowed.match(t.split("/")[0]))
fails = sorted(t for t, r in res.items() if r == "fail")
print(f"tests: {n['pass']} passed, {n['fail']} failed, {n['skip']} skipped (top level)")
for t in fails: print("FAIL:", t)
for t in bad_skips: print("UNEXPECTED SKIP:", t)
sys.exit(1 if fails else 5 if bad_skips or not res else 0)
PYEOF
  prc=$?
  [ "$prc" -eq 0 ] || { [ "$status" -eq 1 ] || status=$prc; }
  [ "$rc" -eq 0 ] || [ "$prc" -ne 0 ] || status=1
done
case $status in
  0) echo "FIXTURE TESTS PASSED" ;;
  1) echo "FIXTURE TESTS FAILED" ;;
  5) echo "FIXTURE TESTS INCOMPLETE: a test was skipped that is not on the allowed list" ;;
esac
exit $status
