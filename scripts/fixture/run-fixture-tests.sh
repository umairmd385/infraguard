#!/usr/bin/env bash
# Run Go test packages whose fixtures replace the destination policy inside a
# verified no-egress namespace (M2-0 P2, P2-I02, P2-I03, P2-I06).
#
# Usage: run-fixture-tests.sh [--race] [--count N] [--run REGEX] [--timeout D]
#                             [--qualify] [--require TEST]... PACKAGE...
#   --qualify   set INFRAGUARD_QUALIFY=1 for the tests
#   --require   TEST must be part of the run, execute and pass (never skip)
#
# Test binaries are built OUTSIDE (the namespace has no module cache or network);
# they run on a tmpfs root holding a copy of the source tree, a bound report
# directory on ext4 (under TMPDIR or ~/.cache), /usr and the system certificates.
# The binary is executed ONLY inside the finished root, test discovery included.
# The namespace is verified before the root is built and again from inside the
# finished root. Every setup step must succeed. The list of tests is taken from
# the binary and every one must run COUNT times; the only skips tolerated are the
# exact names below, and no environment variable can widen them.
#
# Exit: 0 passed; 1 failed (a test, a crash, or inconsistent evidence);
# 3 BLOCKED (a prerequisite or setup step); 4 REFUSED (a way out observed);
# 5 INCOMPLETE (unexpected skip, missing or unfinished execution).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
classifier="$repo/scripts/qualification/classify_gotest.py"
blocked() { echo "BLOCKED: $*" >&2; exit 3; }

race="" count=1 runre="" timeout=600s qualify="" required=()
while [ $# -gt 0 ]; do
  case "$1" in
  --race) race="-race"; shift ;;
  --count) count="${2:?--count needs a value}"; shift 2 ;;
  --run) runre="${2:?--run needs a value}"; shift 2 ;;
  --timeout) timeout="${2:?--timeout needs a value}"; shift 2 ;;
  --qualify) qualify=1; shift ;;
  --require) required+=("${2:?--require needs a value}"); shift 2 ;;
  -*) echo "unknown option $1" >&2; exit 2 ;;
  *) break ;;
  esac
done
[ $# -gt 0 ] || { echo "usage: run-fixture-tests.sh [options] PACKAGE..." >&2; exit 2; }
[[ "$count" =~ ^[1-9][0-9]*$ ]] || { echo "--count must be a positive number" >&2; exit 2; }

# Skips tolerated outside a --require: gated qualification tests that have their
# own step. Exact names per package.
allowed_skips() {
  case "$1" in
  ./internal/netguard) echo "TestQualifyCancellationRepeated,TestQualifyPackets,TestQualifyPacketsFailStop,TestQualifyPacketsHandshake" ;;
  *) echo "" ;;
  esac
}

out="${FIXTURE_EVIDENCE_DIR:-$repo/evidence/fixture-tests}"
mkdir -p "$out"
unshare -Urnm --pid --fork true 2>/dev/null || blocked "user, network, mount and pid namespaces are unavailable; no fixture test was run"
for need in ip findmnt go python3 tar mount; do command -v "$need" >/dev/null || blocked "$need is not installed"; done
state="${TMPDIR:-$HOME/.cache}"
mkdir -p -m 700 "$state" || blocked "cannot create $state"
reports="$(mktemp -d "$state/ig-fixture.XXXXXX")" || blocked "cannot create the report directory"
work="$(mktemp -d)" || blocked "cannot create a work directory"
cleanup() { rm -rf -- "${work:?}" "${reports:?}"; }
trap cleanup EXIT
fstype="$(findmnt -T "$reports" -n -o FSTYPE)" || blocked "cannot determine the report directory's filesystem"
[ "$fstype" = ext4 ] || blocked "the report directory is on $fstype, not ext4 (set TMPDIR to a directory on ext4 that only you can write); no fixture test was run"

status=0
worst() { # keep the most serious: 1 over 5
  if [ "$1" -eq 1 ] || [ "$status" -eq 0 ]; then status=$1; fi
}
for pkg in "$@"; do
  name="$(printf '%s' "$pkg" | tr '/.' '__')"
  dir="${pkg#./}"
  import="$(cd "$repo" && go list "$pkg")" || blocked "cannot resolve $pkg"
  (cd "$repo" && go test -c $race -o "$work/$name.test" "$pkg") || blocked "$pkg did not build"
  [ -x "$work/$name.test" ] || blocked "$pkg has no tests"

  # the package's own directory inside a copy of the source tree (some tests read ../..)
  src="$work/$name.src"
  mkdir -p "$src"
  (cd "$repo" && find . \( -path ./.git -o -path ./evidence -o -path ./bin -o -path '*/.claude-flow' -o -path '*/.swarm' \) -prune -o -type f \( -name '*.go' -o -name go.mod -o -path '*/testdata/*' \) -print0 | tar --null -T - -cf -) | tar -C "$src" -xf - || blocked "cannot copy the source tree"

  echo "=== $pkg in a verified no-egress namespace (binary sha256 $(sha256sum "$work/$name.test" | cut -c1-16)...) ==="
  marker="$work/$name.setup-ok"
  rc=0
  unshare -Urnm --pid --fork bash -c '
    set -euo pipefail
    here=$1 work=$2 name=$3 dir=$4 reports=$5 marker=$6 count=$7 runre=$8 timeout=$9 qualify=${10}
    setup_failed() { echo "BLOCKED: setup step failed (line $1); no test was run" >&2; exit 3; }
    trap "setup_failed \$LINENO" ERR
    verify() { # runs the given verifier command; 1 = a way out, anything else nonzero = cannot show isolation
      local rc=0
      "$@" >&2 || rc=$?
      case $rc in
        0) ;;
        1) echo "REFUSED: the namespace has a path out; no test was run" >&2; trap - ERR; exit 4 ;;
        *) echo "BLOCKED: isolation could not be shown; no test was run" >&2; trap - ERR; exit 3 ;;
      esac
    }
    ip link set lo up
    verify python3 -I "$here/verify_no_egress.py"
    root=$work/$name.root
    mkdir -p "$root"
    mount -t tmpfs -o mode=755 none "$root"
    mkdir -p "$root/proc" "$root/tmp" "$root/etc" "$root/usr" "$root/dev" "$root/verify"
    chmod 755 "$root/etc"
    mount -t proc proc "$root/proc"
    mount --bind "$reports" "$root/tmp"
    chmod 700 "$root/tmp"
    # A copy, not a bind: the guard refuses a trust bundle whose owner it cannot
    # account for, and a bound root-owned file shows the overflow owner here.
    for bundle in /etc/ssl/certs/ca-certificates.crt /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /var/lib/ca-certificates/ca-bundle.pem; do
      if [ -f "$bundle" ]; then
        (umask 022; mkdir -p "$root$(dirname "$bundle")")
        install -m 644 "$bundle" "$root$bundle"
      fi
    done
    mount --bind /usr "$root/usr"   # loader, libc (a -race binary is dynamically linked), python, ca-certificates
    for d in lib lib64 bin sbin; do
      if [ -L "/$d" ]; then ln -s "$(readlink "/$d")" "$root/$d"; fi
    done
    cp /etc/resolv.conf /etc/hosts "$root/etc/"
    : >"$root/dev/null"
    mount --bind /dev/null "$root/dev/null"
    cp -r "$work/$name.src" "$root/repo"
    cp "$work/$name.test" "$root/repo/$dir/t.test"
    cp "$here/verify_no_egress.py" "$root/verify/"
    unsh="$(command -v unshare)"
    # again, from inside the finished root, with the /proc the tests will see
    verify "$unsh" --root="$root" --wd=/ /usr/bin/python3 -I /verify/verify_no_egress.py
    vars=(PATH=/ TMPDIR=/tmp HOME=/tmp)
    [ -z "$qualify" ] || vars+=(INFRAGUARD_QUALIFY=1)
    # Test discovery executes the binary (its init and any TestMain), so it too
    # happens only here, inside the verified root.
    "$unsh" --root="$root" --wd="/repo/$dir" /usr/bin/env -i "${vars[@]}" "/repo/$dir/t.test" "-test.list=${runre:-.}" >"$work/$name.list"
    grep -E "^(Test|Fuzz|Example)" "$work/$name.list" >"$work/$name.expected" ||
      { echo "BLOCKED: no test matches ${runre:-.}" >&2; trap - ERR; exit 3; }
    : >"$marker"
    trap - ERR
    args=(-test.v=test2json "-test.count=$count" "-test.timeout=$timeout")
    [ -z "$runre" ] || args+=("-test.run=$runre")
    exec "$unsh" --root="$root" --wd="/repo/$dir" /usr/bin/env -i "${vars[@]}" "/repo/$dir/t.test" "${args[@]}" 2>&1
  ' _ "$here" "$work" "$name" "$dir" "$reports" "$marker" "$count" "$runre" "$timeout" "$qualify" >"$out/$name.raw" 2>"$out/$name.stderr" || rc=$?
  cat "$out/$name.stderr" >&2
  if [ ! -e "$marker" ]; then
    echo "the fixture tests of $pkg did not run" >&2
    [ "$rc" -eq 4 ] && exit 4
    exit 3
  fi
  printf '%s\n' "$rc" >"$out/$name.exit"   # the test binary's own status
  if ! (cd "$repo" && go tool test2json -t -p "$import") <"$out/$name.raw" >"$out/$name.json"; then
    tr -d '\026' <"$out/$name.raw" >&2 || true
    blocked "the test event converter failed; the run of $pkg proves nothing"
  fi

  needed="$(IFS=,; echo "${required[*]-}")"
  prc=0
  python3 -I "$classifier" --summary "$out/$name.json" "$import" "$work/$name.expected" "$count" "$rc" "$(allowed_skips "$pkg")" "$needed" || prc=$?
  if [ "$prc" -eq 1 ]; then
    python3 -I - "$out/$name.json" <<'PY' >&2 || true
import json, sys
events = []
with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
    for line in f:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict):
            events.append(e)
done_ok = {(e.get("Package"), e["Test"]) for e in events if e.get("Test") and e.get("Action") in ("pass", "skip")}
failed_top = {(e.get("Package"), e["Test"].split("/")[0]) for e in events if e.get("Test") and e.get("Action") == "fail"}
for e in events:
    if e.get("Action") == "output":
        out = str(e.get("Output", ""))
        t = e.get("Test")
        if (not t or (e.get("Package"), t) not in done_ok
                or (e.get("Package"), t.split("/")[0]) in failed_top
                or out.startswith(("panic: ", "fatal error: ", "WARNING: DATA RACE"))):
            print(out, end="")
PY
  fi
  case $prc in
  0) ;;
  1 | 5) worst "$prc" ;;
  *) blocked "the accounting of $pkg failed (exit $prc)" ;;
  esac
done
case $status in
0) echo "FIXTURE TESTS PASSED" ;;
1) echo "FIXTURE TESTS FAILED" ;;
5) echo "FIXTURE TESTS INCOMPLETE" ;;
esac
exit "$status"
