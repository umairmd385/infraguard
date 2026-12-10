#!/usr/bin/env bash
# Tests the isolation harness itself, using only local infrastructure (M2-0 P2,
# P2-I03, P2-I06, P2-I08). Leaky namespaces are built from veth pairs between
# namespaces we create; nothing leaves this machine. Failures of setup, of
# observation and of conversion are injected into a temporary COPY of the scripts
# or by stand-in tools on PATH, never by a switch in the harness.
# Needs TMPDIR on ext4. Exit 0: every control behaved. 3: BLOCKED.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
fail=0
ok() { echo "ok: $*"; }
ko() { echo "FAIL: $*"; fail=1; }

if ! unshare -Urnm bash -c 'ip link add t0 type veth peer name t1' 2>/dev/null; then
  echo "BLOCKED: cannot create a veth pair in an unprivileged namespace; the positive controls cannot run"; exit 3
fi
top="$(mktemp -d)" || exit 3
trap 'rm -rf -- "${top:?}"' EXIT

# 1. a clean harness namespace runs the command, which sees only loopback
out="$(bash "$here/isolate.sh" -- cat /proc/net/dev 2>"$top/e")"; rc=$?
if [ $rc -eq 0 ] && [ "$(awk -F: 'NR>2{gsub(/ /,"",$1); print $1}' <<<"$out")" = lo ]; then ok "a clean namespace runs the command (only lo visible)"; else ko "clean namespace: rc=$rc: $out $(cat "$top/e")"; fi

# 2. positive controls: each real leak must be observed (exit 1), and is shown to be real
leaky() { # NAME SETUP-IN-INNER-NS
  res="$(unshare -Urnm bash -c '
    here=$1; setup=$2
    ip link set lo up
    ip link add v0 type veth peer name v1 || exit 90
    unshare -n sleep 30 & inner=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do sleep 0.2; [ "$(readlink /proc/$inner/ns/net)" != "$(readlink /proc/$$/ns/net)" ] && break; done
    ip link set v1 netns "$inner" || exit 91
    ip addr add 10.99.0.1/24 dev v0 && ip link set v0 up
    nsenter -t "$inner" -n bash -c "ip link set lo up; ip addr add 10.99.0.2/24 dev v1; ip link set v1 up; $setup"
    rx0=$(awk -F"[: ]+" "\$2==\"v0\"{print \$4}" /proc/net/dev)
    nsenter -t "$inner" -n bash -c "echo x >/dev/udp/10.99.0.1/9" 2>/dev/null
    rx1=$(awk -F"[: ]+" "\$2==\"v0\"{print \$4}" /proc/net/dev)
    echo "leak-reaches-outside=$([ "$rx1" -gt "$rx0" ] && echo yes || echo no)"
    nsenter -t "$inner" -n python3 -I "$here/verify_no_egress.py"; echo "verifier-exit=$?"
    kill "$inner"
  ' _ "$here" "$2" 2>&1)"
  if grep -q 'verifier-exit=1' <<<"$res" && grep -q 'leak-reaches-outside=yes' <<<"$res"; then ok "refused: $1 (the path really reaches the outside end)"; else ko "NOT refused: $1"; sed 's/^/    /' <<<"$res"; fi
}
leaky "a veth interface with a default route" "ip route add default via 10.99.0.1"
leaky "a second interface and no default route" ":"
only_lo() { # NAME SETUP WANTED-EXIT
  res="$(unshare -Urnm bash -c 'ip link set lo up; eval "$2"; python3 -I "$1/verify_no_egress.py"; echo "verifier-exit=$?"' _ "$here" "$2" 2>&1)"
  if grep -q "verifier-exit=$3" <<<"$res"; then ok "$1"; else ko "$1: $res"; fi
}
only_lo "a clean loopback-only namespace is allowed" ":" 0
only_lo "a route on a loopback-only namespace is refused" "ip route add 192.0.2.0/24 dev lo" 1
only_lo "loopback down (no readable IPv4 table) is BLOCKED, not allowed" "ip link set lo down" 3

# A copy of the scripts whose verifier is replaced, to inject observation failures.
copy() { # NAME VERIFIER-BODY
  d="$top/$1"; mkdir -p "$d/scripts/fixture" "$d/scripts/qualification"
  cp "$here/isolate.sh" "$here/run-fixture-tests.sh" "$d/scripts/fixture/"
  cp "$repo/scripts/qualification/classify_gotest.py" "$d/scripts/qualification/"
  printf '%s\n' "$2" >"$d/scripts/fixture/verify_no_egress.py"
  cp -r "$repo/go.mod" "$repo/go.sum" "$repo/internal" "$repo/tools" "$repo/cmd" "$d/"
  echo "$d"
}
ran() { grep -qs '=== RUN' "$1"/ev/*.raw; }
fixture() { # DIR ARGS... -> rc; output in DIR/out.txt
  local d=$1; shift
  FIXTURE_EVIDENCE_DIR="$d/ev" bash "$d/scripts/fixture/run-fixture-tests.sh" "$@" >"$d/out.txt" 2>&1
}
expect_stop() { # NAME DIR WANTED-RC ARGS...
  local name=$1 d=$2 want=$3; shift 3
  fixture "$d" "$@"; rc=$?
  if [ $rc -eq "$want" ] && ! ran "$d"; then ok "$name (exit $rc, no test run)"; else ko "$name: exit $rc, want $want"; tail -n 5 "$d/out.txt" | sed 's/^/    /'; fi
}
pkg=./tools/boundarycheck

# 3. observation failures
d="$(copy refuse 'raise SystemExit(1)')"
bash "$d/scripts/fixture/isolate.sh" -- touch "$d/ran" >/dev/null 2>&1; rc=$?
[ $rc -eq 4 ] && [ ! -e "$d/ran" ] && ok "isolate.sh exits 4 and runs nothing when a way out is observed" || ko "isolate.sh refuse: rc=$rc"
expect_stop "the fixture runner refuses a namespace with a way out" "$d" 4 $pkg
d="$(copy block 'raise SystemExit(3)')"
bash "$d/scripts/fixture/isolate.sh" -- touch "$d/ran" >/dev/null 2>&1; rc=$?
[ $rc -eq 3 ] && [ ! -e "$d/ran" ] && ok "isolate.sh exits 3 and runs nothing when isolation cannot be shown" || ko "isolate.sh block: rc=$rc"
expect_stop "the fixture runner blocks when isolation cannot be shown" "$d" 3 $pkg
d="$(copy crash 'raise RuntimeError("verifier broke")')"
expect_stop "a crashing verifier is not a pass" "$d" 4 $pkg
# clean outside, a way out only from inside the finished root
d="$(copy inner 'import sys; sys.exit(1 if __file__.startswith("/verify/") else 0)')"
expect_stop "the second verification, inside the finished root, really runs" "$d" 4 $pkg

# 4. setup failures: a stand-in tool on PATH that fails
standin() { # NAME TOOL CONDITION
  mkdir -p "$top/bin-$1"
  printf '#!/bin/sh\nif %s; then echo "stand-in %s failure" >&2; exit 1; fi\nexec %s "$@"\n' "$3" "$2" "$(command -v "$2")" >"$top/bin-$1/$2"
  chmod +x "$top/bin-$1/$2"
  echo "$top/bin-$1"
}
real="$(copy real "$(cat "$here/verify_no_egress.py")")"
for spec in 'tmpfs mount case "$*" in *tmpfs*) true;; *) false;; esac' \
            'report-bind mount case "$*" in */tmp) true;; *) false;; esac' \
            'usr-bind mount case "$*" in */usr*) true;; *) false;; esac' \
            'copy cp case "$*" in *-r*) true;; *) false;; esac' \
            'tar tar case "$*" in *-xf*) true;; *) false;; esac'; do
  read -r label tool cond <<<"$spec"
  rm -rf -- "${real:?}/ev"
  PATH="$(standin "$label" "$tool" "$cond"):$PATH" expect_stop "a failing $label step blocks" "$real" 3 $pkg
  grep -q "stand-in $tool failure" "$real/out.txt" || ko "the $label control stopped for another reason: $(tail -n 2 "$real/out.txt")"
done
rm -rf -- "${real:?}/ev"
PATH="$(standin conv go '[ "$1 $2" = "tool test2json" ]'):$PATH" fixture "$real" $pkg; rc=$?
[ $rc -eq 3 ] && ok "a failing event converter is BLOCKED, not a result" || { ko "converter failure: rc=$rc"; tail -n 4 "$real/out.txt"; }
if [ "$(findmnt -T /dev/shm -n -o FSTYPE)" = tmpfs ]; then
  rm -rf -- "${real:?}/ev"
  TMPDIR=/dev/shm expect_stop "a report directory that is not on ext4 blocks" "$real" 3 $pkg
fi

# 5. accounting on the real netguard package
rm -rf -- "${real:?}/ev"
fixture "$real" --count 3 --run '^TestNothingIsDialledWithoutPermission$' ./internal/netguard; rc=$?
if [ $rc -eq 0 ] && grep -q '3 passed, 0 failed, 0 skipped' "$real/out.txt"; then ok "three requested executions are all counted"; else ko "count 3: rc=$rc"; tail -n 4 "$real/out.txt"; fi
fixture "$real" --run '^TestQualifyCancellationRepeated$' --require TestQualifyCancellationRepeated ./internal/netguard; rc=$?
[ $rc -eq 5 ] && ok "a required test that skips is INCOMPLETE, even though it is a tolerated skip elsewhere" || { ko "required skip: rc=$rc"; tail -n 4 "$real/out.txt"; }
fixture "$real" --run '^TestNothingIsDialledWithoutPermission$' --require TestRealLedgerFailureNeverLetsAnythingLeaveUnrecorded ./internal/netguard; rc=$?
[ $rc -eq 5 ] && ok "a required test missing from the run is INCOMPLETE" || ko "required missing: rc=$rc"
fixture "$real" --run '^TestDoesNotExist$' ./internal/netguard; rc=$?
[ $rc -eq 3 ] && ok "a pattern matching no test blocks" || ko "empty selection: rc=$rc"

# 5b. the fixture binary is executed ONLY inside the verified namespace, test
# discovery included (IG-M2-P2R1-M01): a package whose init() ends the process
# wherever there is any interface but loopback.
mkdir -p "$real/probe"
cat >"$real/probe/probe_test.go" <<'GO'
package probe

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func init() {
	b, err := os.ReadFile("/proc/net/dev")
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if err != nil || len(lines) != 3 || !strings.HasPrefix(strings.TrimSpace(lines[2]), "lo:") {
		fmt.Fprintln(os.Stderr, "FIXTURE BINARY INITIALISED OUTSIDE ISOLATION")
		os.Exit(97)
	}
}

func TestProbe(t *testing.T) {}
GO
if python3 -I "$here/verify_no_egress.py" >/dev/null 2>&1; then
  echo "n/a: this host is itself isolated, so the initialisation control cannot be shown here"
else
  rm -rf -- "${real:?}/ev"
  fixture "$real" ./probe; rc=$?
  if [ $rc -eq 0 ] && ! grep -q 'OUTSIDE ISOLATION' "$real/out.txt" && grep -q '1 passed' "$real/out.txt"; then ok "the fixture binary is never executed outside the namespace (discovery included)"; else ko "initialisation ran outside isolation (rc=$rc)"; tail -n 4 "$real/out.txt" | sed 's/^/    /'; fi
fi

# 6. a policy-replacing fixture test FAILS (never skips) outside the harness
if python3 -I "$here/verify_no_egress.py" >/dev/null 2>&1; then
  echo "n/a: this host is itself isolated, so the outside-the-harness control cannot be shown here"
else
  rc=0; (cd "$repo" && go test -json -count=1 -run '^TestNothingIsDialledWithoutPermission$' ./internal/netguard) >"$top/outside.json" 2>&1 || rc=$?
  verdict="$(python3 -I "$repo/scripts/qualification/classify_gotest.py" "$top/outside.json" TestNothingIsDialledWithoutPermission "$(cd "$repo" && go list ./internal/netguard)" "$rc" | head -n 1)"
  if [ "$verdict" = FAILED ] && grep -q "no way out" "$top/outside.json"; then ok "a policy-replacing fixture test fails outside the harness"; else ko "outside the harness the fixture test was $verdict"; fi
fi

[ "$fail" -eq 0 ] && echo "isolation harness tests PASSED" || { echo "isolation harness tests FAILED"; exit 1; }
