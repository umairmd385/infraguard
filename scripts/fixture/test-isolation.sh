#!/usr/bin/env bash
# Tests the isolation harness itself, using only local infrastructure (M2-0 P2,
# P2-I03 and P2-I08). A deliberately leaky namespace is built from a veth pair
# between two namespaces we create; nothing leaves this machine.
# Exit 0: every control behaved. Exit 3: BLOCKED (namespaces or veth unavailable).
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fail=0
ok() { echo "ok: $*"; }
ko() { echo "FAIL: $*"; fail=1; }

if ! unshare -Urnm bash -c 'ip link add t0 type veth peer name t1' 2>/dev/null; then
  echo "BLOCKED: cannot create a veth pair in an unprivileged namespace; the positive controls cannot run"; exit 3
fi

# 1. a clean harness namespace runs the command, and the command sees no way out
out="$(bash "$here/isolate.sh" -- bash -c 'echo ran; awk -F: "NR>2{gsub(/ /,\"\",\$1);print \$1}" /proc/net/dev' 2>&1)"; rc=$?
if [ $rc -eq 0 ] && grep -q '^ran' <<<"$out" && [ "$(grep -cv '^ran\|^lo$\|^NO EGRESS' <<<"$out")" -eq 0 ]; then ok "a clean namespace runs the command (only lo visible)"; else ko "clean namespace: rc=$rc: $out"; fi

# 2. the command cannot reach a documentation address from inside it
if bash "$here/isolate.sh" -- bash -c 'if (exec 3<>/dev/udp/192.0.2.1/9) 2>/dev/null; then exit 1; fi' >/dev/null 2>&1; then ok "a datagram to 192.0.2.1 finds no route inside the harness"; else ko "192.0.2.1 was reachable inside the harness"; fi

# 3. positive controls: accidental external paths, each built locally, must be REFUSED
leaky() { # NAME SETUP-IN-INNER-NS ; runs the verifier in a namespace given a leak
  name="$1"; setup="$2"
  res="$(unshare -Urnm bash -c '
    here=$1; setup=$2
    ip link set lo up
    ip link add v0 type veth peer name v1 || exit 90
    unshare -n sleep 30 & inner=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do sleep 0.2; [ "$(readlink /proc/$inner/ns/net)" != "$(readlink /proc/$$/ns/net)" ] && break; done
    ip link set v1 netns "$inner" || exit 91
    ip addr add 10.99.0.1/24 dev v0 && ip link set v0 up
    nsenter -t "$inner" -n bash -c "ip link set lo up; ip addr add 10.99.0.2/24 dev v1; ip link set v1 up; $setup"
    # the leak is real: a datagram from inside the leaky namespace reaches the outside end
    rx0=$(awk -F"[: ]+" "\$2==\"v0\"{print \$4}" /proc/net/dev)
    nsenter -t "$inner" -n bash -c "echo x >/dev/udp/10.99.0.1/9" 2>/dev/null
    rx1=$(awk -F"[: ]+" "\$2==\"v0\"{print \$4}" /proc/net/dev)
    echo "leak-reaches-outside=$([ "$rx1" -gt "$rx0" ] && echo yes || echo no)"
    nsenter -t "$inner" -n bash "$here/verify-no-egress.sh"; echo "verifier-exit=$?"
    kill "$inner"
  ' _ "$here" "$setup" 2>&1)"
  if grep -q 'verifier-exit=1' <<<"$res" && grep -q 'leak-reaches-outside=yes' <<<"$res"; then ok "detected: $name (and the path really reaches the outside end)"; else ko "NOT detected: $name"; echo "$res" | sed 's/^/    /'; fi
}
leaky "a veth interface with a default route" "ip route add default via 10.99.0.1"
leaky "a second interface and no default route" ":"
leaky "a route only (blackhole to a documentation range)" "ip route add blackhole 192.0.2.0/24"

# 4. the harness itself refuses to run a command in a leaky namespace (fail closed)
res="$(unshare -Urnm bash -c '
  here=$1
  ip link set lo up; ip link add v0 type veth peer name v1 || exit 90
  ip addr add 10.99.0.1/24 dev v0; ip addr add 10.99.0.2/24 dev v1; ip link set v0 up; ip link set v1 up
  ip route add default via 10.99.0.1 dev v1 2>/dev/null
  bash "$here/verify-no-egress.sh" >/dev/null 2>&1; echo "verifier-exit=$?"
' _ "$here" 2>&1)"
if grep -q 'verifier-exit=1' <<<"$res"; then ok "fail closed: a namespace with extra interfaces is refused by the verifier"; else ko "a leaky namespace was accepted: $res"; fi

# 5. isolate.sh never starts the command when the verifier fails
tmp="$(mktemp -d)"; fake="$tmp/verify-no-egress.sh"; mkdir -p "$tmp/f"; cp "$here/isolate.sh" "$tmp/f/"; printf '#!/usr/bin/env bash\necho EGRESS: forced\nexit 1\n' >"$tmp/f/verify-no-egress.sh"
if bash "$tmp/f/isolate.sh" -- bash -c "touch $tmp/ran" >/dev/null 2>&1; rc=$?; [ $rc -eq 4 ] && [ ! -e "$tmp/ran" ]; then ok "isolate.sh exits 4 and does not run the command when the verifier fails"; else ko "isolate.sh ran the command or exited $rc"; fi
rm -rf "$tmp"

# 6. a route with no extra interface (loopback only) is still refused
res="$(unshare -Urnm bash -c 'ip link set lo up; ip route add blackhole 192.0.2.0/24; bash "$1/verify-no-egress.sh" 2>&1; echo "verifier-exit=$?"' _ "$here" 2>&1)"
if grep -q 'verifier-exit=1' <<<"$res" && ! grep -q 'interface' <<<"$res"; then ok "a route on a loopback-only namespace is refused"; else ko "a route alone was accepted: $res"; fi

# 7. run-fixture-tests.sh never runs a test when the verifier fails
repo="$(cd "$here/../.." && pwd)"
tmp="$(mktemp -d)"; mkdir -p "$tmp/scripts/fixture"; cp "$here/run-fixture-tests.sh" "$tmp/scripts/fixture/"; printf '#!/usr/bin/env bash\necho EGRESS: forced\nexit 1\n' >"$tmp/scripts/fixture/verify-no-egress.sh"
ln -s "$repo/go.mod" "$tmp/go.mod"; ln -s "$repo/internal" "$tmp/internal"; ln -s "$repo/tools" "$tmp/tools"; ln -s "$repo/cmd" "$tmp/cmd"; ln -s "$repo/go.sum" "$tmp/go.sum"
FIXTURE_EVIDENCE_DIR="$tmp/ev" bash "$tmp/scripts/fixture/run-fixture-tests.sh" ./tools/boundarycheck >"$tmp/out.txt" 2>&1; rc=$?
if [ $rc -eq 4 ] && grep -q REFUSED "$tmp/out.txt" && ! grep -q '"Action":"run"' "$tmp"/ev/*.json 2>/dev/null; then ok "run-fixture-tests.sh exits 4 (REFUSED) and runs no test when the namespace check fails"; else ko "run-fixture-tests.sh did not fail closed (rc=$rc)"; sed 's/^/    /' "$tmp/out.txt" | tail -5; fi
rm -rf "$tmp"

# 8. a fixture test that replaces the destination policy FAILS (never skips) outside the harness
if bash "$here/verify-no-egress.sh" >/dev/null 2>&1; then
  echo "n/a: this host is itself isolated, so the outside-the-harness control cannot be shown here"
else
  res="$(cd "$repo" && go test -json -count=1 -run '^TestNothingIsDialledWithoutPermission$' ./internal/netguard 2>&1)"
  verdict="$(python3 -I "$here/../qualification/classify_gotest.py" <(echo "$res") TestNothingIsDialledWithoutPermission internal/netguard | head -n 1)"
  if [ "$verdict" = FAILED ] && grep -q "no way out" <<<"$res"; then ok "a policy-replacing fixture test fails outside the harness (it does not skip or pass)"; else ko "outside the harness the fixture test was $verdict"; fi
fi

# 9. each check fires on its own: synthetic interface and route tables in a real loopback-only
# namespace, so a removed check cannot hide behind another one
syn="$(mktemp -d)"; mkdir -p "$syn/clean/net" "$syn/iface/net" "$syn/route4/net" "$syn/route6/net"
dev_head=$'Inter-|   Receive\n face |bytes\n    lo: 10 1 0 0 0 0 0 0 10 1 0 0 0 0 0 0\n'
r4_head=$'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n'
for d in clean iface route4 route6; do printf '%s' "$dev_head" >"$syn/$d/net/dev"; printf '%s' "$r4_head" >"$syn/$d/net/route"; : >"$syn/$d/net/ipv6_route"; done
printf '  eth0: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n' >>"$syn/iface/net/dev"
printf 'eth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n' >>"$syn/route4/net/route"
printf '%s\n' '00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0' >"$syn/route6/net/ipv6_route"
synth() { # DIR -> verifier exit status in a loopback-only namespace reading that synthetic /proc/net
  unshare -Urnm bash -c 'ip link set lo up; EGRESS_PROC_ROOT=$2 bash "$1/verify-no-egress.sh" >/dev/null 2>&1; echo $?' _ "$here" "$syn/$1" 2>/dev/null
}
[ "$(synth clean)" = 0 ] && ok "synthetic tables: a clean namespace is accepted" || ko "synthetic clean tables were refused"
[ "$(synth iface)" = 1 ] && ok "the interface check fires on its own" || ko "an extra interface alone was accepted"
[ "$(synth route4)" = 1 ] && ok "the IPv4 route check fires on its own" || ko "an IPv4 route alone was accepted"
[ "$(synth route6)" = 1 ] && ok "the IPv6 route check fires on its own" || ko "an IPv6 route alone was accepted"
# probe-only: a real route to the probe address while the tables the verifier reads are clean
pr="$(unshare -Urnm bash -c 'ip link set lo up; ip route add 192.0.2.0/24 dev lo; EGRESS_PROC_ROOT=$2 bash "$1/verify-no-egress.sh" 2>&1; echo "exit=$?"' _ "$here" "$syn/clean" 2>&1)"
if grep -q 'exit=1' <<<"$pr" && grep -q 'datagram socket to 192.0.2.1' <<<"$pr"; then ok "the probe check fires on its own"; else ko "a reachable probe address alone was accepted: $pr"; fi
rm -rf -- "$syn"

[ "$fail" -eq 0 ] && echo "isolation harness tests PASSED" || { echo "isolation harness tests FAILED"; exit 1; }
