#!/usr/bin/env bash
# Verify, from inside the current network namespace, that it has no path out
# (M2-0 P2, P2-I03). Exit 0: only loopback, no route, and probes to
# documentation addresses fail as unreachable. Exit 1: a way out exists.
# It sends nothing: the probes are UDP connects, which fail at the routing
# decision when there is no route, and are reported as a violation if they do not.
#
# EGRESS_PROC_ROOT (default /proc) exists only so the tests can feed synthetic
# interface and route tables and prove that each check fires on its own.
set -uo pipefail
proc="${EGRESS_PROC_ROOT:-/proc}"
bad=0
say() { echo "EGRESS: $*"; bad=1; }

# 1. interfaces: loopback only. /proc/net is the namespace's own view; /sys/class/net
# is NOT (sysfs is mounted from the original namespace and would list the host).
while read -r n; do
  [ "$n" = lo ] || say "interface $n exists"
done < <(awk -F: 'NR>2 {gsub(/ /,"",$1); print $1}' "$proc/net/dev")

# 2. IPv4: the main routing table holds nothing (a loopback-only namespace needs no entry)
while read -r d; do
  say "IPv4 route via $d"
done < <(awk 'NR>1 && NF>0 {print $1}' "$proc/net/route")

# 3. IPv6: no route leaves loopback
if [ -r "$proc/net/ipv6_route" ]; then
  while read -r d; do
    say "IPv6 route via $d"
  done < <(awk 'NF>=10 && $10 != "lo" {print $10}' "$proc/net/ipv6_route")
fi

# 4. probes: a connect to documentation addresses must find no route
probe() {
  if (exec 3<>"/dev/udp/$1/9") 2>/dev/null; then say "a datagram socket to $1 was accepted: a route exists"; fi
}
probe 192.0.2.1
probe 198.51.100.1
probe 2001:db8::1

[ "$bad" -eq 0 ] && echo "NO EGRESS: loopback only, no routes, documentation addresses unreachable"
exit "$bad"
