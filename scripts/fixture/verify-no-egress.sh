#!/usr/bin/env bash
# Verify, from inside the current network namespace, that it has no path out
# (M2-0 P2, P2-I03). Exit 0: only loopback, no route, and probes to
# documentation addresses fail as unreachable. Exit 1: a way out exists.
# It sends nothing: the probes are UDP connects, which fail at the routing
# decision when there is no route, and are reported as a violation if they do not.
set -uo pipefail
bad=0
say() { echo "EGRESS: $*"; bad=1; }
# 1. interfaces: loopback only. /proc/net is the namespace's own view; /sys/class/net
# is NOT (sysfs is mounted from the original namespace and would list the host).
while read -r n; do
  [ "$n" = lo ] || say "interface $n exists"
done < <(awk -F: 'NR>2 {gsub(/ /,"",$1); print $1}' /proc/net/dev)
# 2. routes: the main tables hold nothing that leaves loopback
awk 'NR>1 && $1 != "lo" {print $1}' /proc/net/route | while read -r d; do echo "EGRESS: IPv4 route via $d"; done | grep -q . && bad=1
if [ -r /proc/net/ipv6_route ]; then
  awk '$10 != "lo" && $10 != "" {print $10}' /proc/net/ipv6_route | while read -r d; do echo "EGRESS: IPv6 route via $d"; done | grep -q . && bad=1
fi
if awk 'NR>1' /proc/net/route | grep -q .; then say "the IPv4 main table is not empty"; fi
# 3. probes: a connect to documentation addresses must find no route
probe() {
  if (exec 3<>"/dev/udp/$1/9") 2>/dev/null; then say "a datagram socket to $1 was accepted: a route exists"; fi
}
probe 192.0.2.1
probe 198.51.100.1
probe 2001:db8::1
[ "$bad" -eq 0 ] && echo "NO EGRESS: loopback only, no routes, documentation addresses unreachable"
exit "$bad"
