#!/usr/bin/env bash
# Exercise infraguard.nft between two throwaway namespaces. Unprivileged: the
# host's network and firewall are never touched. This checks what the rules do;
# it does not verify a deployment and is not independent evidence.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ "${1:-}" = inside ] || exec unshare -Urn bash "$here/test-ruleset.sh" inside

unshare -n sleep 120 &
peer=$! server=""
trap 'kill $peer $server 2>/dev/null || true' EXIT
sleep 0.5
in_peer() { nsenter -t "$peer" -n "$@"; }
ip link add c0 type veth peer name p0
ip link set p0 netns "$peer"
ip link set lo up
ip link set c0 up
in_peer ip link set lo up
in_peer ip link set p0 up
ip addr add 192.0.2.1/24 dev c0
ip addr add 2001:db8::1/64 dev c0 nodad
ip route add 169.254.169.254/32 dev c0 # so only the policy can stop it
for a in 192.0.2.10/24 192.0.2.20/24 192.0.2.53/24 169.254.169.254/32; do in_peer ip addr add "$a" dev p0; done
for a in 2001:db8::10/64 2001:db8::20/64; do in_peer ip addr add "$a" dev p0 nodad; done

nsenter -t "$peer" -n python3 -I -c '
import selectors, socket
sel = selectors.DefaultSelector()
for fam, host in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
    for port in (53, 80, 443):
        s = socket.socket(fam, socket.SOCK_STREAM)
        if fam == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((host, port)); s.listen(); sel.register(s, selectors.EVENT_READ)
while True:
    for key, _ in sel.select():
        key.fileobj.accept()[0].close()
' &
server=$!
sleep 0.5

nft -f "${NFT_FILE:-$here/infraguard.nft}"
failed=0
try() { # wanted(open|denied) address port
  local got=denied
  python3 -I -c 'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 2).close()' "$2" "$3" 2>/dev/null && got=open
  if [ "$got" = "$1" ]; then echo "PASS $1 $2 port $3"; else echo "FAIL $2 port $3: $got, want $1"; failed=1; fi
}
# Control: without addresses in the sets, nothing leaves.
try denied 192.0.2.10 443
try denied 2001:db8::10 443
nft add element inet infraguard endpoint4 '{ 192.0.2.10 }'
nft add element inet infraguard endpoint6 '{ 2001:db8::10 }'
nft add element inet infraguard resolver4 '{ 192.0.2.53 }'
try open 192.0.2.10 443
try open 2001:db8::10 443
try open 192.0.2.53 53
try denied 192.0.2.10 80
try denied 192.0.2.20 443
try denied 2001:db8::20 443
try denied 192.0.2.10 53
try denied 169.254.169.254 80
# A child of a child is in the same namespace.
sh -c 'sh -c "python3 -I -c \"import socket; socket.create_connection((\\\"192.0.2.20\\\", 443), 2)\" 2>/dev/null"' &&
  { echo "FAIL child process escaped"; failed=1; } || echo "PASS denied from a child process"
nft delete element inet infraguard endpoint4 '{ 192.0.2.10 }'
try denied 192.0.2.10 443
exit "$failed"
