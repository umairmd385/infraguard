#!/usr/bin/env bash
# Packet-level verification of netguard (M1-C plan). Everything runs in a new
# user, mount and network namespace: no packet can leave this host. A private
# root is needed because the host's "/" appears owned by another user inside a
# user namespace, which InfraGuard refuses. The report root is a bind mount, so
# the real audit ledger is written on the host's ext4.
#
# Requires: go, unshare, ip. Fails, and says so, where unprivileged namespaces
# are not available; it never substitutes a mock.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if ! unshare -Urnm true 2>/dev/null; then
  echo "NOT RUN: unprivileged user and network namespaces are unavailable here" >&2
  exit 2
fi

work="$(mktemp -d)"
mkdir -p "$HOME/.cache"
reports="$(mktemp -d "$HOME/.cache/infraguard-packet.XXXXXX")"
trap 'rm -rf "$work" "$reports"' EXIT
mkdir -p "$work/root"
(cd "$repo_root" && CGO_ENABLED=0 go test -c -o "$work/netguard.test" ./internal/netguard)

unshare -Urnm bash -euc '
  work=$1 reports=$2 root=$1/root
  mount -t tmpfs none "$root"
  mkdir -m 700 "$root/tmp" "$root/reports"
  mount --bind "$reports" "$root/reports"
  cp "$work/netguard.test" "$root/"
  ip link set lo up
  ip addr add 93.184.216.34/32 dev lo
  ip addr add 10.9.9.9/32 dev lo
  INFRAGUARD_PACKET=1 TMPDIR=/tmp chroot "$root" /netguard.test -test.run "^TestQualifyPackets\$" -test.v
' _ "$work" "$reports"

# Keep the capture and the audit ledgers it was compared with, if asked.
if [ -n "${INFRAGUARD_PACKET_EVIDENCE:-}" ]; then
  mkdir -p "$INFRAGUARD_PACKET_EVIDENCE"
  cp -r "$reports/." "$INFRAGUARD_PACKET_EVIDENCE/"
fi
