#!/usr/bin/env bash
# Packet-level verification of netguard (M1-C plan). Everything runs in a new
# user, mount and network namespace: no packet can leave this host. A private
# root is needed because the host's "/" appears owned by another user inside a
# user namespace, which InfraGuard refuses. The report root is a bind mount, so
# the real audit ledger is written on the host's ext4.
#
# Requires: go, unshare, ip, findmnt. Exits 2 (not run), and says so, without
# unprivileged namespaces or ext4; it never substitutes a mock.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if ! unshare -Urnm true 2>/dev/null; then
  echo "NOT RUN: unprivileged user and network namespaces are unavailable here" >&2
  exit 2
fi

work="$(mktemp -d)"
mkdir -p "$HOME/.cache"
reports="$(mktemp -d "$HOME/.cache/infraguard-packet.XXXXXX")"
# Keep the capture and the audit ledgers, if asked, whether or not the test
# passed: a failure is when they are needed.
finish() {
  if [ -n "${INFRAGUARD_PACKET_EVIDENCE:-}" ]; then
    mkdir -p "$INFRAGUARD_PACKET_EVIDENCE" && cp -r "$reports/." "$INFRAGUARD_PACKET_EVIDENCE/"
  fi
  rm -rf "$work" "$reports"
}
trap finish EXIT
# The ledger must be on the filesystem InfraGuard is qualified on.
fstype="$(findmnt -T "$reports" -n -o FSTYPE)"
echo "report directory filesystem: $fstype"
if [ "$fstype" != "ext4" ]; then
  echo "NOT RUN: the report directory is on $fstype, not ext4" >&2
  exit 2
fi
mkdir -p "$work/root"
(cd "$repo_root" && CGO_ENABLED=0 go test -c -o "$work/netguard.test" ./internal/netguard)

unshare -Urnm --pid --fork bash -euc '
  work=$1 reports=$2 here=$3 root=$1/root
  mount -t tmpfs none "$root"
  mkdir -m 700 "$root/tmp" "$root/reports"
  mkdir "$root/proc" "$root/usr" "$root/verify"
  mount -t proc proc "$root/proc"   # the fixture gate reads the namespace state
  mount --bind /usr "$root/usr"
  for d in lib lib64 bin sbin; do if [ -L "/$d" ]; then ln -s "$(readlink "/$d")" "$root/$d"; fi; done
  mount --bind "$reports" "$root/reports"
  cp "$work/netguard.test" "$root/"
  (umask 022; mkdir -p "$root/etc/ssl/certs")   # the guard needs a trust bundle of its own
  install -m 644 /etc/ssl/certs/ca-certificates.crt "$root/etc/ssl/certs/"
  cp "$here/verify_no_egress.py" "$root/verify/"
  ip link set lo up
  # local addresses on loopback only: the capture stays inside this namespace
  ip addr add 93.184.216.34/32 dev lo
  ip addr add 10.9.9.9/32 dev lo
  unshare --root="$root" --wd=/ /usr/bin/python3 -I /verify/verify_no_egress.py ||
    { echo "NOT RUN: the namespace could not be shown to have no way out" >&2; exit 2; }
  chroot "$root" /usr/bin/env -i PATH=/ TMPDIR=/tmp HOME=/tmp INFRAGUARD_PACKET=1 /netguard.test -test.run "^TestQualifyPackets(FailStop|Handshake)?\$" -test.v
' _ "$work" "$reports" "$repo_root/scripts/fixture"

