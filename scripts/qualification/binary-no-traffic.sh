#!/usr/bin/env bash
# The built command must send nothing in a build with no checks (M1-D, D-1).
# `audit` runs in a new user, mount and network namespace whose only interface
# is loopback, holding the configured resolver's address; the interface's own
# packet counter must not move. A control datagram first proves the counter
# counts. Exits 2 (not run), and says so, without namespaces or ext4.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if ! unshare -Urnm true 2>/dev/null; then
  echo "NOT RUN: unprivileged user and network namespaces are unavailable here" >&2
  exit 2
fi
work="$(mktemp -d)"
mkdir -p "$HOME/.cache"
reports="$(mktemp -d "$HOME/.cache/infraguard-traffic.XXXXXX")"
trap 'rm -rf "$work" "$reports"' EXIT
fstype="$(findmnt -T "$reports" -n -o FSTYPE)"
if [ "$fstype" != "ext4" ]; then
  echo "NOT RUN: the report directory is on $fstype, not ext4" >&2
  exit 2
fi
mkdir -p "$work/root"
(cd "$repo_root" && CGO_ENABLED=0 go build -o "$work/infraguard" ./cmd/infraguard)
cat >"$work/c.yaml" <<'CONFIG'
version: 1
project: {name: p, environment: e}
scope: {domains: [example.com]}
assessment: {activity: baseline, network: public, modules: [dns, email, tls, http]}
dns: {resolver: "192.0.2.1:53"}
CONFIG

unshare -Urnm bash -euc '
  work=$1 reports=$2 root=$1/root
  mount -t tmpfs none "$root"
  mkdir -m 700 "$root/tmp" "$root/work" "$root/work/reports"
  mount --bind "$reports" "$root/work/reports"
  cp "$work/infraguard" "$root/"
  cp "$work/c.yaml" "$root/work/"
  chmod 600 "$root/work/c.yaml"
  ip link set lo up
  ip addr add 192.0.2.1/32 dev lo
  sent() { awk -F"[: ]+" "\$2 == \"lo\" { print \$12 }" /proc/net/dev; }

  before=$(sent)
  echo x >/dev/udp/192.0.2.1/9
  control=$(sent)
  if [ "$control" -le "$before" ]; then
    echo "NOT RUN: the packet counter does not count" >&2
    exit 2
  fi
  status=0
  chroot "$root" /infraguard audit --config /work/c.yaml || status=$?
  after=$(sent)
  if [ "$status" -ne 4 ]; then
    echo "FAIL: audit exit $status, want 4" >&2
    exit 1
  fi
  if [ "$after" -ne "$control" ]; then
    echo "FAIL: $((after - control)) packets left the command" >&2
    exit 1
  fi
  echo "PASS: audit ran and no packet was sent (control counted $((control - before)))"
' _ "$work" "$reports"
