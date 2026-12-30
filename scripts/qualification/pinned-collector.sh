#!/usr/bin/env bash
# Qualify the worker sandbox and the pinned collector on this host: hostile-worker
# and collection tests under the race detector, then a packet capture of one
# collection.
# Exit: 0 passed; 1 failed; 2 could not run. Evidence goes to
# ${INFRAGUARD_COLLECTOR_EVIDENCE:-evidence/pinned-collector}.
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo"
out="${INFRAGUARD_COLLECTOR_EVIDENCE:-$repo/evidence/pinned-collector}"
mkdir -p "$out"
[ "$(uname -s)" = Linux ] || { echo "NOT RUN: Linux is required"; exit 2; }
[ "$(id -u)" != 0 ] || { echo "NOT RUN: run as an unprivileged user"; exit 2; }
unshare -Urn true 2>/dev/null || { echo "NOT RUN: unprivileged user namespaces are unavailable"; exit 2; }
{ uname -srm; git rev-parse HEAD; git status --porcelain | wc -l; go version; } >"$out/environment.txt"
INFRAGUARD_QUALIFY=1 go test -race -count=1 -v -run 'Worker|Containment|Collection|OtherModes' \
  ./internal/sandbox ./internal/kubecollect 2>&1 | tee "$out/tests.log"
bash scripts/qualification/require-pass.sh "$out/tests.log" \
  TestWorkerCannotLeaveItsChannel TestWorkerDiesWithItsContext TestWorkerDiesWithItsBroker \
  TestContainmentCheckRefusesEveryGap TestWorkerThatCannotStartIsRefused TestNativeCollectionIdentityAndScope \
  TestPinnedCollection TestOtherModesSendNothing TestCancelledCollectionStops
work="$(mktemp -d)"
# The test's reports need ext4; this directory is bound into the namespace.
state="${TMPDIR:-$HOME/.cache}"
mkdir -p -m 700 "$state"
reports="$(mktemp -d "$state/ig-pinned.XXXXXX")"
trap 'rm -rf -- "${work:?}" "${reports:?}"' EXIT
[ "$(findmnt -T "$reports" -n -o FSTYPE)" = ext4 ] || { echo "NOT RUN: set TMPDIR to a directory on ext4"; exit 2; }
CGO_ENABLED=0 go test -c -o "$work/kubecollect.test" ./internal/kubecollect
# A run checks who owns every directory above its files. Inside a user namespace
# the host's / belongs to nobody, so the capture gets a root of its own, entered
# with pivot_root.
unshare -Urnm bash -c '
  set -euo pipefail
  root=$1/root repo=$2 out=$3 reports=$4
  ip link set lo up
  mkdir "$root"
  mount -t tmpfs -o mode=755 none "$root"
  mkdir -p "$root"/{proc,tmp,usr,dev,out,old} "$root/etc/ssl/certs"
  chmod 755 "$root/etc" "$root/etc/ssl" "$root/etc/ssl/certs"
  mount --rbind /proc "$root/proc"
  mount --bind "$reports" "$root/tmp"
  chmod 700 "$root/tmp"
  mount --bind /usr "$root/usr"
  for d in lib lib64 bin sbin; do [ ! -L "/$d" ] || ln -s "$(readlink "/$d")" "$root/$d"; done
  : >"$root/dev/null"
  mount --bind /dev/null "$root/dev/null"
  install -m 644 /etc/ssl/certs/ca-certificates.crt "$root/etc/ssl/certs/ca-certificates.crt"
  # The guard requires a resolver to be configured; nothing is sent to it, and
  # the capture fails if anything is.
  echo "nameserver 127.0.0.1" >"$root/etc/resolv.conf"
  chmod 644 "$root/etc/resolv.conf"
  mount --bind "$out" "$root/out"
  cp "$1/kubecollect.test" "$repo/scripts/qualification/pinned_packets.py" "$root/"
  cd "$root"
  pivot_root . old
  cd /
  umount -l /old
  exec /usr/bin/python3 -I /pinned_packets.py /out /kubecollect.test
' _ "$work" "$repo" "$out" "$reports" | tee "$out/packets.log"
echo "PINNED COLLECTOR QUALIFICATION PASSED"
