#!/usr/bin/env bash
# Report, one prerequisite per line, whether this host can run qualify.yml.
# It changes nothing: no sysctl, firewall, mount or package is touched, and it
# downloads nothing. Passing is NOT a qualification result.
#
# Usage: preflight.sh [--json]
# Exit: 0 every required prerequisite is met; 1 at least one is not; 2 usage.
set -uo pipefail
json=""
case "${1:-}" in
"") ;;
--json) json=1 ;;
*) echo "usage: preflight.sh [--json]" >&2; exit 2 ;;
esac
cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 2
export GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=readonly

fail=0 rows=()
note="A prerequisite probe, not a qualification result: only qualify.yml qualifies a commit."
say() { # status name detail [remediation, required with FAIL]
  rows+=("$1"$'\t'"$2"$'\t'"$3"$'\t'"${4:-}")
  [ "$1" != FAIL ] || fail=1
  [ -n "$json" ] && return
  printf '%-8s %-26s %s\n' "$1" "$2" "$3"
  [ "$1" != FAIL ] || printf '%-8s %-26s fix: %s\n' "" "" "$4"
}

finish() {
if [ -n "$json" ]; then
  printf '%s\n' "${rows[@]}" | python3 -I -c '
import json, sys
rows = [dict(zip(("status", "name", "detail", "fix"), line.rstrip("\n").split("\t"))) for line in sys.stdin]
json.dump({"ready": sys.argv[1] == "0", "note": sys.argv[2], "results": rows}, sys.stdout, indent=1)
print()' "$fail" "$note"
else
  echo "$note"
fi
exit "$fail"
}

work="${TMPDIR:-$HOME/.cache}"
os="$(uname -s)" arch="$(uname -m)"
case "$os:$arch" in
Linux:x86_64 | Linux:aarch64) say PASS platform "Linux $arch $(uname -r)" ;;
*) say FAIL platform "$os $arch" "use a native Linux amd64 or arm64 host"; finish ;;
esac
virt="$(systemd-detect-virt 2>/dev/null)"
if [ "$virt" = qemu ]; then
  say FAIL emulation "QEMU without hardware virtualization" "use a native host or a hardware-virtualized VM of the same architecture"
else
  say INFO virtualization "${virt:-unknown}"
fi
if [ "$(id -u)" != 0 ]; then say PASS unprivileged-user "uid $(id -u)"; else
  say FAIL unprivileged-user "running as root" "run as an ordinary user"; fi
fs="$(findmnt -T "$work" -n -o FSTYPE 2>/dev/null)"
if [ "$fs" = ext4 ]; then say PASS ext4 "$work"; else
  say FAIL ext4 "$work is on ${fs:-unknown}" "set TMPDIR to a directory on ext4"; fi
if unshare -Urnm --pid --fork true 2>/dev/null; then say PASS user-namespaces "unshare -Urnm --pid"; else
  say FAIL user-namespaces "unprivileged namespaces refused" \
    "an administrator must allow them (Ubuntu: kernel.apparmor_restrict_unprivileged_userns)"; fi
if unshare -Urn sh -c 'ip link set lo up && python3 -I -c "import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW)"' 2>/dev/null; then
  say PASS packet-capture "AF_PACKET in a private namespace"
else
  say FAIL packet-capture "cannot capture in a private namespace" "allow unprivileged namespaces with CAP_NET_RAW inside them"
fi

want="$(sed -n 's/^go //p' go.mod)"
have="$(go env GOVERSION 2>/dev/null)"
if [ "$have" = "go$want" ]; then say PASS go "$have"; else
  say FAIL go "have ${have:-none}, go.mod needs go$want" "put the Go $want toolchain first on PATH"; fi
target="$(go env GOARCH 2>/dev/null)" host="$(go env GOHOSTARCH 2>/dev/null)"
if [ "$target" = "$host" ]; then say PASS cross-compile "GOARCH is the host's ($host)"; else
  say FAIL cross-compile "GOARCH=$target on a $host toolchain" "unset GOARCH; cross builds are not runtime evidence"; fi
for name in GOCACHE GOMODCACHE; do
  dir="$(go env "$name" 2>/dev/null)"
  probe="$dir"
  while [ -n "$probe" ] && [ ! -e "$probe" ]; do probe="$(dirname "$probe")"; done
  if [ -n "$probe" ] && [ -w "$probe" ]; then say PASS "cache:$name" "$dir"; else
    say FAIL "cache:$name" "${dir:-unset} is not writable" "set $name to a writable directory"; fi
done
if go mod verify >/dev/null 2>&1; then say PASS modules "go mod verify"; else
  say FAIL modules "dependencies are missing or do not match go.sum" "run 'go mod download && go mod verify' and read its output"; fi
for tool in git python3 tcpdump jq findmnt unshare ip; do
  if found="$(command -v "$tool")"; then say PASS "tool:$tool" "$found"; else
    say FAIL "tool:$tool" "not found" "install $tool"; fi
done
cpus="$(nproc 2>/dev/null || echo 0)"
[[ "$cpus" =~ ^[0-9]+$ ]] || cpus=0
if [ "$cpus" -ge 4 ]; then say PASS cpu "$cpus"; else say FAIL cpu "$cpus" "use 4 or more CPUs"; fi
# 8 GiB machines report a little under 8 GiB, hence 7.
pages="$(getconf _PHYS_PAGES 2>/dev/null || echo 0)"
page_size="$(getconf PAGE_SIZE 2>/dev/null || echo 0)"
[[ "$pages" =~ ^[0-9]+$ ]] || pages=0
[[ "$page_size" =~ ^[0-9]+$ ]] || page_size=0
mem=$((pages * page_size / 1073741824))
if [ "$mem" -ge 7 ]; then say PASS memory "${mem} GiB"; else say FAIL memory "${mem} GiB" "use 8 GiB or more"; fi
disk="$(df -BG --output=avail "$work" | tail -1 | tr -dc 0-9)"
if [ "${disk:-0}" -ge 15 ]; then say PASS disk "${disk} GiB free"; else
  say FAIL disk "${disk:-0} GiB free" "free at least 15 GiB on the filesystem holding $work"; fi
if sudo -n true 2>/dev/null; then say INFO admin "passwordless sudo"; else
  say INFO admin "no passwordless sudo: administrator-owned egress enforcement needs the owner"; fi

finish
