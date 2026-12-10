#!/usr/bin/env bash
# Run a fixture command only inside a verified no-egress network namespace
# (M2-0 P2, P2-I03). Fails closed: if the namespace cannot be created or its
# isolation cannot be shown (exit 3, BLOCKED), or a way out is observed (exit 4,
# REFUSED), COMMAND is never started. The caller's network is never used.
# Usage: isolate.sh -- COMMAND [ARG...]
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ "${1:-}" = "--" ] && shift
[ $# -gt 0 ] || { echo "usage: isolate.sh -- COMMAND [ARG...]" >&2; exit 2; }
if ! unshare -Urnm true 2>/dev/null; then
  echo "BLOCKED: unprivileged user, network and mount namespaces are unavailable here; the fixture command was not run" >&2
  exit 3
fi
exec unshare -Urnm bash -euc '
  here=$1; shift
  ip link set lo up || { echo "BLOCKED: cannot bring loopback up; the fixture command was not run" >&2; exit 3; }
  rc=0; python3 -I "$here/verify_no_egress.py" >&2 || rc=$?
  case $rc in
    0) ;;
    1) echo "REFUSED: the namespace has a path out; the fixture command was not run" >&2; exit 4 ;;
    *) echo "BLOCKED: isolation could not be shown; the fixture command was not run" >&2; exit 3 ;;
  esac
  exec "$@"
' _ "$here" "$@"
