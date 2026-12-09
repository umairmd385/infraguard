#!/usr/bin/env bash
# Run a fixture command only inside a verified no-egress network namespace
# (M2-0 P2, P2-I03). Fails closed: if the namespace cannot be created (exit 3,
# BLOCKED) or cannot be shown to have no path out (exit 4, REFUSED), COMMAND is
# never started. The caller's network is never used.
# Usage: isolate.sh -- COMMAND [ARG...]
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ "${1:-}" = "--" ] && shift
[ $# -gt 0 ] || { echo "usage: isolate.sh -- COMMAND [ARG...]" >&2; exit 2; }
if ! unshare -Urnm true 2>/dev/null; then
  echo "BLOCKED: unprivileged user, network and mount namespaces are unavailable here; the fixture command was not run" >&2
  exit 3
fi
exec unshare -Urnm bash -c '
  here=$1; shift
  ip link set lo up 2>/dev/null || { echo "BLOCKED: cannot bring loopback up; the fixture command was not run" >&2; exit 3; }
  if ! bash "$here/verify-no-egress.sh" >&2; then
    echo "REFUSED: the namespace has a path out; the fixture command was not run" >&2
    exit 4
  fi
  exec "$@"
' _ "$here" "$@"
